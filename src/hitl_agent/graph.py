from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, TypedDict
from uuid import UUID, uuid4

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from hitl_agent.approval import verify_approval
from hitl_agent.config import Settings
from hitl_agent.policy import TransferProposal, enforce_transfer_policy, idempotency_key
from hitl_agent.solana import (
    AwsKmsEd25519Signer,
    SolanaRpc,
    TransactionFailed,
    attach_signature,
    build_unsigned_transfer,
    transaction_signature,
    tx_payload_hash,
)
from hitl_agent.store import IntentStore


class WorkflowState(TypedDict, total=False):
    workflow_id: str
    proposal: dict[str, Any]
    nonce_value: str
    unsigned_transaction: bytes
    message: bytes
    payload_hash: str
    simulation: dict[str, Any]
    intent: dict[str, Any]
    approval: dict[str, Any]
    result: dict[str, Any]


def build_graph(
    settings: Settings,
    store: IntentStore,
    rpc: SolanaRpc,
    signer: AwsKmsEd25519Signer,
    checkpointer: BaseCheckpointSaver,
) -> Any:
    def policy_gate(state: WorkflowState) -> dict[str, Any]:
        proposal = TransferProposal(**state["proposal"], workflow_id=state["workflow_id"])
        enforce_transfer_policy(
            proposal,
            settings.fee_payer,
            settings.allowed_destinations,
            settings.max_transfer_lamports,
        )
        return {}

    def construct_and_simulate(state: WorkflowState) -> dict[str, Any]:
        proposal = TransferProposal(**state["proposal"], workflow_id=state["workflow_id"])
        nonce = rpc.read_nonce(settings.nonce_account)
        if nonce.authority != settings.fee_payer:
            raise ValueError("Durable nonce authority must match the configured fee payer")
        unsigned_transaction, message = build_unsigned_transfer(
            settings.fee_payer,
            settings.nonce_account,
            proposal.destination,
            nonce.value,
            proposal.amount_lamports,
        )
        simulation = rpc.simulate(unsigned_transaction)
        return {
            "nonce_value": nonce.value,
            "unsigned_transaction": unsigned_transaction,
            "message": message,
            "payload_hash": tx_payload_hash(unsigned_transaction),
            "simulation": simulation,
        }

    def persist_intent(state: WorkflowState) -> dict[str, Any]:
        proposal = TransferProposal(**state["proposal"], workflow_id=state["workflow_id"])
        now = datetime.now(UTC)
        intent = store.create_or_get(
            intent_id=uuid4(),
            workflow_id=UUID(state["workflow_id"]),
            idempotency_key=idempotency_key(proposal, settings.fee_payer),
            source=settings.fee_payer,
            destination=proposal.destination,
            amount_lamports=proposal.amount_lamports,
            epoch_window=proposal.epoch_window,
            unsigned_transaction=state["unsigned_transaction"],
            message=state["message"],
            payload_hash=state["payload_hash"],
            simulation=state["simulation"],
            expires_at=now + timedelta(seconds=settings.approval_ttl_seconds),
        )
        return {"intent": intent}

    def await_approval(state: WorkflowState) -> dict[str, Any]:
        intent = state["intent"]
        approval = interrupt(
            {
                "type": "approval_required",
                "intent_id": str(intent["intent_id"]),
                "tx_payload_hash": intent["tx_payload_hash"],
                "expires_at": intent["expires_at"].astimezone(UTC).isoformat(),
            }
        )
        return {"approval": approval}

    def execute(state: WorkflowState) -> dict[str, Any]:
        intent = store.get(UUID(str(state["intent"]["intent_id"])))
        if intent is None:
            raise RuntimeError("Approval refers to an unknown intent")
        approval = state["approval"]
        verify_approval(
            statement=approval["statement"],
            signature_base64=approval["signature"],
            public_key_base58=settings.approver_public_key,
            intent=intent,
        )
        if approval["statement"]["decision"] != "approve":
            raise ValueError("Only an approved intent can execute")
        if intent["status"] == "CONFIRMED":
            return {"result": {"intent_id": str(intent["intent_id"]), "status": "CONFIRMED"}}
        if intent["status"] == "BROADCASTED":
            try:
                is_final = rpc.wait_for_finality(
                    intent["transaction_signature"], settings.finality_timeout_seconds
                )
            except TransactionFailed as error:
                store.mark_failed(intent["intent_id"], str(error))
                raise
            confirmed = store.mark_confirmed(intent["intent_id"]) if is_final else intent
            return {
                "result": {
                    "intent_id": str(intent["intent_id"]),
                    "status": confirmed["status"],
                    "transaction_signature": intent["transaction_signature"],
                }
            }

        claimed = store.claim_or_recover(intent["intent_id"])
        unsigned_transaction = bytes(claimed["unsigned_transaction"])
        message = bytes(claimed["message"])
        if (
            tx_payload_hash(unsigned_transaction) != claimed["tx_payload_hash"]
            or unsigned_transaction[65:] != message
        ):
            raise RuntimeError("Persisted transaction no longer matches its approved hash")

        signed_transaction = claimed["signed_transaction"]
        if signed_transaction is None:
            signature_bytes = signer.sign_message(message)
            signed_transaction = attach_signature(unsigned_transaction, signature_bytes)
            signature = transaction_signature(signed_transaction)
            claimed = store.save_signed_transaction(
                claimed["intent_id"], signed_transaction, signature
            )
            signed_transaction = bytes(claimed["signed_transaction"])
        signature = claimed["transaction_signature"]
        try:
            if rpc.signature_status(signature) is None:
                rpc.broadcast(signed_transaction, signature)
        except TransactionFailed as error:
            store.mark_failed(claimed["intent_id"], str(error))
            raise
        broadcasted = store.mark_broadcasted(claimed["intent_id"], signature)
        try:
            is_final = rpc.wait_for_finality(signature, settings.finality_timeout_seconds)
        except TransactionFailed as error:
            store.mark_failed(claimed["intent_id"], str(error))
            raise
        completed = store.mark_confirmed(claimed["intent_id"]) if is_final else broadcasted
        return {
            "result": {
                "intent_id": str(claimed["intent_id"]),
                "status": completed["status"],
                "transaction_signature": signature,
            }
        }

    builder = StateGraph(WorkflowState)
    builder.add_node("policy_gate", policy_gate)
    builder.add_node("construct_and_simulate", construct_and_simulate)
    builder.add_node("persist_intent", persist_intent)
    builder.add_node("await_approval", await_approval)
    builder.add_node("execute", execute)
    builder.add_edge(START, "policy_gate")
    builder.add_edge("policy_gate", "construct_and_simulate")
    builder.add_edge("construct_and_simulate", "persist_intent")
    builder.add_edge("persist_intent", "await_approval")
    builder.add_edge("await_approval", "execute")
    builder.add_edge("execute", END)
    return builder.compile(checkpointer=checkpointer)
