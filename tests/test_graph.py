from __future__ import annotations

import base64
from datetime import UTC
from uuid import UUID, uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from langgraph.checkpoint.memory import MemorySaver
from langgraph.types import Command

from hitl_agent.approval import canonical_statement
from hitl_agent.config import Settings
from hitl_agent.graph import build_graph
from hitl_agent.solana import NonceSnapshot, b58encode


class FakeStore:
    def __init__(self) -> None:
        self.intents: dict[UUID, dict[str, object]] = {}

    def create_or_get(self, **values: object) -> dict[str, object]:
        values["tx_payload_hash"] = values.pop("payload_hash")
        intent = {
            **values,
            "status": "PENDING_APPROVAL",
            "signed_transaction": None,
            "transaction_signature": None,
        }
        self.intents[intent["intent_id"]] = intent
        return intent

    def get(self, intent_id: UUID) -> dict[str, object] | None:
        return self.intents.get(intent_id)

    def claim_or_recover(self, intent_id: UUID) -> dict[str, object]:
        intent = self.intents[intent_id]
        if intent["status"] != "PENDING_APPROVAL":
            raise RuntimeError("Not claimable")
        intent["status"] = "EXECUTING"
        return intent

    def save_signed_transaction(
        self,
        intent_id: UUID,
        signed_transaction: bytes,
        signature: str,
    ) -> dict[str, object]:
        intent = self.intents[intent_id]
        intent["signed_transaction"] = signed_transaction
        intent["transaction_signature"] = signature
        return intent

    def mark_broadcasted(self, intent_id: UUID, signature: str) -> dict[str, object]:
        intent = self.intents[intent_id]
        intent["status"] = "BROADCASTED"
        intent["transaction_signature"] = signature
        return intent

    def mark_confirmed(self, intent_id: UUID) -> dict[str, object]:
        intent = self.intents[intent_id]
        intent["status"] = "CONFIRMED"
        return intent


class FakeRpc:
    def __init__(self) -> None:
        self.broadcast_count = 0

    def read_nonce(self, account: str) -> NonceSnapshot:
        return NonceSnapshot(
            value="11111111111111111111111111111111",
            authority=FEE_PAYER,
        )

    def simulate(self, transaction: bytes) -> dict[str, object]:
        return {"fee_lamports": 5000, "logs": [], "pre_balances": [], "post_balances": []}

    def signature_status(self, signature: str) -> None:
        return None

    def broadcast(self, signed_transaction: bytes, expected_signature: str) -> str:
        self.broadcast_count += 1
        return expected_signature

    def wait_for_finality(self, signature: str, timeout_seconds: int) -> bool:
        return True


class FakeSigner:
    def __init__(self) -> None:
        self.calls = 0

    def sign_message(self, message: bytes) -> bytes:
        self.calls += 1
        return bytes([7]) * 64


FEE_PAYER = b58encode(bytes(range(1, 33)))
NONCE_ACCOUNT = "Vote111111111111111111111111111111111111111"
DESTINATION = "Stake11111111111111111111111111111111111111"


def test_graph_pauses_then_executes_only_after_valid_approval() -> None:
    approver = Ed25519PrivateKey.generate()
    approver_public_key = approver.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    settings = Settings(
        database_url="unused",
        api_bearer_token="test-token",
        solana_rpc_url="https://api.devnet.solana.com",
        nonce_account=NONCE_ACCOUNT,
        fee_payer=FEE_PAYER,
        allowed_destinations=frozenset({DESTINATION}),
        max_transfer_lamports=100_000,
        aws_region="us-west-2",
        kms_key_id="test-key",
        approver_public_key=b58encode(approver_public_key),
        approval_ttl_seconds=3600,
        finality_timeout_seconds=1,
    )
    store = FakeStore()
    rpc = FakeRpc()
    signer = FakeSigner()
    graph = build_graph(settings, store, rpc, signer, MemorySaver())
    workflow_id = uuid4()

    paused = graph.invoke(
        {
            "workflow_id": str(workflow_id),
            "proposal": {
                "destination": DESTINATION,
                "amount_lamports": 10_000,
                "epoch_window": 42,
            },
        },
        config={"configurable": {"thread_id": str(workflow_id)}},
    )

    assert paused["__interrupt__"][0].value["type"] == "approval_required"
    intent = next(iter(store.intents.values()))
    assert intent["status"] == "PENDING_APPROVAL"
    assert signer.calls == 0
    assert rpc.broadcast_count == 0

    statement = {
        "intent_id": str(intent["intent_id"]),
        "decision": "approve",
        "tx_payload_hash": intent["tx_payload_hash"],
        "expires_at": intent["expires_at"].astimezone(UTC).isoformat(),
    }
    signature = base64.b64encode(approver.sign(canonical_statement(statement))).decode("ascii")
    completed = graph.invoke(
        Command(resume={"statement": statement, "signature": signature}),
        config={"configurable": {"thread_id": str(workflow_id)}},
    )

    assert completed["result"]["status"] == "CONFIRMED"
    assert signer.calls == 1
    assert rpc.broadcast_count == 1
