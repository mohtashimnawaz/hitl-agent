from __future__ import annotations

import asyncio
import hmac
import logging
from contextlib import asynccontextmanager
from typing import Annotated, Any
from uuid import UUID, uuid4

import httpx
import psycopg
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.types import Command
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr

from hitl_agent.approval import verify_approval
from hitl_agent.config import Settings
from hitl_agent.graph import build_graph
from hitl_agent.solana import AwsKmsEd25519Signer, SolanaRpc, b58decode
from hitl_agent.store import IntentStore

security = HTTPBearer(auto_error=False)
logger = logging.getLogger(__name__)


class TransferRequest(BaseModel):
    destination: StrictStr
    amount_lamports: Annotated[StrictInt, Field(gt=0, le=9_223_372_036_854_775_807)]
    epoch_window: Annotated[StrictInt, Field(ge=0, le=9_223_372_036_854_775_807)]
    workflow_id: UUID | None = None


class ApprovalStatement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    intent_id: StrictStr
    decision: StrictStr
    tx_payload_hash: StrictStr
    expires_at: StrictStr


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    statement: ApprovalStatement
    signature: StrictStr


def _validate_startup_settings(settings: Settings) -> None:
    required = {
        "SOLANA_NONCE_ACCOUNT": settings.nonce_account,
        "SOLANA_FEE_PAYER": settings.fee_payer,
        "AWS_KMS_KEY_ID": settings.kms_key_id,
        "APPROVER_PUBLIC_KEY": settings.approver_public_key,
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        raise ValueError(f"Missing required configuration: {', '.join(missing)}")
    for name in ("SOLANA_NONCE_ACCOUNT", "SOLANA_FEE_PAYER", "APPROVER_PUBLIC_KEY"):
        value = required[name]
        try:
            decoded = b58decode(value)
        except ValueError as error:
            raise ValueError(f"{name} must be a base58-encoded public key") from error
        if len(decoded) != 32:
            raise ValueError(f"{name} must decode to 32 bytes")
    if settings.fee_payer in settings.allowed_destinations:
        raise ValueError("The fee payer cannot be in the destination allowlist")
    if settings.nonce_account == settings.fee_payer:
        raise ValueError("The durable nonce account must differ from the fee payer")
    for destination in settings.allowed_destinations:
        try:
            decoded = b58decode(destination)
        except ValueError as error:
            raise ValueError("SOLANA_ALLOWED_DESTINATIONS contains an invalid address") from error
        if len(decoded) != 32:
            raise ValueError("SOLANA_ALLOWED_DESTINATIONS addresses must decode to 32 bytes")


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        settings = Settings.from_env()
        _validate_startup_settings(settings)
        store = IntentStore(settings.database_url)
        rpc = SolanaRpc(settings.solana_rpc_url)
        try:
            store.open()
            signer = AwsKmsEd25519Signer(
                settings.aws_region,
                settings.kms_key_id,
                settings.fee_payer,
            )
            with PostgresSaver.from_conn_string(settings.database_url) as checkpointer:
                checkpointer.setup()
                app.state.settings = settings
                app.state.store = store
                app.state.rpc = rpc
                app.state.graph = build_graph(settings, store, rpc, signer, checkpointer)
                async def expire_approvals() -> None:
                    while True:
                        try:
                            await asyncio.to_thread(store.expire_pending)
                        except psycopg.Error:
                            logger.exception("Could not expire pending transaction intents")
                        await asyncio.sleep(30)

                expiry_task = asyncio.create_task(expire_approvals())
                try:
                    yield
                finally:
                    expiry_task.cancel()
                    try:
                        await expiry_task
                    except asyncio.CancelledError:
                        pass
        finally:
            rpc.close()
            store.close()

    app = FastAPI(title="HITL Solana Transfer Service", lifespan=lifespan)

    def authenticate(
        credentials: Annotated[
            HTTPAuthorizationCredentials | None,
            Depends(security),
        ],
    ) -> None:
        expected = getattr(app.state, "settings", None)
        if (
            credentials is None
            or expected is None
            or not hmac.compare_digest(
                credentials.credentials,
                expected.api_bearer_token,
            )
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Valid bearer token required",
                headers={"WWW-Authenticate": "Bearer"},
            )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/workflows", dependencies=[Depends(authenticate)], status_code=202)
    def create_workflow(payload: TransferRequest) -> dict[str, Any]:
        workflow_id = payload.workflow_id or uuid4()
        try:
            app.state.graph.invoke(
                {
                    "workflow_id": str(workflow_id),
                    "proposal": {
                        "destination": payload.destination,
                        "amount_lamports": payload.amount_lamports,
                        "epoch_window": payload.epoch_window,
                    },
                },
                config={"configurable": {"thread_id": str(workflow_id)}},
            )
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except (RuntimeError, httpx.HTTPError) as error:
            raise HTTPException(status_code=502, detail=str(error)) from error

        intent = app.state.store.get_by_workflow(workflow_id)
        if intent is None:
            raise HTTPException(status_code=500, detail="Workflow completed without persisting an intent")
        return {
            "workflow_id": str(workflow_id),
            "intent_id": str(intent["intent_id"]),
            "status": intent["status"],
            "tx_payload_hash": intent["tx_payload_hash"],
            "expires_at": intent["expires_at"].isoformat(),
            "simulation": intent["simulation"],
        }

    @app.post(
        "/workflows/{workflow_id}/approval",
        dependencies=[Depends(authenticate)],
    )
    def submit_approval(workflow_id: UUID, payload: ApprovalRequest) -> dict[str, Any]:
        intent = app.state.store.get_by_workflow(workflow_id)
        if intent is None:
            raise HTTPException(status_code=404, detail="Workflow not found")
        statement = payload.statement.model_dump()
        try:
            verify_approval(
                statement=statement,
                signature_base64=payload.signature,
                public_key_base58=app.state.settings.approver_public_key,
                intent=intent,
            )
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error

        if statement["decision"] == "reject":
            if not app.state.store.reject(intent["intent_id"]):
                raise HTTPException(
                    status_code=409,
                    detail="Intent is no longer awaiting approval",
                )
            return {
                "workflow_id": str(workflow_id),
                "intent_id": str(intent["intent_id"]),
                "status": "ABORTED",
            }

        try:
            app.state.store.record_approval(
                intent["intent_id"],
                statement,
                payload.signature,
            )
            app.state.graph.invoke(
                Command(
                    resume={
                        "statement": statement,
                        "signature": payload.signature,
                    }
                ),
                config={"configurable": {"thread_id": str(workflow_id)}},
            )
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except (RuntimeError, httpx.HTTPError) as error:
            raise HTTPException(status_code=502, detail=str(error)) from error

        updated = app.state.store.get(intent["intent_id"])
        if updated is None:
            raise HTTPException(status_code=500, detail="Intent disappeared during execution")
        return app.state.store.json_compatible(updated)

    @app.get(
        "/intents/{intent_id}",
        dependencies=[Depends(authenticate)],
    )
    def get_intent(intent_id: UUID) -> dict[str, Any]:
        intent = app.state.store.get(intent_id)
        if intent is None:
            raise HTTPException(status_code=404, detail="Intent not found")
        return app.state.store.json_compatible(intent)

    return app


app = create_app()
