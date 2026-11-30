from __future__ import annotations

import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any
from uuid import UUID

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool


class IntentStore:
    def __init__(self, database_url: str) -> None:
        self._pool = ConnectionPool(
            conninfo=database_url,
            kwargs={"row_factory": dict_row},
            open=False,
        )

    def open(self) -> None:
        self._pool.open()
        self._pool.wait()
        migration = (
            Path(__file__).resolve().parents[2] / "migrations" / "001_tx_intents.sql"
        ).read_text(encoding="utf-8")
        with self._pool.connection() as connection:
            connection.execute(migration)

    def close(self) -> None:
        self._pool.close()

    def expire_pending(self) -> int:
        with self._pool.connection() as connection:
            rows = connection.execute(
                """
                UPDATE tx_intents
                SET status = 'ABORTED', updated_at = NOW()
                WHERE status = 'PENDING_APPROVAL' AND expires_at <= NOW()
                RETURNING intent_id
                """
            ).fetchall()
            if rows:
                connection.executemany(
                    """
                    INSERT INTO tx_intent_audit (intent_id, event)
                    VALUES (%s, 'EXPIRED')
                    """,
                    [(row["intent_id"],) for row in rows],
                )
            return len(rows)

    def create_or_get(
        self,
        *,
        intent_id: UUID,
        workflow_id: UUID,
        idempotency_key: str,
        source: str,
        destination: str,
        amount_lamports: int,
        epoch_window: int,
        unsigned_transaction: bytes,
        message: bytes,
        payload_hash: str,
        simulation: dict[str, Any],
        expires_at: datetime,
    ) -> dict[str, Any]:
        with self._pool.connection() as connection:
            row = connection.execute(
                """
                INSERT INTO tx_intents (
                    intent_id, workflow_id, idempotency_key, source, destination,
                    asset, amount_lamports, epoch_window, unsigned_transaction,
                    message, tx_payload_hash, simulation, status, expires_at
                )
                VALUES (%s, %s, %s, %s, %s, 'SOL', %s, %s, %s, %s, %s, %s,
                        'PENDING_APPROVAL', %s)
                ON CONFLICT (idempotency_key) DO NOTHING
                RETURNING *
                """,
                (
                    intent_id,
                    workflow_id,
                    idempotency_key,
                    source,
                    destination,
                    amount_lamports,
                    epoch_window,
                    unsigned_transaction,
                    message,
                    payload_hash,
                    Jsonb(simulation),
                    expires_at,
                ),
            ).fetchone()
            if row:
                connection.execute(
                    "INSERT INTO tx_intent_audit (intent_id, event) VALUES (%s, 'CREATED')",
                    (intent_id,),
                )
                return row
            existing = connection.execute(
                "SELECT * FROM tx_intents WHERE idempotency_key = %s",
                (idempotency_key,),
            ).fetchone()
            if existing is None:
                raise RuntimeError("Intent insert conflicted but no existing intent was found")
            return existing

    def get_by_workflow(self, workflow_id: UUID) -> dict[str, Any] | None:
        with self._pool.connection() as connection:
            return connection.execute(
                "SELECT * FROM tx_intents WHERE workflow_id = %s", (workflow_id,)
            ).fetchone()

    def get(self, intent_id: UUID) -> dict[str, Any] | None:
        with self._pool.connection() as connection:
            return connection.execute(
                "SELECT * FROM tx_intents WHERE intent_id = %s", (intent_id,)
            ).fetchone()

    def reject(self, intent_id: UUID) -> bool:
        with self._pool.connection() as connection:
            row = connection.execute(
                """
                UPDATE tx_intents
                SET status = 'ABORTED', updated_at = NOW()
                WHERE intent_id = %s AND status = 'PENDING_APPROVAL'
                RETURNING intent_id
                """,
                (intent_id,),
            ).fetchone()
            if row:
                connection.execute(
                    """
                    INSERT INTO tx_intent_audit (intent_id, event)
                    VALUES (%s, 'REJECTED')
                    """,
                    (intent_id,),
                )
                return True
            return False

    def record_approval(
        self, intent_id: UUID, statement: dict[str, str], signature: str
    ) -> None:
        with self._pool.connection() as connection:
            row = connection.execute(
                "SELECT status FROM tx_intents WHERE intent_id = %s FOR UPDATE",
                (intent_id,),
            ).fetchone()
            if not row:
                raise RuntimeError("Approval refers to an unknown intent")
            if row["status"] == "ABORTED":
                raise RuntimeError("Aborted intents cannot be approved")
            connection.execute(
                """
                INSERT INTO tx_intent_audit (intent_id, event, details)
                VALUES (%s, 'APPROVAL_VERIFIED', %s)
                """,
                (
                    intent_id,
                    Jsonb(
                        {
                            "decision": statement["decision"],
                            "tx_payload_hash": statement["tx_payload_hash"],
                            "signature_sha256": sha256(signature.encode("ascii")).hexdigest(),
                        }
                    ),
                ),
            )

    def claim_or_recover(self, intent_id: UUID) -> dict[str, Any]:
        with self._pool.connection() as connection:
            row = connection.execute(
                """
                UPDATE tx_intents
                SET status = 'EXECUTING', locked_at = NOW(), updated_at = NOW()
                WHERE intent_id = %s AND status = 'PENDING_APPROVAL'
                    AND expires_at > NOW()
                RETURNING *
                """,
                (intent_id,),
            ).fetchone()
            if row:
                connection.execute(
                    """
                    INSERT INTO tx_intent_audit (intent_id, event)
                    VALUES (%s, 'EXECUTION_CLAIMED')
                    """,
                    (intent_id,),
                )
                return row

            recovered = connection.execute(
                """
                UPDATE tx_intents
                SET locked_at = NOW(), updated_at = NOW()
                WHERE intent_id = %s AND status = 'EXECUTING'
                    AND locked_at < NOW() - INTERVAL '2 minutes'
                RETURNING *
                """,
                (intent_id,),
            ).fetchone()
            if recovered:
                connection.execute(
                    """
                    INSERT INTO tx_intent_audit (intent_id, event)
                    VALUES (%s, 'EXECUTION_RECOVERED')
                    """,
                    (intent_id,),
                )
                return recovered
            raise RuntimeError("Intent is not claimable or is already being executed")

    def save_signed_transaction(
        self, intent_id: UUID, signed_transaction: bytes, signature: str
    ) -> dict[str, Any]:
        with self._pool.connection() as connection:
            row = connection.execute(
                """
                UPDATE tx_intents
                SET signed_transaction = COALESCE(signed_transaction, %s),
                    transaction_signature = COALESCE(transaction_signature, %s),
                    updated_at = NOW()
                WHERE intent_id = %s AND status = 'EXECUTING'
                RETURNING *
                """,
                (signed_transaction, signature, intent_id),
            ).fetchone()
            if not row:
                raise RuntimeError("Intent is no longer executing")
            if (
                row["signed_transaction"] != signed_transaction
                or row["transaction_signature"] != signature
            ):
                raise RuntimeError("Persisted signed transaction does not match the retry")
            return row

    def mark_broadcasted(self, intent_id: UUID, signature: str) -> dict[str, Any]:
        with self._pool.connection() as connection:
            row = connection.execute(
                """
                UPDATE tx_intents
                SET status = 'BROADCASTED', transaction_signature = %s, updated_at = NOW()
                WHERE intent_id = %s AND status IN ('EXECUTING', 'BROADCASTED')
                RETURNING *
                """,
                (signature, intent_id),
            ).fetchone()
            if not row:
                raise RuntimeError("Could not record transaction broadcast")
            connection.execute(
                """
                INSERT INTO tx_intent_audit (intent_id, event, details)
                VALUES (%s, 'BROADCASTED', %s)
                """,
                (intent_id, Jsonb({"signature": signature})),
            )
            return row

    def mark_confirmed(self, intent_id: UUID) -> dict[str, Any]:
        with self._pool.connection() as connection:
            row = connection.execute(
                """
                UPDATE tx_intents
                SET status = 'CONFIRMED', updated_at = NOW()
                WHERE intent_id = %s AND status = 'BROADCASTED'
                RETURNING *
                """,
                (intent_id,),
            ).fetchone()
            if not row:
                current = connection.execute(
                    "SELECT * FROM tx_intents WHERE intent_id = %s", (intent_id,)
                ).fetchone()
                if current and current["status"] == "CONFIRMED":
                    return current
                raise RuntimeError("Intent was not awaiting finality")
            connection.execute(
                "INSERT INTO tx_intent_audit (intent_id, event) VALUES (%s, 'CONFIRMED')",
                (intent_id,),
            )
            return row

    def mark_failed(self, intent_id: UUID, error: str) -> dict[str, Any]:
        with self._pool.connection() as connection:
            row = connection.execute(
                """
                UPDATE tx_intents
                SET status = 'ABORTED', updated_at = NOW()
                WHERE intent_id = %s AND status IN ('EXECUTING', 'BROADCASTED')
                RETURNING *
                """,
                (intent_id,),
            ).fetchone()
            if not row:
                raise RuntimeError("Could not mark transaction failure")
            connection.execute(
                """
                INSERT INTO tx_intent_audit (intent_id, event, details)
                VALUES (%s, 'EXECUTION_FAILED', %s)
                """,
                (intent_id, Jsonb({"error": error})),
            )
            return row

    @staticmethod
    def json_compatible(row: dict[str, Any]) -> dict[str, Any]:
        result = dict(row)
        for key in ("unsigned_transaction", "message", "signed_transaction"):
            result.pop(key, None)
        for key in ("intent_id", "workflow_id"):
            if key in result:
                result[key] = str(result[key])
        for key in ("created_at", "updated_at", "expires_at", "locked_at"):
            value = result.get(key)
            if isinstance(value, datetime):
                result[key] = value.astimezone(UTC).isoformat()
        if isinstance(result.get("simulation"), str):
            result["simulation"] = json.loads(result["simulation"])
        return result
