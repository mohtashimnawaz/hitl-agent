from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hitl_agent.approval import canonical_statement, verify_approval
from hitl_agent.solana import b58encode


def _intent(expiry: datetime) -> dict[str, object]:
    return {
        "intent_id": uuid4(),
        "tx_payload_hash": "e" * 64,
        "expires_at": expiry,
    }


def _signer() -> tuple[Ed25519PrivateKey, str]:
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return private_key, b58encode(public_key)


def test_approval_is_bound_to_intent_hash_and_expiry() -> None:
    expiry = datetime.now(UTC) + timedelta(minutes=5)
    intent = _intent(expiry)
    private_key, public_key = _signer()
    statement = {
        "intent_id": str(intent["intent_id"]),
        "decision": "approve",
        "tx_payload_hash": str(intent["tx_payload_hash"]),
        "expires_at": expiry.isoformat(),
    }
    signature = private_key.sign(canonical_statement(statement))

    import base64

    verify_approval(
        statement=statement,
        signature_base64=base64.b64encode(signature).decode("ascii"),
        public_key_base58=public_key,
        intent=intent,
    )

    changed = {**statement, "tx_payload_hash": "f" * 64}
    with pytest.raises(ValueError, match="does not match"):
        verify_approval(
            statement=changed,
            signature_base64=base64.b64encode(signature).decode("ascii"),
            public_key_base58=public_key,
            intent=intent,
        )


def test_expired_approval_is_rejected() -> None:
    expiry = datetime.now(UTC) - timedelta(seconds=1)
    intent = _intent(expiry)
    private_key, public_key = _signer()
    statement = {
        "intent_id": str(intent["intent_id"]),
        "decision": "approve",
        "tx_payload_hash": str(intent["tx_payload_hash"]),
        "expires_at": expiry.isoformat(),
    }

    import base64

    signature = base64.b64encode(private_key.sign(canonical_statement(statement))).decode("ascii")
    with pytest.raises(ValueError, match="expired"):
        verify_approval(
            statement=statement,
            signature_base64=signature,
            public_key_base58=public_key,
            intent=intent,
        )
