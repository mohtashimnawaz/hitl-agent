from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class Settings:
    database_url: str
    api_bearer_token: str
    solana_rpc_url: str
    nonce_account: str
    fee_payer: str
    allowed_destinations: frozenset[str]
    max_transfer_lamports: int
    aws_region: str
    kms_key_id: str
    approver_public_key: str
    approval_ttl_seconds: int
    finality_timeout_seconds: int

    @classmethod
    def from_env(cls) -> Settings:
        cluster = os.getenv("SOLANA_CLUSTER", "devnet")
        if cluster != "devnet":
            raise ValueError("This service supports only SOLANA_CLUSTER=devnet")

        rpc_url = os.getenv("SOLANA_RPC_URL", "https://api.devnet.solana.com")
        parsed_url = urlparse(rpc_url)
        if (
            parsed_url.scheme != "https"
            or parsed_url.hostname != "api.devnet.solana.com"
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise ValueError("SOLANA_RPC_URL must be https://api.devnet.solana.com")

        token = os.getenv("API_BEARER_TOKEN", "")
        if not token or token == "replace-with-a-long-random-value":
            raise ValueError("Set API_BEARER_TOKEN to a non-placeholder value")

        destinations = frozenset(
            item.strip()
            for item in os.getenv("SOLANA_ALLOWED_DESTINATIONS", "").split(",")
            if item.strip()
        )
        if not destinations:
            raise ValueError("SOLANA_ALLOWED_DESTINATIONS must contain at least one address")

        max_transfer = int(os.getenv("MAX_TRANSFER_LAMPORTS", "0"))
        ttl = int(os.getenv("APPROVAL_TTL_SECONDS", "86400"))
        finality_timeout = int(os.getenv("FINALITY_TIMEOUT_SECONDS", "30"))
        if not 0 < max_transfer <= 0x7FFF_FFFF_FFFF_FFFF:
            raise ValueError("MAX_TRANSFER_LAMPORTS must fit a positive PostgreSQL BIGINT")
        if ttl <= 0 or finality_timeout <= 0:
            raise ValueError("Transfer limit, approval TTL, and finality timeout must be positive")

        return cls(
            database_url=os.getenv(
                "DATABASE_URL", "postgresql://hitl:hitl@localhost:5432/hitl"
            ),
            api_bearer_token=token,
            solana_rpc_url=rpc_url,
            nonce_account=os.getenv("SOLANA_NONCE_ACCOUNT", ""),
            fee_payer=os.getenv("SOLANA_FEE_PAYER", ""),
            allowed_destinations=destinations,
            max_transfer_lamports=max_transfer,
            aws_region=os.getenv("AWS_REGION", "us-west-2"),
            kms_key_id=os.getenv("AWS_KMS_KEY_ID", ""),
            approver_public_key=os.getenv("APPROVER_PUBLIC_KEY", ""),
            approval_ttl_seconds=ttl,
            finality_timeout_seconds=finality_timeout,
        )
