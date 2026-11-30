from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256

from hitl_agent.solana import b58decode


@dataclass(frozen=True)
class TransferProposal:
    workflow_id: str
    destination: str
    amount_lamports: int
    epoch_window: int


def idempotency_key(proposal: TransferProposal, source: str) -> str:
    parts = (
        proposal.workflow_id,
        source,
        proposal.destination,
        "SOL",
        str(proposal.amount_lamports),
        str(proposal.epoch_window),
    )
    return sha256("|".join(parts).encode("utf-8")).hexdigest()


def enforce_transfer_policy(
    proposal: TransferProposal,
    source: str,
    allowed_destinations: frozenset[str],
    max_transfer_lamports: int,
) -> None:
    if proposal.amount_lamports <= 0:
        raise ValueError("Transfer amount must be positive")
    if proposal.amount_lamports > max_transfer_lamports:
        raise ValueError("Transfer exceeds the configured lamport limit")
    if proposal.destination not in allowed_destinations:
        raise ValueError("Destination is not allowlisted")
    if proposal.destination == source:
        raise ValueError("Source and destination must differ")
    if proposal.epoch_window < 0:
        raise ValueError("Epoch window cannot be negative")
    if len(b58decode(proposal.destination)) != 32 or len(b58decode(source)) != 32:
        raise ValueError("Source and destination must be valid Solana public keys")
