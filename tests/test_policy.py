from __future__ import annotations

import pytest

from hitl_agent.policy import (
    TransferProposal,
    enforce_transfer_policy,
    idempotency_key,
)

SOURCE = "11111111111111111111111111111111"
DESTINATION = "Vote111111111111111111111111111111111111111"


def _proposal(amount_lamports: int = 10) -> TransferProposal:
    return TransferProposal(
        workflow_id="00000000-0000-0000-0000-000000000001",
        destination=DESTINATION,
        amount_lamports=amount_lamports,
        epoch_window=42,
    )


def test_policy_requires_allowlisted_destination_and_enforces_cap() -> None:
    with pytest.raises(ValueError, match="allowlisted"):
        enforce_transfer_policy(_proposal(), SOURCE, frozenset(), 100)
    with pytest.raises(ValueError, match="limit"):
        enforce_transfer_policy(_proposal(101), SOURCE, frozenset({DESTINATION}), 100)

    enforce_transfer_policy(_proposal(100), SOURCE, frozenset({DESTINATION}), 100)


def test_idempotency_key_is_repeatable_and_bound_to_workflow() -> None:
    first = idempotency_key(_proposal(), SOURCE)
    assert first == idempotency_key(_proposal(), SOURCE)
    changed = TransferProposal(
        workflow_id="00000000-0000-0000-0000-000000000002",
        destination=DESTINATION,
        amount_lamports=10,
        epoch_window=42,
    )
    assert first != idempotency_key(changed, SOURCE)
