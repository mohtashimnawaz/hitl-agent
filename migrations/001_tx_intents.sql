CREATE TABLE IF NOT EXISTS tx_intents (
    intent_id UUID PRIMARY KEY,
    workflow_id UUID NOT NULL UNIQUE,
    idempotency_key TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    destination TEXT NOT NULL,
    asset TEXT NOT NULL CHECK (asset = 'SOL'),
    amount_lamports BIGINT NOT NULL CHECK (amount_lamports > 0),
    epoch_window BIGINT NOT NULL,
    unsigned_transaction BYTEA NOT NULL,
    message BYTEA NOT NULL,
    tx_payload_hash TEXT NOT NULL,
    simulation JSONB NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('PENDING_APPROVAL', 'EXECUTING', 'BROADCASTED', 'CONFIRMED', 'ABORTED')
    ),
    expires_at TIMESTAMPTZ NOT NULL,
    locked_at TIMESTAMPTZ,
    signed_transaction BYTEA,
    transaction_signature TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS tx_intents_status_idx ON tx_intents (status);

CREATE TABLE IF NOT EXISTS tx_intent_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    intent_id UUID NOT NULL REFERENCES tx_intents(intent_id),
    event TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
