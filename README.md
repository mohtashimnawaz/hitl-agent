# HITL Solana transfer workflow

This repository is a small, deliberately narrow implementation of the approval and
exact-once principles in the supplied design. It accepts a SOL transfer proposal
through an API, applies deterministic policy, constructs and simulates a
durable-nonce transaction on **Solana devnet**, persists the intent, and pauses a
LangGraph workflow until an operator presents an Ed25519-signed approval. An AWS
KMS Ed25519 key signs the exact transaction message after the database claim.

The initial implementation handles **native SOL transfers only**. It does not
include an LLM, automated monitor, approval UI, token swaps, arbitrary programs,
or mainnet support. Add those only behind the same policy and approval boundary.

## Safety and execution boundaries

- The service rejects any cluster other than `devnet`.
- Destination addresses must be explicitly allowlisted, and a hard lamport cap is
  enforced in code.
- The fee payer must match the AWS KMS Ed25519 public key. The KMS private key
  never enters this process.
- The approval signature covers the intent ID, decision, exact unsigned
  transaction hash, and expiry.
- A database compare-and-swap claims an approved intent. The signed transaction
  is stored before broadcast; crash recovery can only rebroadcast those exact
  bytes, preserving the same Solana signature.
- The configured nonce account must already exist, be authorized to the fee
  payer, and remain unchanged until execution. If its nonce is advanced while
  approval is pending, the transfer will fail and require a new proposal.
- This is a starter, not a production custody service. Put the API behind
  authenticated network access, use narrowly scoped AWS IAM, review the
  transaction builder and migration, and test with a dedicated devnet wallet
  before any deployment.

Do not put private keys, seed phrases, AWS credentials, or RPC provider tokens
in source control. Configure AWS credentials using the standard SDK credential
chain, such as an instance/task role.

## Requirements

- Python 3.11+
- Docker Compose
- An AWS KMS asymmetric `ECC_NIST_EDWARDS25519` key with signing permission
- A pre-created Solana devnet durable nonce account whose authority is the KMS
  public key
- A trusted Ed25519 public key for the human approver

## Run

```sh
cp .env.example .env
docker compose up -d postgres
python -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

Set `SOLANA_NONCE_ACCOUNT`, `SOLANA_FEE_PAYER`, `SOLANA_ALLOWED_DESTINATIONS`,
`AWS_KMS_KEY_ID`, `APPROVER_PUBLIC_KEY`, and `API_BEARER_TOKEN` in the local
environment (or load them with your deployment secret manager). The fee payer
must be the base58-encoded public key for the KMS key. Public keys are not
credentials. Never commit `.env`.

The default PostgreSQL connection string corresponds to the Compose service.
Start the API with:

```sh
uvicorn hitl_agent.api:app --host 127.0.0.1 --port 8000
```

The API starts only when `SOLANA_CLUSTER=devnet`; production deployment should
also use TLS and a real identity-aware gateway in front of it. Requests require
`Authorization: Bearer <API_BEARER_TOKEN>`.
Pending approvals are marked `ABORTED` by a background expiry sweep after their
configured TTL.

## Workflow API

1. `POST /workflows` with:

   ```json
   {
     "destination": "<allowlisted-base58-address>",
     "amount_lamports": 1000,
     "epoch_window": 123
   }
   ```

   The response contains the workflow/intent IDs, payload hash, expiry, and
   simulation summary. The graph is checkpointed and paused for approval.

2. The operator signs the canonical JSON object below using the trusted
   Ed25519 approval key, then sends it to
   `POST /workflows/{workflow_id}/approval`:

   ```json
   {
     "intent_id": "<uuid>",
     "decision": "approve",
     "tx_payload_hash": "<sha256-hex>",
     "expires_at": "<exact ISO-8601 value returned by the API>"
   }
   ```

   The request body is `{"statement": { ... }, "signature": "<base64>"}`.
   The exact UTF-8 bytes signed are compact JSON with keys sorted
   lexicographically, no ASCII escaping, and no trailing newline. A `reject`
   decision uses the same signed statement format.

3. Check `GET /intents/{intent_id}` for `PENDING_APPROVAL`, `EXECUTING`,
   `BROADCASTED`, `CONFIRMED`, or `ABORTED`.

The returned transaction hash is for the unsigned serialized transaction
including a zeroed signature slot. The KMS signer signs its exact serialized
message; the approval statement binds that transaction hash. The service does
not accept transaction bytes from the approval caller.

## Tests

```sh
pytest
```

Tests use local fixtures and mocks; they do not contact Solana or AWS.
