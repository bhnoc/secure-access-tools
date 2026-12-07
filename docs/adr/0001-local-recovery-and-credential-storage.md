# ADR 0001 · Recoverable writes and native credential storage

## Context

A batch can stop after Cisco receives a request and before the tool receives the result. The operator also needs to keep API credentials out of the source checkout.

## Decision

Use the commercial Secure Access Deployments API directly. Verify authentication before saving a new job, and load the current inventory for new create jobs. Commit the plan and each operation state to a private SQLite database in the local user state directory. Hold a local process lock throughout a terminal session to prevent two sessions from executing the same plan. Bind the job to a hash of the authenticated API key ID.

Use the operating system's Keychain or Secret Service backend for the key ID and secret. Keep short-lived OAuth tokens in memory.

On resume, look up a create by name, subnet, and association. If Cisco's inventory shows no match after an uncertain write, ask the operator before resubmission. For a delete, check the original origin ID and its saved properties before writing again. A missing timestamp fails verification if the saved snapshot included that timestamp.

## Consequences

Recovery requires the local state and the original key ID. Recovery uses a fresh inventory read and operator review because the documented create endpoint does not offer an idempotency key. [ADR 0003](0003-bounded-batch-workers.md) describes optional concurrency and shared request pacing.
