# ADR 0003 · Bounded batch workers

## Context

Cisco exposes one create or delete operation per request. The client can overlap request latency within Cisco’s shared Deployments limits. Interrupted jobs still need a durable checkpoint for each possibly submitted operation.

## Decision

Keep one worker as the default and let the operator select up to three. The coordinator owns SQLite. It commits each operation before submitting it to a worker and records the result when that worker completes. The API client shares an OAuth token and a rolling Deployments request budget across the workers.

Parallel execution requires pending operations with independent targets. Jobs with uncertain results, repeated delete IDs, repeated create names, or overlapping subnets in the same association run in order. Each delete reserves capacity for both requests before rechecking the original record. It uses the same token for the check and delete. A rejected token forces a new check on resume. Pause and worker-side failure stop request admission and let already-sent requests finish.

## Consequences

Network latency can overlap. Sustained throughput is still constrained by Cisco’s per-key quotas. The running app retains request budgets by API key fingerprint across credential saves and menu changes. Cisco enforces quotas across clients and returns HTTP 429 when the shared key exceeds them.
