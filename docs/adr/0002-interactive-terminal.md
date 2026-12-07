# ADR 0002 · Full-screen terminal interface

## Context

The operator needs to navigate and select rows, review confirmations, and see a running job in the terminal. Cisco requests and rate-limit waits can take several seconds.

## Decision

Use Textual for tabs, tables, keyboard and mouse input, and confirmation dialogs. Keep the numbered terminal menu available with `--plain`.

Run batch coordination on a background worker that owns the SQLite session. The interface loads an initial progress snapshot and receives updates for individual saved operations. [ADR 0003](0003-bounded-batch-workers.md) describes optional concurrent Cisco requests. Pausing stops new requests while results from requests already sent are saved. Quitting cancels background reads waiting for quota.

## Consequences

Both interfaces use the same system vault, saved jobs, and write recovery behavior. Textual adds a Python dependency and enables headless tests with real terminal widgets. The interface remains usable while the worker waits for Cisco.
