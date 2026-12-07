# Changelog

## Unreleased

- Show Cisco’s validation reason for rejected creates in the job progress, with credentials redacted.
- Automatically resume create batches after HTTP 429 and allow pausing during the cooldown.
- Use `secure-access-tools.py` as the launcher and document both tools and their API permissions in the README.
- Add a full-screen terminal app with keyboard and mouse navigation, filterable network selection, CSV preview, and masked credential entry.
- Apply the BHNOC dark palette, keyboard focus, selection, and status styles throughout the full-screen interface.
- Add a main menu for network management and a log viewer that searches the last 15 minutes by IP address and action.
- Export the complete current inventory in the CSV import format for backups before deletion.
- Import a two-column name and CIDR CSV by setting one batch association for rows without an ID.
- Add a searchable Secure Access site picker to set the CSV batch association.
- Cap create names at 49 characters before preview and submission. Preserve full names in backups.
- Replace ampersands with `and` before applying the create name cap.
- Add optional concurrent create and delete batches with a shared API request budget and per-operation checkpoints.
- Reserve delete capacity before target checks, stop admission at the failing worker, and carry request budgets across same-key client replacements.
- List and delete selected or all Cisco Secure Access internal networks, and import them from CSV.
- Show per-network results and pause between operations so a saved batch can resume.
- Save batch progress locally and reconcile interrupted API writes before continuing.
- Store API credentials in the operating system vault and ignore local imports, recovery data, and common secret files in Git.
- Reject blank API credentials and clear tenant-scoped views when the key ID changes.
- Sync CSV backup directory entries before reporting success.
- Authenticate before saving new jobs and reject delete targets with missing saved metadata.
- Report progress per operation, cancel quota waits on quit, and clear selections for changed networks.
