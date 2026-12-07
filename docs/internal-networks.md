# Internal Networks operator guide

## CSV format

Save the file as UTF-8. The first row must contain the case-sensitive header names. Use either a `cidr` column or the separate `ipAddress` and `prefixLength` columns.

```csv
name,cidr
London Office,10.20.0.0/24
Manchester Office,172.20.32.0/24
Birmingham Lab,192.168.50.0/24
```

| Column | Value |
| --- | --- |
| `name` | Printable display name. Import replaces `&` with `and`, then caps names at 49 characters before preview and creation. Use CSV quoting for commas. |
| `cidr` | Private IPv4 CIDR with a prefix length from 8 through 32. |
| `ipAddress`, `prefixLength` | An alternative to `cidr`, with the same address and prefix rules. |
| `siteId` | Optional per-row association with an existing Secure Access Site. |
| `networkId` | Optional per-row association with an existing Secure Access Registered Network. |
| `tunnelId` | Optional per-row association with an existing Secure Access Network Tunnel Group. |

Cisco requires an association on each Internal Network. For a two-column CSV, enter a **Batch association** such as `siteId=1234`, `networkId=1234`, or `tunnelId=1234` once before validation. The tool applies it to rows without an ID. To use multiple associations in one file, add the relevant columns and fill in one positive numeric ID per row. The preview shows the association that will be sent for each network. [Cisco Internal Networks help](https://www.cisco.com/c/en/us/td/docs/security/secure-access/secure-access-help/CiscoSecureAccessHelp/basic-network-setup-intro/manage_internal_networks.html)

Choose **Pick site** to browse Secure Access sites by name or site ID and fill the batch field. The API key needs **Deployments → Sites → Read-Only** (`deployments.sites:read`) to load the list. In the numbered menu, enter `S` at the batch association prompt to choose a site. [Cisco List Sites API](https://developer.cisco.com/docs/cloud-security/list-sites/)

## Back up the current inventory

1. From the main menu, choose **Network management**. In **Networks**, choose **Export all to CSV**.
2. Enter a new `.csv` destination. The tool fetches the complete current inventory, including rows hidden by the filter. The file is private to your user account. Each export uses a new filename to preserve existing backups.
3. The export uses `name,cidr,siteId,networkId,tunnelId`. It preserves any existing rows that the import validator rejects and reports the first issue. Review those rows before deleting networks you may need to recreate. An empty inventory produces a header-only file.
4. To check the backup, open it in **Import CSV** and choose **Validate CSV**. The CSV holds network creation fields. Cisco assigns new origin IDs when you recreate networks.

Exports preserve the original names. The export reports the first import issue or name change, including ampersand replacement and the 49-character cap. The importer checks for duplicates after applying both rules.
If the export refresh shows that a marked network changed or disappeared, mark it again after reviewing the refreshed inventory.

In the numbered menu, choose **9** under **Network management** to export.

## Create or remove networks

- Open **Networks** to list the current networks with their origin IDs. The filter narrows the rows you see. Selected rows stay selected when the filter changes.
- To remove selected networks, mark rows with Space, Enter, or a mouse click. Choose **Remove selected**, review the preview, and type `DELETE <count>` using the number shown.
- Choose **Remove all** to preview every network in the inventory, including rows hidden by the filter. Type `DELETE ALL <count>` using the number shown. The saved job includes the origin IDs shown in the preview. Both delete options stop if Cisco cannot verify a saved field, including a captured timestamp. To review a changed target, resolve the pending operation in **Progress** and create a new preview.
- In **Import CSV**, enter the file path and a batch association if needed, then choose **Validate CSV**. Review the rows, choose **Create networks**, and type `CREATE`. The tool treats an existing network with the same name, subnet and association as already present. The numbered menu asks for a batch association when a row lacks an ID.
- Create and delete run as separate jobs. Finish or skip the outstanding operations in the current job before starting another.
- The tool checks Cisco authentication before saving a new job. Create jobs also load the current inventory. If that check fails, correct the credentials or retry when Cisco is reachable.

## Recover an interrupted job

1. Reopen the tool on the same machine and account. **Progress** shows the latest job, including completed, pending, skipped, and uncertain operations. The job contains a copy of its inputs, so the original CSV can be moved after confirmation.
2. Choose **Resume** to continue. **Pause** stops new requests, leaves unsent writes pending, and saves the outcomes of requests already sent. The tool resumes with the original API key ID. If its secret changes, use **Credentials** to save the new secret for that key.
3. If a create response was lost, the tool checks the live inventory. When it finds one matching network, it marks the operation done. If no match appears, check the Secure Access portal before typing `RETRY`. A delayed inventory update can hide a successful create. An earlier delete is complete when Cisco reports the original ID is absent.
4. When Cisco rate-limits a create batch with HTTP 429, the app automatically resumes after `Retry-After` or 60 seconds if Cisco supplies no usable delay. **Pause** interrupts the wait. An uncertain write or another API error still stops the batch for review. Rate-limited delete jobs use manual resume after the interval shown.
5. For a rejected create, check the affected row in **Progress** for Cisco’s validation message when available. Resolve the issue in Secure Access or use **Skip next**. To correct a saved CSV row, skip it, finish the job, then import the corrected row in a new job.

### Batch workers

**Progress → Batch workers** applies to the next create or delete batch. The default is one worker. Select two or three to overlap independent operations. The numbered menu accepts `--plain --workers 3`.

The tool commits progress before and after each Cisco write. Uncertain writes, duplicate targets, and conflicting creates are processed in order. A failing worker stops admission so only requests already sent can finish. Pause also stops new OAuth requests.

Workers share a rolling request budget of 5 requests per second, 14 per minute, and 350 per 30 minutes. Each delete reserves capacity for a GET and a DELETE before rechecking the target. If authorization fails during that pair, resuming rechecks the target with a fresh token. The minute quota allows up to seven checked deletes per minute, and the 30-minute quota caps a sustained batch at 175 checked deletes in that window. The running app preserves the budget and any Retry-After delay when you save the same API key or return to the menu. Cisco also counts requests made by other clients that use the same key. [Cisco API rate limits](https://developer.cisco.com/docs/cloud-security/secure-access-api-rate-limits/#deployments)

## Local storage and API

- Credentials live in the `secure-access-tools` system vault item. Remove the item using the OS credential manager if you want to clear it.
- Changing the API key ID clears the current inventory, log results, and import preview. Validate the CSV against the new key’s association before creating networks.
- Progress lives in `~/Library/Application Support/secure-access-tools/progress.sqlite3` on macOS or `~/.local/state/secure-access-tools/progress.sqlite3` on Linux. The database contains network inventory from the job and a hash of the API key ID. The OAuth access token stays in memory.
- The API client uses `POST /auth/v2/token` with OAuth client credentials, `GET` and `POST /deployments/v2/internalnetworks`, and `GET` and `DELETE /deployments/v2/internalnetworks/{originId}`. Use a key scoped to the target organization at the commercial host `https://api.sse.cisco.com`. [Cisco API scopes and methods](https://developer.cisco.com/docs/cloud-security/secure-access-api-oauth-scopes/#internal-networks)
