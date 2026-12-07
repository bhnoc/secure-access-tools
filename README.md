# Secure Access tools

`internal_networks.py` is an interactive terminal app for listing, backing up, importing and removing Cisco Secure Access internal networks. It saves each create or delete job locally so you can reopen it after an interruption.

## Set up and run

Use Python 3.10 or newer on macOS or desktop Linux. Linux needs an unlocked Freedesktop Secret Service session. The tool connects directly to the commercial Secure Access API at `api.sse.cisco.com`.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python internal_networks.py
```

1. Choose **Network management** to work with internal networks or **Log viewer** to search the last 15 minutes of Cisco activity.
2. In Secure Access, create an API key with **Deployments → Internal Networks → Read / Write**. Open **Credentials**, enter the key ID and secret, and choose **Save and refresh**. [Cisco authentication guide](https://developer.cisco.com/docs/cloud-security/secure-access-api-authentication/)
3. In **Networks**, choose **Export all to CSV** to save a backup of the current inventory before removing networks. Enter a new destination file. You can preview the backup in **Import CSV**.
4. To create networks, use the exported CSV or copy and edit the two-column [example CSV](examples/internal-networks.csv). In **Import CSV**, enter the path and choose **Pick site** or enter a **Batch association** for rows without an ID. Validate the file and review the preview.
5. To remove networks, mark rows with Space or Enter. Choose **Remove selected** or **Remove all**, then type the confirmation shown.
6. After a timeout, crash, or power loss, reopen **Network management** and choose **Resume** in **Progress**.

To opt into concurrent creates or deletes, set **Progress → Batch workers** to **2** or **3** before starting or resuming a job. The command-line equivalent is `python internal_networks.py --workers 3`.

Click the tabs or use **F1–F4** to switch views. **F10** returns to the main menu. **Tab** moves between controls. Run `python internal_networks.py --plain` for the numbered menu on limited terminals.

The key ID and secret go into macOS Keychain or Linux Secret Service. The progress database lives outside the checkout and contains the job plan and results. [.gitignore](.gitignore) excludes local CSVs, common credential files, and progress files.

See the [operator guide](docs/internal-networks.md) for CSV fields, job recovery, and supported API endpoints.

For log searches, enable **Reports → Granular Events → Read-Only** on the API key. Open **Log viewer**, enter an IP address or select an action, and choose **Search**. [Log viewer guide](docs/activity-logs.md)

The full-screen interface uses the [BHNOC terminal theme](docs/tui-theme.md).
