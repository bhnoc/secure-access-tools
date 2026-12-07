# Secure Access tools

`secure-access-tools.py` opens an interactive terminal app for Cisco Secure Access.

| Tool | What you can do |
| --- | --- |
| **Network management** | Search the internal network inventory, export a CSV backup, import a `name,cidr` CSV with the site picker, and remove selected or all networks after confirming a preview. |
| **Log viewer** | Search the last 15 minutes of activity by IP address, action, or both. Page through results and inspect event details. |

## Set up and run

Use Python 3.10 or newer on macOS or desktop Linux. Linux needs an unlocked Freedesktop Secret Service session. The tool connects directly to the commercial Secure Access API at `api.sse.cisco.com`.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python secure-access-tools.py
```

Create a Cisco Secure Access API key with the scopes for the tools you plan to use. In the app, open **Network management → Credentials**, enter the key ID and secret, and choose **Save and refresh**. [Cisco authentication guide](https://developer.cisco.com/docs/cloud-security/secure-access-api-authentication/)

| Feature | API key permission |
| --- | --- |
| List and export internal networks | **Deployments → Internal Networks → Read-Only** |
| Create and delete internal networks | **Deployments → Internal Networks → Read / Write** |
| Pick a site for an import batch | **Deployments → Sites → Read-Only** |
| Search activity | **Reports → Granular Events → Read-Only** |

## Network management

1. In **Networks**, filter the inventory or use **Export all to CSV** to save a backup.
2. To create networks, open **Import CSV**, enter the path to a backup or the two-column [example CSV](examples/internal-networks.csv), and choose **Pick site** or enter a **Batch association** for rows without one. Validate the file and review the preview. The app replaces `&` with `and` before capping names at 49 characters.
3. To delete networks, mark rows with **Space** or **Enter** and choose **Remove selected**, or choose **Remove all**. Review the preview and type the confirmation shown.

The app saves progress as it runs and automatically resumes create batches after Cisco’s rate-limit wait. Use **Progress → Pause** or **Resume** to control a batch. Set **Batch workers** to **2** or **3** before starting or resuming to overlap independent requests. You can also launch with `python secure-access-tools.py --workers 3`. [Network management guide](docs/internal-networks.md)

## Log viewer

Choose **Log viewer** from the main menu. Enter an IP address, select an action, or combine both filters. Choose **Search** to refresh the last 15 minutes. Use **Previous** and **Next** to page through results within that search window. [Log viewer guide](docs/activity-logs.md)

## Navigation and storage

Click tabs or use **F1–F4** to switch Network management views. **F10** returns to the main menu, and **Tab** moves between controls. Run `python secure-access-tools.py --plain` for the numbered interface. The full-screen interface uses the [BHNOC terminal theme](docs/tui-theme.md).

Credentials go into macOS Keychain or Linux Secret Service. The progress database lives outside the checkout. [.gitignore](.gitignore) excludes local CSVs, common credential files, and progress files.
