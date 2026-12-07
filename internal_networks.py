#!/usr/bin/env python3
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
import sqlite3
import sys

from secure_access.activity import ACTIVITY_PAGE_SIZE, ActivityEvent, ActivityQuery, utc_time
from secure_access.api import ApiError, ClientSession, SecureAccess
from secure_access.credentials import configure_credentials, read_credentials
from secure_access.csv_export import export_networks
from secure_access.csv_input import MissingAssociation, read_networks, select_rows
from secure_access.jobs import MAX_WORKERS, STATE_LABELS, JobStore, network_label, run_job
from secure_access.networks import display_name


FEATURE_MENU = """
Cisco Secure Access · Main menu

  1  Network management
  2  Log viewer
  0  Exit
"""

MENU = """
Cisco Secure Access · Internal Networks

  1  List current internal networks
  2  Remove selected internal networks
  3  Create internal networks from CSV
  4  Show saved progress
  5  Resume saved job
  6  Skip next operation in saved job
  7  Save or update API credentials
  8  Remove all internal networks
  9  Export all internal networks to CSV
  0  Return to main menu
"""


def state_path() -> Path:
    parent = Path.home() / ("Library/Application Support" if sys.platform == "darwin" else ".local/state")
    return parent / "secure-access-tools" / "progress.sqlite3"


def show_networks(networks: list[dict]) -> None:
    for number, network in enumerate(networks, 1):
        print(f"{number:>4}  {network_label(network)}")


class Terminal:
    def __init__(self, store: JobStore, *, workers: int = 1, client_factory=None):
        self.store = store
        self.client: SecureAccess | None = None
        self.client_factory = client_factory if client_factory is not None else ClientSession()
        self.workers = workers

    def api(self) -> SecureAccess:
        if self.client is None:
            credentials = read_credentials()
            if credentials is None:
                raise ValueError("Choose 7 to save a Secure Access API key first.")
            self.client = self.client_factory(credentials)
        return self.client

    def run(self) -> None:
        actions = {
            "1": self.list_networks,
            "2": self.plan_delete,
            "3": self.plan_create,
            "4": self.show_progress,
            "5": self.resume,
            "6": self.skip,
            "7": self.configure,
            "8": lambda: self.plan_delete(all_networks=True),
            "9": self.export_inventory,
        }
        while True:
            print(MENU)
            job = self.store.active()
            if job:
                next_item = self.store.next_item()
                print(f"  Saved job {job.id} · {job.action} · Next operation {next_item.number}\n")
            try:
                choice = input("Choose an option: ").strip()
                if choice == "0":
                    return
                if choice not in actions:
                    print("Choose one of the numbered options.")
                    continue
                actions[choice]()
            except KeyboardInterrupt:
                print("\nInterrupted. Open Saved progress to check any running job.")
            except (ApiError, ValueError, OSError, sqlite3.Error) as error:
                print(f"\nStopped. {error}")
                if self.store.active():
                    print("Progress is saved. Choose 4 to review it or 5 to resume.")

    def configure(self) -> None:
        job = self.store.active()
        credentials = configure_credentials(job.fingerprint if job else None)
        if credentials is not None:
            self.client = self.client_factory(credentials)
            print("Credentials saved in the system vault.")

    def list_networks(self) -> None:
        print("Loading current internal networks from Cisco…")
        networks = self.api().list_networks()
        show_networks(networks)
        print(f"{len(networks)} current internal networks.")

    def export_inventory(self) -> None:
        destination = input("CSV destination path (Enter to cancel): ").strip()
        if destination:
            print("Fetching the full inventory for export…")
            result = export_networks(Path(destination), self.api().list_networks())
            print(result.summary())

    def require_idle(self) -> None:
        if self.store.active():
            raise ValueError("Finish the saved job before starting another.")

    def plan_delete(self, *, all_networks: bool = False) -> None:
        self.require_idle()
        print("Loading current internal networks from Cisco…")
        networks = self.api().list_networks()
        if not networks:
            print("There are no internal networks to remove.")
            return
        selected = networks
        if not all_networks:
            show_networks(networks)
            selection = input("Select numbers or ranges (e.g. 1,3-5), all, or Enter to cancel: ")
            selected = [networks[index] for index in select_rows(selection, len(networks))]
            if not selected:
                return
        action = "Delete all" if all_networks else "Delete"
        print(f"\n{action} preview · {len(selected)} internal networks")
        show_networks(selected)
        confirmation = f"{action.upper()} {len(selected)}"
        if input(f"Type {confirmation} to confirm, or Enter to cancel: ").strip() == confirmation:
            self.start("delete", selected)
        else:
            print("Delete cancelled.")

    def plan_create(self) -> None:
        self.require_idle()
        raw_path = input("CSV file path (Enter to cancel): ").strip()
        if not raw_path:
            return
        path = Path(raw_path).expanduser()
        with path.open(encoding="utf-8-sig", newline="") as source:
            try:
                networks = read_networks(source)
            except MissingAssociation:
                print("Enter one association for rows without an ID (siteId=123, networkId=123, or tunnelId=123).")
                association = input("Batch association (S to pick a site, Enter to cancel): ").strip()
                if association.lower() == "s":
                    association = self.pick_site()
                if not association:
                    return
                source.seek(0)
                networks = read_networks(source, batch_association=association)
        print(f"\nCreate preview · {len(networks)} validated CSV rows")
        show_networks(networks)
        if input("Type CREATE to apply, or Enter to cancel: ").strip() == "CREATE":
            self.start("create", networks)
        else:
            print("Create cancelled.")

    def pick_site(self) -> str:
        print("Loading Secure Access sites…")
        sites = sorted(self.api().list_sites(), key=lambda site: (display_name(site).casefold(), site["siteId"]))
        if not sites:
            print("Cisco returned no sites.")
            return ""
        for number, site in enumerate(sites, 1):
            print(f"{number:>4}  {display_name(site)} · Site ID {site['siteId']}")
        selection = input("Site number (Enter to cancel): ").strip()
        if not selection:
            return ""
        try:
            number = int(selection)
        except ValueError:
            raise ValueError("Enter a site number from the list.") from None
        if not 1 <= number <= len(sites):
            raise ValueError("Enter a site number from the list.")
        return f"siteId={sites[number - 1]['siteId']}"

    def start(self, action: str, networks: list[dict]) -> None:
        self.resume(start=(action, networks))

    def show_progress(self) -> None:
        job = self.store.latest()
        if job is None:
            print("There are no saved jobs.")
            return
        items = self.store.items(job.id)
        counts = Counter(item.state for item in items)
        print(f"\nJob {job.id} · {job.action} · Saved {job.saved_at} UTC")
        print("  ".join(f"{label} {counts[state]}" for state, label in STATE_LABELS.items()))
        for item in items:
            print(f"{item.number:>4}  {STATE_LABELS[item.state]:<18}  {network_label(item.network)}")
            if item.note:
                print(f"      {item.note}")

    def resume(self, *, start: tuple[str, list[dict]] | None = None) -> None:
        if start is None and self.store.active() is None:
            print("There is no saved job to resume.")
            return
        run_job(
            self.store, self.api(), emit=lambda message: print(message, flush=True),
            approve_retry=self.retry, workers=self.workers, start=start,
        )

    @staticmethod
    def retry() -> bool:
        print("The earlier create may have reached Cisco. No matching record is visible yet.")
        print("Check the Secure Access portal before retrying. A retry can create a duplicate.")
        if input("Type RETRY to submit again, or Enter to leave the job paused: ").strip() == "RETRY":
            return True
        print("Job paused. Progress is saved.")
        return False

    def skip(self) -> None:
        item = self.store.next_item()
        if item is None:
            print("There is no unfinished operation to skip.")
            return
        print(f"Skip operation {item.number} · {network_label(item.network)}")
        if item.state == "in_flight":
            print("The previous write outcome is unknown. Check Cisco before skipping.")
        if input("Type SKIP to confirm, or Enter to cancel: ").strip() == "SKIP":
            self.store.skip_next()
            print("Operation skipped. Choose Resume to continue.")


def run_plain_logs(client_factory=None) -> None:
    credentials = read_credentials()
    if credentials is None:
        raise ValueError("Save an API key under Network management → option 7.")
    api = (client_factory if client_factory is not None else ClientSession())(credentials)
    print("\nCisco Secure Access · Activity from the last 15 minutes")
    print("Leave filters blank to show all activity.")
    ip = input("IP address: ")
    action = input("Action (allowed, blocked, warn, detected): ")
    query = ActivityQuery.recent(ip, action)
    print(f"UTC window {utc_time(query.start_ms)}–{utc_time(query.end_ms)}")
    for offset in range(0, sys.maxsize, ACTIVITY_PAGE_SIZE):
        rows = api.list_activity(query, offset)
        if not rows:
            print("No more matching events." if offset else "No matching events.")
            return
        for row in rows:
            event = ActivityEvent.from_record(row)
            print(f"{utc_time(event.timestamp)}  {event.kind or '—'}  {event.action or '—'}  {event.details()}")
        if len(rows) < ACTIVITY_PAGE_SIZE or input("N for next page, Enter to return: ").strip().lower() != "n":
            return


def run_plain(*, workers: int = 1) -> None:
    client_factory = ClientSession()
    while True:
        print(FEATURE_MENU)
        choice = input("Choose a feature: ").strip()
        if choice == "0":
            return
        if choice == "1":
            try:
                with JobStore(state_path()) as store:
                    Terminal(store, workers=workers, client_factory=client_factory).run()
            except (OSError, ValueError, sqlite3.Error) as error:
                print(f"Could not open the progress store. {error}", file=sys.stderr)
        elif choice == "2":
            try:
                run_plain_logs(client_factory)
            except (ApiError, OSError, ValueError) as error:
                print(f"Could not load activity. {error}", file=sys.stderr)
        else:
            print("Choose one of the numbered options.")


def main() -> int:
    parser = ArgumentParser(description="Manage Cisco Secure Access internal networks in a terminal.")
    parser.add_argument("--plain", action="store_true", help="use the numbered menu on limited terminals")
    parser.add_argument("--workers", type=int, choices=range(1, MAX_WORKERS + 1), default=1,
                        help="initial number of workers per create or delete batch (default: 1)")
    args = parser.parse_args()
    if not sys.stdin.isatty():
        print("Run this tool in an interactive terminal.", file=sys.stderr)
        return 2

    if not args.plain:
        try:
            from secure_access.tui import InteractiveTerminal
        except ModuleNotFoundError as error:
            if error.name not in ("textual", "rich"):
                raise
            print("Install the terminal interface with pip install -r requirements.txt.", file=sys.stderr)
            return 1
        app = InteractiveTerminal(state_path(), workers=args.workers)
        try:
            app.run()
        finally:
            app.close_worker()
        return app.return_code or 0

    try:
        run_plain(workers=args.workers)
    except (EOFError, KeyboardInterrupt):
        print("\nExiting. Any unfinished job remains saved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
