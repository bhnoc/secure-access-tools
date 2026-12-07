from __future__ import annotations

import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
import sqlite3
from threading import Event

from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.widgets import Button, ContentSwitcher, DataTable, Footer, Input, Label, ProgressBar, Select, Static, TabbedContent, TabPane
from textual.worker import Worker, WorkerState

from .activity_view import ActivityView
from .api import ApiError, ClientSession, RequestStopped, SecureAccess, request_admission
from .credentials import read_credentials, save_credentials, validate_credentials
from .csv_export import ExportResult, export_networks
from .csv_input import read_networks
from .jobs import MAX_WORKERS, STATE_LABELS, Item, Job, JobStore, delete_target_changed, run_job
from .tui_screens import Confirm, ExportDestination, InventoryTable, SitePicker, add_network_columns, network_cells
from .tui_theme import BHNOC_DARK, JOB_STATE_COLORS


CSV_HELP = "Use name and cidr. Set a batch association once for rows without an ID."


@dataclass
class SavedProgress:
    job: Job | None = None
    items: list[Item] = field(default_factory=list)
    counts: Counter[str] = field(init=False)
    next_index: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        self.counts = Counter(item.state for item in self.items)
        self.advance()

    def advance(self) -> None:
        while self.next_index < len(self.items) and self.items[self.next_index].state not in ("pending", "in_flight"):
            self.next_index += 1

    def update(self, item: Item) -> None:
        index = item.number - 1
        self.counts[self.items[index].state] -= 1
        self.counts[item.state] += 1
        self.items[index] = item
        if item.state in ("pending", "in_flight"):
            self.next_index = min(self.next_index, index)
        else:
            self.advance()

    @property
    def next_item(self) -> Item | None:
        return self.items[self.next_index] if self.next_index < len(self.items) else None


class ProgressChanged(Message):
    def __init__(self, progress: SavedProgress):
        super().__init__()
        self.progress = progress


class ItemSaved(Message):
    def __init__(self, job_id: int, item: Item):
        super().__init__()
        self.job_id = job_id
        self.item = item


class ProgressStatus(Message):
    def __init__(self, note: str):
        super().__init__()
        self.note = note


class InteractiveTerminal(App):
    TITLE = "Cisco Secure Access"
    CSS_PATH = "tui.tcss"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("f1", "tab('inventory')", "Networks"),
        Binding("f2", "tab('import')", "Import"),
        Binding("f3", "tab('progress')", "Progress"),
        Binding("f4", "tab('credentials')", "API key"),
        Binding("f10", "main_menu", "Main menu"),
        Binding("ctrl+q", "close_session", "Quit", priority=True),
        Binding("ctrl+c", "close_session", "Quit", show=False, priority=True),
    ]

    def __init__(
        self,
        path: Path,
        *,
        credential_reader=read_credentials,
        credential_writer=save_credentials,
        client_factory=None,
        workers: int = 1,
    ):
        super().__init__()
        self.register_theme(BHNOC_DARK)
        self.theme = BHNOC_DARK.name
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="secure-access")
        self.store = JobStore(path, on_checkpoint=self.checkpoint_saved)
        self.store_open = False
        self.credential_reader = credential_reader
        self.credential_writer = credential_writer
        self.client_factory = client_factory if client_factory is not None else ClientSession()
        self.client = None
        self.initial_workers = workers

        self.pause_requested = Event()
        self.shutdown_requested = Event()
        self.busy = False
        self.running_job = False
        self.ready = False
        self.networks: list[dict] | None = None
        self.selected: set[int] = set()
        self.csv_rows: list[dict] = []
        self.validated_import: tuple[str, str] | None = None
        self.progress = SavedProgress()

    def compose(self) -> ComposeResult:
        with Horizontal(id="masthead"):
            yield Static("Cisco Secure Access", id="app-title")
            yield Static("Main menu", id="surface-title")
            yield Button("Main menu", id="home-nav")
        with ContentSwitcher(initial="main-menu", id="features"):
            with Vertical(id="main-menu", classes="feature-menu"):
                yield Static("Choose a feature", classes="feature-heading")
                yield Button("Network management", id="open-networks", variant="primary")
                yield Static("List, back up, import and remove internal networks.", classes="hint")
                yield Button("Log viewer", id="open-logs")
                yield Static("Search the last 15 minutes of activity.", classes="hint")
            yield from self.compose_network_management()
            yield ActivityView(id="log-viewer")
        yield Static("", id="status", markup=False)
        yield Footer()

    def compose_network_management(self) -> ComposeResult:
        with TabbedContent(initial="inventory", id="network-management"):
            with TabPane("Networks", id="inventory"):
                with Horizontal(classes="toolbar"):
                    yield Button("Refresh", id="refresh", variant="primary")
                    yield Button("Remove selected", id="remove-selected")
                    yield Button("Remove all", id="remove-all", variant="error")
                with Horizontal(classes="toolbar"):
                    yield Input(placeholder="Filter networks", id="inventory-filter")
                    yield Button("Export all to CSV", id="export-all")
                yield InventoryTable(marked=self.selected, id="inventory-table", cursor_type="row", zebra_stripes=True)
                yield Static("Refresh to load networks.", id="inventory-info", classes="hint", markup=False)
            with TabPane("Import CSV", id="import"):
                with Horizontal(classes="toolbar"):
                    yield Button("Validate CSV", id="validate-csv", variant="primary")
                    yield Button("Create networks", id="create")
                yield Input(placeholder="CSV file path", id="csv-path")
                with Horizontal(classes="toolbar"):
                    yield Input(placeholder="Batch association (e.g. siteId=1234)", id="csv-association")
                    yield Button("Pick site", id="pick-site")
                yield DataTable(id="csv-table", cursor_type="row", zebra_stripes=True)
                yield Static(CSV_HELP, id="csv-info", classes="hint", markup=False)
            with TabPane("Progress", id="progress"):
                with Horizontal(classes="toolbar"):
                    yield Button("Resume", id="resume", variant="primary")
                    yield Button("Pause", id="pause")
                    yield Button("Skip next", id="skip")
                with Horizontal(id="batch-worker-settings", classes="toolbar"):
                    yield Label("Batch workers")
                    yield Select(
                        ((f"{count} worker" if count == 1 else f"{count} workers", count)
                         for count in range(1, MAX_WORKERS + 1)),
                        value=self.initial_workers, allow_blank=False, id="batch-workers",
                    )
                yield Static("No saved jobs.", id="job-summary", classes="hint", markup=False)
                yield ProgressBar(total=1, show_eta=False, id="job-bar")
                yield DataTable(
                    id="progress-table", cursor_type="row", zebra_stripes=True, cursor_foreground_priority="renderable"
                )
                yield Static("", id="item-note", classes="hint", markup=False)
            with TabPane("Credentials", id="credentials"):
                with VerticalScroll(id="vault-form"):
                    yield Label("API key ID", classes="field-label")
                    yield Input(password=True, id="key-id")
                    yield Label("API key secret", classes="field-label")
                    yield Input(password=True, id="key-secret")
                    yield Static("Credentials are stored in your system vault.", classes="hint")
                    yield Button("Save and refresh", id="save-key", variant="primary")
    def on_mount(self) -> None:
        self.query_one("#home-nav", Button).display = False
        self.query_one("#job-bar", ProgressBar).display = False
        table = self.query_one("#inventory-table", DataTable)
        table.add_column("PICK", key="pick", width=4)
        add_network_columns(table, origin=True)
        add_network_columns(self.query_one("#csv-table", DataTable))

        table = self.query_one("#progress-table", DataTable)
        for key, heading, width in (
            ("number", "#", 3), ("state", "STATUS", 18), ("name", "NETWORK", 24),
            ("subnet", "SUBNET", 19), ("note", "RESULT", 35),
        ):
            table.add_column(heading, key=key, width=width)
        self.sync_controls()
        self.query_one("#open-networks", Button).focus()

    @on(Button.Pressed, "#open-networks")
    def open_network_management(self) -> None:
        self.set_feature("network-management", "Internal networks")
        if not self.ready:
            work = self.read_progress if self.store_open else self.open_workspace
            self.submit("Opening local progress…", work, self.workspace_opened)
        elif self.progress.next_item:
            self.show_status("An unfinished job is saved. Open Progress to resume.")
        elif self.networks is not None:
            self.show_status(f"{len(self.networks)} internal networks loaded.")

    @on(Button.Pressed, "#open-logs")
    def open_log_viewer(self) -> None:
        self.set_feature("log-viewer", "Log viewer")
        self.query_one(ActivityView).search()

    @on(ActivityView.PageRequested)
    def load_activity_page(self, request: ActivityView.PageRequested) -> None:
        view = self.query_one(ActivityView)
        self.submit(
            "Loading Cisco activity…",
            lambda: self.get_client().list_activity(request.query, request.offset),
            lambda rows: self.show_status(view.show_page(request.query, request.offset, rows)),
        )

    @on(ActivityView.InvalidSearch)
    def invalid_activity_search(self, event: ActivityView.InvalidSearch) -> None:
        self.show_status(event.reason, error=True)

    @on(Button.Pressed, "#home-nav")
    def action_main_menu(self) -> None:
        if self.busy or len(self.screen_stack) != 1:
            return
        self.set_feature("main-menu", "Main menu")
        self.show_status("")
        self.call_after_refresh(self.query_one("#open-networks", Button).focus)

    def set_feature(self, feature: str, title: str) -> None:
        self.set_focus(None)
        self.query_one("#features", ContentSwitcher).current = feature
        self.query_one("#surface-title", Static).update(title)
        self.query_one("#home-nav", Button).display = feature != "main-menu"
        self.refresh_bindings()

    def open_workspace(self) -> SavedProgress:
        self.store.__enter__()
        self.store_open = True
        return self.read_progress()

    def workspace_opened(self, progress: SavedProgress) -> None:
        self.ready = True
        self.render_progress(progress)
        if progress.next_item:
            self.get_tabs().active = "progress"
            self.show_status("An unfinished job is saved. Review it before resuming.")
        else:
            self.refresh_inventory()

    def close_worker(self) -> None:
        self.shutdown_requested.set()
        self.pause_requested.set()
        try:
            self.executor.submit(self.close_workspace).result()
        finally:
            self.executor.shutdown()

    def close_workspace(self) -> None:
        if self.store_open:
            self.store.__exit__(None, None, None)
            self.store_open = False

    def get_client(self) -> SecureAccess:
        if self.client is None:
            credentials = self.credential_reader()
            if credentials is None:
                raise ValueError("Open Credentials to save an API key.")
            self.client = self.client_factory(credentials)
        return self.client

    def submit(self, message, work, completed) -> None:
        if self.busy:
            return
        self.busy = True
        self.show_status(message)
        self.sync_controls()
        self.run_worker(self.perform(work, completed), exit_on_error=False)

    async def perform(self, work, completed) -> None:
        def cancellable_work():
            with request_admission(self.shutdown_requested.is_set):
                return work()

        try:
            result = await asyncio.get_running_loop().run_in_executor(self.executor, cancellable_work)
        except RequestStopped:
            return
        except (ApiError, OSError, ValueError, sqlite3.Error) as error:
            self.busy = False
            self.running_job = False
            self.sync_controls()
            self.show_status(str(error), error=True)
        else:
            self.busy = False
            self.running_job = False
            self.sync_controls()
            completed(result)
            if len(self.screen_stack) == 1:
                self.sync_controls()

    @on(Worker.StateChanged)
    def worker_state_changed(self, event: Worker.StateChanged) -> None:
        if event.state is WorkerState.ERROR:
            self.busy = False
            self.running_job = False
            self.sync_controls()
            self.show_status("An unexpected error stopped the operation. Check saved progress before resuming.", error=True)

    def show_status(self, text: str, *, error: bool = False) -> None:
        status = self.query_one("#status", Static)
        status.update(text)
        status.set_class(error, "error")

    def sync_controls(self) -> None:
        available = self.ready and not self.busy
        idle = available and not self.progress.next_item
        states = {
            "refresh": available,
            "remove-selected": idle and bool(self.selected),
            "remove-all": idle and bool(self.networks),
            "export-all": available,
            "validate-csv": available,
            "pick-site": available,
            "create": idle and bool(self.csv_rows),
            "resume": available and self.progress.next_item is not None,
            "skip": available and self.progress.next_item is not None,
            "pause": self.running_job and not self.pause_requested.is_set(),
            "save-key": available,
            "home-nav": not self.busy,
        }
        for button_id, enabled in states.items():
            self.query_one(f"#{button_id}", Button).disabled = not enabled
        self.query_one("#batch-workers", Select).disabled = not available
        self.query_one(ActivityView).set_busy(self.busy)

    def get_tabs(self) -> TabbedContent:
        return self.query_one(TabbedContent)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action not in ("tab", "main_menu"):
            return super().check_action(action, parameters)
        feature = self.query_one("#features", ContentSwitcher).current
        return feature == "network-management" if action == "tab" else feature != "main-menu"

    def action_tab(self, name: str) -> None:
        if len(self.screen_stack) == 1:
            self.get_tabs().active = name

    def action_close_session(self) -> None:
        if self.running_job:
            self.request_pause()
        else:
            self.shutdown_requested.set()
            self.exit()

    @on(Button.Pressed, "#refresh")
    def refresh_inventory(self) -> None:
        self.submit("Loading internal networks from Cisco…", lambda: self.get_client().list_networks(), self.inventory_loaded)

    def inventory_loaded(self, networks: list[dict]) -> None:
        self.networks = networks
        self.selected.clear()
        self.render_inventory()
        self.show_status(f"Cisco returned {len(networks)} internal networks.")

    @on(Button.Pressed, "#export-all")
    def choose_export_destination(self) -> None:
        self.push_screen(
            ExportDestination(),
            lambda path: self.call_after_refresh(self.export_inventory, Path(path)) if path else None,
        )

    def export_inventory(self, destination: Path) -> None:
        def backup():
            networks = self.get_client().list_networks()
            return export_networks(destination, networks), networks

        self.submit("Fetching the full inventory for export…", backup, self.inventory_exported)

    def inventory_exported(self, outcome: tuple[ExportResult, list[dict]]) -> None:
        result, networks = outcome
        previous = {network["originId"]: network for network in self.networks or []}
        selected_count = len(self.selected)
        self.selected.intersection_update(
            network["originId"] for network in networks
            if network["originId"] in previous and not delete_target_changed(previous[network["originId"]], network)
        )
        self.networks = networks
        self.render_inventory()
        cleared = selected_count - len(self.selected)
        note = f" Cleared {cleared} selections for changed or missing networks." if cleared else ""
        self.show_status(result.summary() + note)

    @on(Input.Changed, "#inventory-filter")
    def render_inventory(self) -> None:
        table = self.query_one("#inventory-table", DataTable)
        search = self.query_one("#inventory-filter", Input).value.strip().casefold()
        previous = table.cursor_row
        table.clear()
        shown = 0
        for network in self.networks or []:
            origin = network["originId"]
            cells = (*network_cells(network), str(origin))
            if search and not any(search in str(cell).casefold() for cell in cells):
                continue
            mark = Text("[x]" if origin in self.selected else "[ ]")
            table.add_row(mark, *cells, key=str(origin))
            shown += 1
        table.move_cursor(row=min(previous, max(0, shown - 1)), scroll=False)
        self.update_inventory_info(shown)

    def update_inventory_info(self, shown: int) -> None:
        if self.networks is None:
            caption = "Refresh to load networks."
        elif not self.networks:
            caption = "Cisco returned no internal networks."
        else:
            caption = f"{shown} of {len(self.networks)} shown · {len(self.selected)} selected · Space or Enter to mark"
        self.query_one("#inventory-info", Static).update(caption)

    @on(DataTable.RowSelected, "#inventory-table")
    def toggle_network(self, event: DataTable.RowSelected) -> None:
        origin = int(event.row_key.value)
        self.selected.symmetric_difference_update({origin})
        event.data_table.update_cell(event.row_key, "pick", Text("[x]" if origin in self.selected else "[ ]"))
        self.update_inventory_info(event.data_table.row_count)
        self.sync_controls()

    @on(Button.Pressed, "#remove-selected")
    @on(Button.Pressed, "#remove-all")
    def preview_delete(self, event: Button.Pressed) -> None:
        delete_all = event.button.id == "remove-all"
        selected = [network for network in self.networks or [] if delete_all or network["originId"] in self.selected]
        if not selected:
            return
        command = f"DELETE ALL {len(selected)}" if delete_all else f"DELETE {len(selected)}"
        title = "Remove all internal networks" if delete_all else "Remove selected internal networks"
        self.push_screen(
            Confirm(title, command, "Remove networks", networks=selected, dangerous=True),
            lambda confirmed: self.start_job("delete", selected) if confirmed else None,
        )

    @on(Input.Changed, "#csv-path")
    @on(Input.Changed, "#csv-association")
    def invalidate_csv(self) -> None:
        if self.validated_import is not None and self.csv_inputs() != self.validated_import:
            self.set_csv_rows(None, [])
            self.sync_controls()

    @on(Button.Pressed, "#pick-site")
    def pick_site(self) -> None:
        self.submit("Loading Secure Access sites…", lambda: self.get_client().list_sites(), self.show_site_picker)

    def show_site_picker(self, sites: list[dict]) -> None:
        if not sites:
            self.show_status("Cisco returned no sites. You can enter a batch association directly.")
            return
        self.show_status(f"Loaded {len(sites)} sites from Cisco.")
        self.push_screen(SitePicker(sites), self.apply_site)

    def apply_site(self, site_id: int | None) -> None:
        if site_id is not None:
            field = self.query_one("#csv-association", Input)
            field.value = f"siteId={site_id}"
            self.show_status(f"Site {site_id} selected. Validate the CSV to apply it to the batch.")

    def csv_inputs(self) -> tuple[str, str]:
        return (
            self.query_one("#csv-path", Input).value.strip(),
            self.query_one("#csv-association", Input).value.strip(),
        )

    @on(Button.Pressed, "#validate-csv")
    @on(Input.Submitted, "#csv-path")
    @on(Input.Submitted, "#csv-association")
    def validate_csv(self) -> None:
        options = self.csv_inputs()
        path, association = options
        if not self.ready or self.busy:
            return
        if not path:
            self.show_status("Enter a CSV file path.", error=True)
            return
        self.set_csv_rows(None, [])

        def load():
            with Path(path).expanduser().open(encoding="utf-8-sig", newline="") as source:
                return read_networks(source, batch_association=association)

        def loaded(rows):
            if self.csv_inputs() == options:
                self.set_csv_rows(options, rows)
                self.show_status(f"Validated {len(rows)} CSV rows.")

        self.submit("Validating CSV…", load, loaded)

    def set_csv_rows(self, options: tuple[str, str] | None, rows: list[dict]) -> None:
        self.validated_import = options
        self.csv_rows = rows
        table = self.query_one("#csv-table", DataTable)
        table.clear()
        table.add_rows(network_cells(row) for row in rows)
        caption = f"{len(rows)} validated CSV rows" if rows else CSV_HELP
        self.query_one("#csv-info", Static).update(caption)

    @on(Button.Pressed, "#create")
    def preview_create(self) -> None:
        if self.validated_import is None or self.validated_import != self.csv_inputs():
            self.show_status("Validate the CSV again before creating networks.", error=True)
            return
        rows = self.csv_rows
        self.push_screen(
            Confirm(f"Create {len(rows)} internal networks", "CREATE", "Create networks", networks=rows),
            lambda confirmed: self.start_job("create", rows) if confirmed else None,
        )

    def start_job(self, action: str, rows: list[dict]) -> None:
        # Let the underlying screen restore focus before switching to Progress.
        self.call_after_refresh(self.begin_job, (action, rows))

    @on(Button.Pressed, "#resume")
    def resume_job(self) -> None:
        self.begin_job()

    def begin_job(self, start: tuple[str, list[dict]] | None = None, *, approved: tuple[int, int] | None = None) -> None:
        workers = int(self.query_one("#batch-workers", Select).value)
        self.pause_requested.clear()
        self.running_job = True
        self.networks = None
        self.selected.clear()
        self.render_inventory()

        def execute():
            needs_retry = None

            def approve_retry():
                nonlocal needs_retry
                job, item = self.store.active(), self.store.next_item()
                needs_retry = (job.id, item.number)
                return needs_retry == approved

            run_job(
                self.store, self.get_client(),
                emit=lambda note: self.post_message(ProgressStatus(note)),
                approve_retry=approve_retry,
                should_pause=self.pause_requested.is_set,
                workers=workers,
                start=start,
            )
            return None if needs_retry == approved else needs_retry

        self.submit("Opening saved job…", execute, self.job_finished)
        self.call_after_refresh(self.focus_progress)

    def focus_progress(self) -> None:
        if len(self.screen_stack) == 1:
            self.set_focus(None)
            self.get_tabs().active = "progress"
            self.query_one("#progress-table", DataTable).focus()

    def job_finished(self, retry: tuple[int, int] | None) -> None:
        if retry is not None and not self.pause_requested.is_set():
            self.push_screen(
                Confirm(
                    "Verify the previous create", "RETRY", "Retry create",
                    hint="Cisco has no visible match. Check the portal before retrying to avoid a duplicate.",
                ),
                lambda confirmed: self.begin_job(approved=retry) if confirmed else self.show_status("Job paused. Progress is saved."),
            )

    @on(Button.Pressed, "#pause")
    def request_pause(self) -> None:
        self.pause_requested.set()
        self.show_status("Pausing while requests already sent finish…")
        self.sync_controls()

    @on(Button.Pressed, "#skip")
    def preview_skip(self) -> None:
        item = self.progress.next_item
        if item is None:
            return
        hint = "The previous write outcome is unknown. Check Cisco before skipping." if item.state == "in_flight" else ""
        self.push_screen(
            Confirm(f"Skip operation {item.number}", "SKIP", "Skip operation", networks=[item.network], hint=hint),
            lambda confirmed: self.submit("Saving the skip…", self.skip_operation, self.skipped) if confirmed else None,
        )

    def skip_operation(self) -> None:
        self.store.skip_next()

    def skipped(self, _result) -> None:
        self.show_status("Operation skipped.")

    def read_progress(self) -> SavedProgress:
        job = self.store.latest()
        return SavedProgress(job, self.store.items(job.id) if job else [])

    def checkpoint_saved(self, job: Job, item: Item | None) -> None:
        if item is None:
            self.post_message(ProgressChanged(self.read_progress()))
        else:
            self.post_message(ItemSaved(job.id, item))

    @on(ProgressChanged)
    def update_progress(self, message: ProgressChanged) -> None:
        self.render_progress(message.progress)

    @on(ProgressStatus)
    def update_progress_status(self, message: ProgressStatus) -> None:
        self.show_status(message.note)

    @on(ItemSaved)
    def update_saved_item(self, message: ItemSaved) -> None:
        if self.progress.job is None or self.progress.job.id != message.job_id:
            return
        item = message.item
        self.progress.update(item)
        table = self.query_one("#progress-table", DataTable)
        key = str(item.number)
        table.update_cell(key, "state", Text(STATE_LABELS[item.state], style=JOB_STATE_COLORS[item.state]))
        table.update_cell(key, "note", Text(item.note))
        self.update_progress_summary(table)

    def render_progress(self, progress: SavedProgress) -> None:
        self.progress = progress
        if progress.job is None:
            return
        table = self.query_one("#progress-table", DataTable)
        table.clear()
        for item in progress.items:
            key = str(item.number)
            status = Text(STATE_LABELS[item.state], style=JOB_STATE_COLORS[item.state])
            name, subnet, _ = network_cells(item.network)
            table.add_row(key, status, name, subnet, Text(item.note), key=key)
        self.update_progress_summary(table)

    def update_progress_summary(self, table: DataTable) -> None:
        progress = self.progress
        counts = progress.counts
        done = counts["done"] + counts["skipped"]
        details = " · ".join(f"{STATE_LABELS[state]} {counts[state]}" for state in STATE_LABELS)
        self.query_one("#job-summary", Static).update(f"Job {progress.job.id} · {progress.job.action.title()} · {details}")
        bar = self.query_one("#job-bar", ProgressBar)
        bar.display = True
        bar.update(total=len(progress.items), progress=done)
        self.render_item_note(table.cursor_row)
        self.sync_controls()

    @on(DataTable.RowHighlighted, "#progress-table")
    def highlight_item(self, event: DataTable.RowHighlighted) -> None:
        self.render_item_note(event.cursor_row)

    def render_item_note(self, row: int) -> None:
        if 0 <= row < len(self.progress.items):
            item = self.progress.items[row]
            self.query_one("#item-note", Static).update(item.note or STATE_LABELS[item.state])

    @on(Button.Pressed, "#save-key")
    @on(Input.Submitted, "#key-secret")
    def save_key(self) -> None:
        if not self.ready or self.busy:
            return
        key = self.query_one("#key-id", Input)
        secret = self.query_one("#key-secret", Input)
        try:
            credential = validate_credentials(key.value.strip(), secret.value.strip())
        except ValueError as error:
            self.show_status(str(error), error=True)
            return
        key.clear()
        secret.clear()

        def save():
            job = self.store.active()
            previous_key = self.client.fingerprint if self.client is not None else None
            self.credential_writer(credential, job.fingerprint if job else None)
            self.client = self.client_factory(credential)
            return previous_key is not None and previous_key != credential.fingerprint

        def saved(key_changed):
            if key_changed:
                self.clear_key_scoped_views()
            self.get_tabs().active = "inventory"
            self.refresh_inventory()

        self.submit("Saving credentials to the system vault…", save, saved)

    def clear_key_scoped_views(self) -> None:
        self.networks = None
        self.selected.clear()
        self.query_one("#inventory-filter", Input).clear()
        self.render_inventory()
        self.query_one("#csv-association", Input).clear()
        self.set_csv_rows(None, [])
        self.query_one(ActivityView).reset()
