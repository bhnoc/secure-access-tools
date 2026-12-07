from __future__ import annotations

from datetime import date

from rich.style import Style
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.coordinate import Coordinate
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, OptionList, Static
from textual.widgets.option_list import Option

from .jobs import network_label
from .networks import ASSOCIATIONS, display_name
from .tui_theme import ACTIVE_FOREGROUND, ACTIVE_SURFACE


ASSOCIATION_NAMES = {"siteId": "Site", "networkId": "Network", "tunnelId": "Tunnel"}


def network_cells(network: dict) -> tuple[Text, str, str]:
    target = ", ".join(f"{ASSOCIATION_NAMES[key]} {network[key]}" for key in ASSOCIATIONS if network.get(key))
    return (
        Text(display_name(network)),
        f"{network['ipAddress']}/{network['prefixLength']}",
        target or "—",
    )


def add_network_columns(table: DataTable, *, origin: bool = False) -> None:
    table.add_column("NAME", width=22)
    table.add_column("SUBNET", width=18)
    table.add_column("ASSOCIATION", width=13)
    if origin:
        table.add_column("ORIGIN ID", width=10)


class InventoryTable(DataTable):
    BINDINGS = [Binding("space", "select_cursor", "Select row", show=False)]

    def __init__(self, *, marked: set[int], **kwargs):
        super().__init__(**kwargs)
        self.marked = marked

    def _get_row_style(self, row_index: int, base_style: Style) -> Style:
        # Textual's cursor follows focus. The row style keeps saved selections visible off the cursor.
        style = super()._get_row_style(row_index, base_style)
        if self.is_valid_row_index(row_index):
            key = self.coordinate_to_cell_key(Coordinate(row_index, 0)).row_key.value
            if key is not None and int(key) in self.marked:
                return style + Style(color=ACTIVE_FOREGROUND, bgcolor=ACTIVE_SURFACE)
        return style


class SitePicker(ModalScreen[int | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel", show=False)]

    def __init__(self, sites: list[dict]):
        super().__init__()
        self.sites = sorted(
            ((display_name(site), str(site["siteId"])) for site in sites),
            key=lambda item: (item[0].casefold(), item[1]),
        )

    def compose(self) -> ComposeResult:
        with Vertical(id="site-panel"):
            yield Static("Pick a site for the batch", id="site-title")
            yield Input(placeholder="Filter by site name or ID", id="site-filter")
            yield OptionList(id="site-list")
            yield Static("", id="site-count", classes="hint", markup=False)
            with Horizontal(classes="toolbar"):
                yield Button("Cancel", id="cancel-site")

    def on_mount(self) -> None:
        self.filter_sites()
        self.query_one("#site-filter", Input).focus()

    @on(Input.Changed, "#site-filter")
    def filter_sites(self) -> None:
        term = self.query_one("#site-filter", Input).value.strip().casefold()
        choices = [(name, site_id) for name, site_id in self.sites if term in name.casefold() or term in site_id]
        options = self.query_one("#site-list", OptionList)
        options.clear_options()
        options.add_options(Option(Text(f"{name} · Site ID {site_id}"), id=site_id) for name, site_id in choices)
        if choices:
            options.highlighted = 0
        self.query_one("#site-count", Static).update(
            f"{len(choices)} of {len(self.sites)} sites · Enter to select" if choices else "No matching sites."
        )

    @on(Input.Submitted, "#site-filter")
    def focus_sites(self) -> None:
        options = self.query_one("#site-list", OptionList)
        if options.option_count:
            options.focus()

    @on(OptionList.OptionSelected, "#site-list")
    def select_site(self, event: OptionList.OptionSelected) -> None:
        if event.option_id is not None:
            self.dismiss(int(event.option_id))

    @on(Button.Pressed, "#cancel-site")
    def action_cancel(self) -> None:
        self.dismiss(None)


class ExportDestination(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel", show=False)]

    def compose(self) -> ComposeResult:
        with Vertical(id="export-panel"):
            yield Static("Export all internal networks", id="export-title")
            yield Static("Choose a new CSV file to save the current inventory.", classes="hint")
            yield Input(value=f"~/internal-networks-{date.today().isoformat()}.csv", id="export-path")
            with Horizontal(classes="toolbar"):
                yield Button("Cancel", id="cancel-export")
                yield Button("Export CSV", id="save-export", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#export-path", Input).focus()

    @on(Input.Changed, "#export-path")
    def update_destination(self, event: Input.Changed) -> None:
        self.query_one("#save-export", Button).disabled = not event.value.strip()

    @on(Button.Pressed, "#save-export")
    @on(Input.Submitted, "#export-path")
    def save(self) -> None:
        destination = self.query_one("#export-path", Input).value.strip()
        if destination:
            self.dismiss(destination)

    @on(Button.Pressed, "#cancel-export")
    def action_cancel(self) -> None:
        self.dismiss(None)


class Confirm(ModalScreen[bool]):
    BINDINGS = [Binding("escape", "cancel", "Cancel", show=False)]

    def __init__(
        self,
        title: str,
        command: str,
        button: str,
        *,
        networks: list[dict] | None = None,
        hint: str = "",
        dangerous: bool = False,
    ):
        super().__init__()
        self.heading = title
        self.command = command
        self.button = button
        self.networks = networks or []
        self.hint = hint
        self.dangerous = dangerous

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm-panel"):
            yield Static(self.heading, id="confirm-title", markup=False)
            if self.hint:
                yield Static(self.hint, classes="hint", markup=False)
            if self.networks:
                yield DataTable(id="confirmation-networks", cursor_type="row", zebra_stripes=True)
                yield Static(network_label(self.networks[0]), id="confirmation-detail", classes="hint", markup=False)
            yield Static(f"Type {self.command} to confirm.", classes="hint", markup=False)
            yield Input(placeholder=self.command, id="phrase")
            with Horizontal(classes="toolbar"):
                yield Button("Cancel", id="cancel-action")
                yield Button(self.button, id="confirm-action", variant="error" if self.dangerous else "primary", disabled=True)

    def on_mount(self) -> None:
        if self.networks:
            table = self.query_one("#confirmation-networks", DataTable)
            add_network_columns(table, origin=self.dangerous)
            for network in self.networks:
                cells = network_cells(network)
                if self.dangerous:
                    cells += (str(network.get("originId", "—")),)
                table.add_row(*cells)
        self.query_one("#phrase", Input).focus()

    @on(DataTable.RowHighlighted, "#confirmation-networks")
    def highlight_network(self, event: DataTable.RowHighlighted) -> None:
        self.query_one("#confirmation-detail", Static).update(network_label(self.networks[event.cursor_row]))

    @on(Input.Changed, "#phrase")
    def update_confirmation(self, event: Input.Changed) -> None:
        self.query_one("#confirm-action", Button).disabled = event.value.strip() != self.command

    @on(Button.Pressed, "#confirm-action")
    @on(Input.Submitted, "#phrase")
    def confirm(self) -> None:
        if self.query_one("#phrase", Input).value.strip() == self.command:
            self.dismiss(True)

    @on(Button.Pressed, "#cancel-action")
    def action_cancel(self) -> None:
        self.dismiss(False)
