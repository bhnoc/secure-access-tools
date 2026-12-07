from __future__ import annotations

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.widgets import Button, DataTable, Input, Select, Static

from .activity import ACTIVITY_ACTIONS, ACTIVITY_PAGE_SIZE, ActivityEvent, ActivityQuery, utc_time
from .tui_theme import ACTIVITY_ACTION_COLORS


class ActivityView(Vertical):
    """Show one page of the currently applied Cisco Activity search."""

    class PageRequested(Message):
        def __init__(self, query: ActivityQuery, offset: int):
            super().__init__()
            self.query = query
            self.offset = offset

    class InvalidSearch(Message):
        def __init__(self, reason: str):
            super().__init__()
            self.reason = reason

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.activity_query: ActivityQuery | None = None
        self.current_offset = 0
        self.events: list[ActivityEvent] = []
        self.has_next = False
        self.busy = False

    def compose(self) -> ComposeResult:
        with Horizontal(classes="toolbar", id="activity-filters"):
            yield Input(placeholder="IP address", id="activity-ip")
            yield Select(ACTIVITY_ACTIONS, allow_blank=False, value="", id="activity-action")
            yield Button("Search", variant="primary", id="activity-search")
        with Horizontal(classes="toolbar"):
            yield Button("Previous", id="activity-previous", disabled=True)
            yield Button("Next", id="activity-next", disabled=True)
        yield Static("Last 15 minutes", id="activity-window", classes="hint", markup=False)
        yield DataTable(id="activity-table", cursor_type="row", zebra_stripes=True, cursor_foreground_priority="renderable")
        yield Static("", id="activity-detail", classes="hint", markup=False)

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        for title, width in (("UTC", 8), ("TYPE", 10), ("ACTION", 12), ("SOURCE IP", 16), ("DESTINATION", 24)):
            table.add_column(title, width=width)

    @property
    def search_filters(self) -> tuple[str, str]:
        ip = self.query_one("#activity-ip", Input).value.strip()
        action = self.query_one("#activity-action", Select).value
        return ip, str(action)

    @on(Button.Pressed, "#activity-search")
    @on(Input.Submitted, "#activity-ip")
    def search(self) -> None:
        if self.busy:
            return
        try:
            query = ActivityQuery.recent(*self.search_filters)
        except ValueError as error:
            self.post_message(self.InvalidSearch(str(error)))
        else:
            self.post_message(self.PageRequested(query, 0))

    @on(Button.Pressed, "#activity-previous")
    @on(Button.Pressed, "#activity-next")
    def change_page(self, event: Button.Pressed) -> None:
        if self.activity_query is not None:
            direction = 1 if event.button.id == "activity-next" else -1
            self.post_message(self.PageRequested(
                self.activity_query, self.current_offset + direction * ACTIVITY_PAGE_SIZE
            ))

    @on(Input.Changed, "#activity-ip")
    @on(Select.Changed, "#activity-action")
    def update_buttons(self) -> None:
        applied = self.activity_query
        current_filters = applied is not None and self.search_filters == (applied.ip, applied.verdict)
        can_page = current_filters and not self.busy
        self.query_one("#activity-search", Button).disabled = self.busy
        self.query_one("#activity-previous", Button).disabled = not (can_page and self.current_offset > 0)
        self.query_one("#activity-next", Button).disabled = not (can_page and self.has_next)

    def set_busy(self, busy: bool) -> None:
        self.busy = busy
        self.query_one("#activity-ip", Input).disabled = busy
        self.query_one("#activity-action", Select).disabled = busy
        self.update_buttons()

    def show_page(self, query: ActivityQuery, offset: int, rows: list[dict]) -> str:
        if not rows and offset > self.current_offset and query == self.activity_query:
            self.has_next = False
            self.update_buttons()
            return "No more events in this search."

        self.activity_query = query
        self.current_offset = offset
        self.events = [ActivityEvent.from_record(row) for row in rows]
        self.has_next = len(rows) == ACTIVITY_PAGE_SIZE
        self.query_one("#activity-ip", Input).value = query.ip
        table = self.query_one(DataTable)
        table.clear()
        table.add_rows(
            (utc_time(event.timestamp), Text(event.kind or "—"),
             Text(event.action or "—", style=ACTIVITY_ACTION_COLORS.get(event.action.casefold(), "")),
             Text(event.source or "—"), Text(event.destination or "—"))
            for event in self.events
        )
        start, end = utc_time(query.start_ms), utc_time(query.end_ms)
        matches = f"Rows {offset + 1}–{offset + len(rows)}" if rows else "No matching events"
        self.query_one("#activity-window", Static).update(f"Last 15 minutes · {start}–{end} UTC · {matches}")
        self.show_detail(0)
        self.update_buttons()
        return f"Loaded {len(rows)} events from Cisco." if rows else "No events matched this search."

    def reset(self) -> None:
        self.activity_query = None
        self.current_offset = 0
        self.events.clear()
        self.has_next = False
        self.query_one("#activity-ip", Input).clear()
        self.query_one("#activity-action", Select).value = ""
        self.query_one("#activity-table", DataTable).clear()
        self.query_one("#activity-window", Static).update("Last 15 minutes")
        self.show_detail(-1)
        self.update_buttons()

    @on(DataTable.RowHighlighted, "#activity-table")
    def highlight_event(self, event: DataTable.RowHighlighted) -> None:
        self.show_detail(event.cursor_row)

    def show_detail(self, row: int) -> None:
        detail = self.events[row].details() if 0 <= row < len(self.events) else ""
        self.query_one("#activity-detail", Static).update(detail)
