"""Textual color roles derived from the BHNOC kit's dark OKLCH tokens."""

from textual.theme import Theme


PAGE = "#0a0a0a"
CARD = "#171717"
FOREGROUND = "#fafafa"
MUTED = "#a1a1a1"
TEAL = "#26e4b0"
AMBER = "#f9b227"
CYAN = "#51c5fd"
DESTRUCTIVE = "#ff6467"
ACTIVE_SURFACE = "#163027"
ACTIVE_FOREGROUND = "#bbead9"

BHNOC_DARK = Theme(
    name="bhnoc-dark",
    primary="#ffffff",
    secondary="#262626",
    accent="#404040",
    foreground=FOREGROUND,
    background=PAGE,
    surface=CARD,
    panel=CARD,
    success=TEAL,
    warning=AMBER,
    error=DESTRUCTIVE,
    dark=True,
    variables={
        "noc-muted": MUTED,
        "noc-danger-wash": "#3a1c1e",
        "noc-line": "#2e2e2e",
        "noc-input-edge": "#3a3a3a",
        "noc-ring": TEAL,
        "noc-primary-foreground": PAGE,
        "noc-primary-hover": "#e8e8e8",
        "noc-destructive-hover": "#ff7476",
        "noc-active-surface": ACTIVE_SURFACE,
        "noc-active-foreground": ACTIVE_FOREGROUND,
        "noc-active-edge": "#389376",
    },
)

ACTIVITY_ACTION_COLORS = {"allowed": TEAL, "blocked": DESTRUCTIVE, "warn": AMBER, "detected": CYAN}
JOB_STATE_COLORS = {"done": TEAL, "in_flight": AMBER, "pending": MUTED, "skipped": MUTED}
