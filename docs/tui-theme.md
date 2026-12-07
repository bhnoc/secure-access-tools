# BHNOC terminal theme

The TUI uses the BHNOC NOC Console as its design reference. The Textual palette in `secure_access/tui_theme.py` projects the supplied kit’s dark `tokens/shadcn-theme.css` and `tokens/noc-signal.css` colors from OKLCH to terminal sRGB.

| Kit role | Terminal use |
| --- | --- |
| Background, card, foreground, muted foreground | Neutral page, chrome, tables, copy, and headings |
| Primary and primary foreground | White primary buttons with dark labels |
| Ring | Teal keyboard focus on controls and tables |
| Active surface, foreground, and border | Selected rows with a visible mark and an underline for the active tab |
| Signal colors and destructive | Job state, log action, and failure labels with color and text |

`secure_access/tui.tcss` adapts the component spacing and borders to terminal cells. The terminal supplies a single monospaced font. The TUI bundles its color values, so the kit checkout is only needed when updating the projection.
