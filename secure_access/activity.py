from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address


ACTIVITY_PAGE_SIZE = 100
ACTIVITY_WINDOW_MS = 15 * 60 * 1000
ACTIVITY_ACTIONS = (("All actions", ""), ("Allowed", "allowed"), ("Blocked", "blocked"),
                    ("Warn", "warn"), ("Detected", "detected"))


@dataclass(frozen=True)
class ActivityQuery:
    start_ms: int
    end_ms: int
    ip: str
    verdict: str

    @classmethod
    def recent(cls, ip: str = "", action: str = "", *, now: datetime | None = None) -> ActivityQuery:
        ip = ip.strip()
        if ip:
            try:
                if "%" in ip:
                    raise ValueError
                ip = str(ip_address(ip))
            except ValueError:
                raise ValueError("Enter a single IPv4 or IPv6 address, or leave the IP filter blank.") from None
        action = action.strip().casefold()
        if action not in {value for _, value in ACTIVITY_ACTIONS}:
            raise ValueError("Choose allowed, blocked, warn, detected, or leave the action filter blank.")

        now = now if now is not None else datetime.now(timezone.utc)
        end_ms = int(now.timestamp() * 1000)
        return cls(end_ms - ACTIVITY_WINDOW_MS, end_ms, ip, action)


def utc_time(timestamp, pattern: str = "%H:%M:%S") -> str:
    try:
        return datetime.fromtimestamp(timestamp / 1000, tz=timezone.utc).strftime(pattern)
    except (TypeError, ValueError, OverflowError, OSError):
        return "—"


def first_text(*values) -> str:
    for value in values:
        if isinstance(value, str) and value:
            return "".join(character if character.isprintable() else "?" for character in value)
    return ""


@dataclass(frozen=True)
class ActivityEvent:
    timestamp: int | float | None
    kind: str
    action: str
    source: str
    external: str
    destination: str
    destination_ip: str

    @classmethod
    def from_record(cls, record: dict) -> ActivityEvent:
        device = record.get("device")
        device_ip = device.get("ip") if isinstance(device, dict) else None
        external = first_text(record.get("externalip"))
        source = first_text(record.get("sourceip"), record.get("internalip"), device_ip, external)
        destination_ip = first_text(record.get("destinationip"))
        return cls(
            timestamp=record.get("timestamp"),
            kind=first_text(record.get("type")),
            action=first_text(record.get("verdict"), record.get("decryptAction"), record.get("intrusionaction")),
            source=source,
            external=external,
            destination=first_text(record.get("domain"), record.get("url"), record.get("destination"), destination_ip),
            destination_ip=destination_ip,
        )

    def details(self) -> str:
        source = f"Source {self.source or '—'}"
        if self.external and self.external != self.source:
            source += f" (external {self.external})"
        destination = f"Destination {self.destination or '—'}"
        if self.destination_ip and self.destination_ip != self.destination:
            destination += f" ({self.destination_ip})"
        return f"{source} · {destination}"
