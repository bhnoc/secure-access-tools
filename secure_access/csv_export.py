from __future__ import annotations

import csv
from dataclasses import dataclass
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TextIO

from .csv_input import read_networks
from .networks import ASSOCIATIONS, MAX_CREATE_NAME_LENGTH


@dataclass(frozen=True)
class ExportResult:
    path: Path
    count: int
    issue: str | None

    def summary(self) -> str:
        if self.issue:
            return f"Exported {self.count} networks. Review before importing. {self.issue} Saved to {self.path}"
        return f"Exported {self.count} networks to {self.path}"


def export_networks(path: Path, networks: list[dict]) -> ExportResult:
    """Write a complete import-format snapshot to a new, private file."""
    path = path.expanduser().absolute()
    if path.suffix.lower() != ".csv":
        raise ValueError("Choose a destination ending in .csv.")
    pending = None
    try:
        with NamedTemporaryFile(
            mode="w+", encoding="utf-8", newline="", dir=path.parent,
            prefix=".secure-access-export.", suffix=".csv.tmp", delete=False,
        ) as output:
            pending = Path(output.name)
            writer = csv.writer(output)
            writer.writerow(("name", "cidr", *ASSOCIATIONS))
            for network in networks:
                cidr = f"{network['ipAddress']}/{network['prefixLength']}"
                writer.writerow((network["name"], cidr, *(network.get(field) for field in ASSOCIATIONS)))
            issue = import_issue(output, networks) if networks else None
            output.flush()
            os.fsync(output.fileno())

        # Publish only a complete file and refuse to replace an earlier backup.
        try:
            os.link(pending, path)
        except FileExistsError:
            raise ValueError("That CSV already exists. Choose a new filename.") from None
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)

    # Flush the directory entry as well as the file before reporting a successful backup.
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return ExportResult(path, len(networks), issue)


def import_issue(source: TextIO, networks: list[dict]) -> str | None:
    source.seek(0)
    try:
        parsed = read_networks(source)
    except ValueError as error:
        return str(error)
    for position, (payload, network) in enumerate(zip(parsed, networks), 2):
        original = network["name"]
        if "&" in original:
            return (
                f"Line {position} will replace ampersands with 'and' "
                f"before applying the {MAX_CREATE_NAME_LENGTH}-character cap."
            )
        if len(original.strip()) > MAX_CREATE_NAME_LENGTH:
            return f"Line {position} has a name that will be capped at {MAX_CREATE_NAME_LENGTH} characters on import."
        if payload["name"] != original:
            return f"Line {position} has leading or trailing whitespace in the network name."
    return None
