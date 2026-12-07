from __future__ import annotations

import csv
from ipaddress import IPv4Address, IPv4Network
from typing import TextIO

from .networks import ASSOCIATIONS, network_identity, normalize_create_name

PRIVATE_RANGES = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


class MissingAssociation(ValueError):
    """The import needs a batch association for a row without its own."""


def read_networks(source: TextIO, *, batch_association: str = "") -> list[dict]:
    """Validate the entire CSV before letting the operator schedule any writes."""
    default = parse_batch_association(batch_association)
    rows = csv.reader(source, strict=True)
    try:
        header = [field.strip() for field in next(rows, [])]
        fields = set(header)
        allowed = {"name", "cidr", "ipAddress", "prefixLength", *ASSOCIATIONS}
        if len(fields) != len(header) or fields - allowed:
            raise ValueError("CSV headers must be unique and use the names in the template.")
        if "name" not in fields:
            raise ValueError("CSV requires a name column.")
        address_fields = fields.intersection({"cidr", "ipAddress", "prefixLength"})
        if address_fields not in ({"cidr"}, {"ipAddress", "prefixLength"}):
            raise ValueError("CSV requires cidr or the pair ipAddress and prefixLength.")

        payloads = []
        seen = set()
        for values in rows:
            if not values or not any(value.strip() for value in values):
                continue
            try:
                if len(values) != len(header):
                    raise ValueError("The number of fields differs from the CSV header.")
                payload = parse_row(dict(zip(header, (value.strip() for value in values))), default)
                identity = network_identity(payload)
                if identity in seen:
                    raise ValueError("Duplicate internal network in the CSV.")
            except MissingAssociation as error:
                raise MissingAssociation(f"Line {rows.line_num}: {error}") from None
            except ValueError as error:
                raise ValueError(f"Line {rows.line_num}: {error}") from None
            payloads.append(payload)
            seen.add(identity)
    except csv.Error:
        raise ValueError(f"Malformed CSV near line {rows.line_num}.") from None

    if not payloads:
        raise ValueError("The CSV has no network rows.")
    return payloads


def parse_batch_association(value: str) -> dict[str, int]:
    if not value.strip():
        return {}
    field, _, numeric_id = value.partition("=")
    field = field.strip()
    if field not in ASSOCIATIONS:
        raise ValueError("Enter a batch association as siteId=123, networkId=123, or tunnelId=123.")
    return {field: association_id(field, numeric_id.strip())}


def association_id(field: str, value: str) -> int:
    if not (value.isascii() and value.isdecimal() and int(value) > 0):
        raise ValueError(f"{field} must be a positive integer.")
    return int(value)


def parse_row(row: dict[str, str], default_association: dict[str, int]) -> dict:
    name = row["name"]
    if not name or not name.isprintable():
        raise ValueError("name must be nonempty and contain only printable characters.")
    name = normalize_create_name(name)

    address, _, prefix = row["cidr"].partition("/") if "cidr" in row else (
        row["ipAddress"], "/", row["prefixLength"]
    )
    if not (prefix.isascii() and prefix.isdecimal() and 8 <= int(prefix) <= 32):
        raise ValueError("Use an IPv4 prefix length from 8 to 32.")
    try:
        ip = IPv4Address(address)
    except ValueError:
        raise ValueError("ipAddress must be an IPv4 address.") from None
    subnet = IPv4Network((ip, int(prefix)), strict=False)
    if not any(subnet.subnet_of(private) for private in PRIVATE_RANGES):
        raise ValueError("The subnet must be within an RFC 1918 private IPv4 range.")

    ids = {field: row[field] for field in ASSOCIATIONS if row.get(field)}
    if len(ids) > 1:
        raise ValueError("Fill in only one of siteId, networkId, or tunnelId.")
    association = {field: association_id(field, value) for field, value in ids.items()} or default_association
    if not association:
        raise MissingAssociation("Enter a batch association or supply siteId, networkId, or tunnelId in this row.")
    return {"name": name, "ipAddress": str(ip), "prefixLength": int(prefix), **association}


def select_rows(selection: str, count: int) -> list[int]:
    """Convert a 1-based terminal selection into sorted, zero-based indexes."""
    selection = selection.strip().lower()
    if selection == "all":
        return list(range(count))
    selected = set()
    for part in selection.split(",") if selection else []:
        first, separator, last = part.partition("-")
        try:
            start = int(first)
            end = int(last) if separator else start
        except ValueError:
            raise ValueError("Enter row numbers, ranges such as 1,3-5, or all.") from None
        if not 1 <= start <= end <= count:
            raise ValueError(f"Select rows between 1 and {count}.")
        selected.update(range(start - 1, end))
    return sorted(selected)
