from ipaddress import IPv4Network


ASSOCIATIONS = ("siteId", "networkId", "tunnelId")
MAX_CREATE_NAME_LENGTH = 49


def normalize_create_name(name: str) -> str:
    if "&" in name:
        name = " and ".join(part.strip() for part in name.split("&")).strip()
    if len(name) <= MAX_CREATE_NAME_LENGTH:
        return name
    return name[:MAX_CREATE_NAME_LENGTH].rstrip()


def normalized_create_payload(network: dict) -> dict:
    name = normalize_create_name(network["name"])
    return network if name == network["name"] else {**network, "name": name}


def display_name(network: dict) -> str:
    return "".join(char if char.isprintable() else "?" for char in network["name"])


def network_identity(network: dict) -> tuple:
    subnet = IPv4Network((network["ipAddress"], network["prefixLength"]), strict=False)
    return (network["name"], subnet, *(network.get(field) or None for field in ASSOCIATIONS))
