from ipaddress import IPv4Network


ASSOCIATIONS = ("siteId", "networkId", "tunnelId")
MAX_CREATE_NAME_LENGTH = 49


def cap_network_name(name: str) -> str:
    if len(name) <= MAX_CREATE_NAME_LENGTH:
        return name
    return name[:MAX_CREATE_NAME_LENGTH].rstrip()


def capped_create_payload(network: dict) -> dict:
    name = cap_network_name(network["name"])
    return network if name == network["name"] else {**network, "name": name}


def display_name(network: dict) -> str:
    return "".join(char if char.isprintable() else "?" for char in network["name"])


def network_identity(network: dict) -> tuple:
    subnet = IPv4Network((network["ipAddress"], network["prefixLength"]), strict=False)
    return (network["name"], subnet, *(network.get(field) or None for field in ASSOCIATIONS))
