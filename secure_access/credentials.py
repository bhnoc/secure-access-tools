from __future__ import annotations

from getpass import GetPassWarning, getpass
import json
import sys
import warnings

from .api import Credentials


SERVICE = "secure-access-tools"
ACCOUNT = "cisco-secure-access-api"


def system_vault():
    # Select the native backend directly so keyring configuration cannot select
    # a plaintext backend or silently fall back to one.
    try:
        if sys.platform == "darwin":
            from keyring.backends.macOS import Keyring
        elif sys.platform.startswith("linux"):
            from keyring.backends.SecretService import Keyring
        else:
            raise ValueError("Credential storage requires macOS Keychain or Linux Secret Service.")
    except ImportError:
        raise ValueError("Install the credential store dependency with pip install -r requirements.txt.") from None
    return Keyring()


def read_credentials() -> Credentials | None:
    vault = system_vault()
    try:
        value = vault.get_password(SERVICE, ACCOUNT)
        if value is None:
            return None
        record = json.loads(value)
        return validate_credentials(record["client_id"], record["secret"])
    except Exception:
        raise ValueError("Could not read credentials from the system vault. Unlock it or configure the key again.") from None


def configure_credentials(required_fingerprint: str | None) -> Credentials | None:
    print("Enter the Secure Access API key and secret. Input is hidden.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        try:
            client_id = getpass("API key ID (Enter to cancel): ").strip()
            if not client_id:
                return None
            credentials = validate_credentials(client_id, getpass("API key secret: ").strip())
        except GetPassWarning:
            raise ValueError("Hidden input is unavailable. Open a local terminal to enter credentials.") from None

    save_credentials(credentials, required_fingerprint)
    return credentials


def save_credentials(credentials: Credentials, required_fingerprint: str | None) -> None:
    if required_fingerprint and credentials.fingerprint != required_fingerprint:
        raise ValueError("The unfinished job requires its original API key ID. You can update that key's secret.")
    vault = system_vault()
    try:
        vault.set_password(
            SERVICE, ACCOUNT, json.dumps({"client_id": credentials.client_id, "secret": credentials.secret})
        )
    except Exception:
        raise ValueError("Could not save credentials. Unlock your system vault and try again.") from None


def validate_credentials(client_id: str, secret: str) -> Credentials:
    if (
        not isinstance(client_id, str)
        or not isinstance(secret, str)
        or not client_id.strip()
        or not secret.strip()
        or not client_id.isprintable()
        or not secret.isprintable()
        or ":" in client_id
    ):
        raise ValueError("Enter a valid API key ID and secret.")
    return Credentials(client_id, secret)
