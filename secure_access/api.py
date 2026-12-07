from __future__ import annotations

import base64
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
from http.client import HTTPException
from itertools import count
import json
from math import ceil
from threading import Condition, Lock
from time import monotonic
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .activity import ACTIVITY_PAGE_SIZE, ActivityQuery
from .networks import ASSOCIATIONS, network_identity, normalized_create_payload


BASE = "https://api.sse.cisco.com"
NETWORKS = "/deployments/v2/internalnetworks"
SITES = "/deployments/v2/sites"
ACTIVITY = "/reports/v2/activity"
REGIONAL_ACTIVITY = frozenset(("/reports.us/v2/activity", "/reports.eu/v2/activity"))
ACTIVITY_PATHS = REGIONAL_ACTIVITY | {ACTIVITY}
API_HOST = urlsplit(BASE).netloc
PAGE_SIZE = 100
MAX_VALIDATION_BODY = 4096
MAX_VALIDATION_MESSAGE = 240
DEPLOYMENT_WINDOWS = ((5, 1.0), (14, 60.0), (350, 1800.0))
request_stop: ContextVar[Callable[[], bool] | None] = ContextVar("request_stop", default=None)


@dataclass(frozen=True, repr=False)
class Credentials:
    client_id: str
    secret: str

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.client_id.encode()).hexdigest()


class ApiError(Exception):
    def __init__(
        self, message: str, *, uncertain: bool = False, status: int | None = None, retry_after: int | None = None,
    ):
        super().__init__(message)
        self.uncertain = uncertain
        self.status = status
        self.retry_after = retry_after


class RequestStopped(Exception):
    """A worker stopped before starting the request."""


@contextmanager
def request_admission(should_stop: Callable[[], bool]):
    token = request_stop.set(should_stop)
    try:
        yield
    finally:
        request_stop.reset(token)


def check_admission() -> None:
    should_stop = request_stop.get()
    if should_stop is not None and should_stop():
        raise RequestStopped()


class RequestBudget:
    def __init__(self, windows: tuple[tuple[int, float], ...], *, clock: Callable[[], float] = monotonic):
        self.windows = windows
        self.clock = clock
        self.horizon = max((seconds for _, seconds in windows), default=0.0)
        self.starts: deque[float] = deque()
        self.condition = Condition()
        self.retry_at = 0.0
        self.reserved = 0

    def acquire(self) -> None:
        with self.condition:
            self.starts.append(self._wait_for_slots(1))

    @contextmanager
    def reserve(self, slots: int):
        with self.condition:
            self._wait_for_slots(slots)
            self.reserved += slots
        remaining = slots

        def consume():
            nonlocal remaining
            with self.condition:
                if not remaining:
                    raise RuntimeError("Request budget reservation is exhausted.")
                now = self._admission_time()
                remaining -= 1
                self.reserved -= 1
                self.starts.append(now)

        try:
            yield consume
        finally:
            with self.condition:
                self.reserved -= remaining
                self.condition.notify_all()

    def _admission_time(self) -> float:
        check_admission()
        now = self.clock()
        remaining = ceil(self.retry_at - now)
        if remaining > 0:
            raise ApiError(
                f"Cisco rate limit is active. Wait at least {remaining} seconds before retrying.",
                status=429,
                retry_after=remaining,
            )
        return now

    def _wait_for_slots(self, slots: int) -> float:
        if any(slots > limit for limit, _ in self.windows):
            raise ValueError("The request budget cannot reserve enough slots for this operation.")
        while True:
            now = self._admission_time()
            while self.starts and self.starts[0] <= now - self.horizon:
                self.starts.popleft()

            available_at: float | None = now
            for limit, seconds in self.windows:
                index = limit - self.reserved - slots + 1
                if index <= 0:
                    # An outstanding reservation must finish before this request can enter.
                    available_at = None
                    break
                if len(self.starts) >= index:
                    available_at = max(available_at, self.starts[-index] + seconds)
            if available_at == now:
                return now
            delay = None if available_at is None else available_at - now
            if request_stop.get() is not None:
                delay = 0.25 if delay is None else min(delay, 0.25)
            self.condition.wait(delay)

    def defer(self, seconds: int) -> None:
        with self.condition:
            self.retry_at = max(self.retry_at, self.clock() + seconds)
            self.condition.notify_all()


class ActivityRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        original, destination = urlsplit(req.full_url), urlsplit(newurl)
        if (
            req.get_method() != "GET"
            or original.scheme != "https" or original.netloc != API_HOST or original.path not in ACTIVITY_PATHS
            or destination.scheme != "https" or destination.path not in ACTIVITY_PATHS
            or destination.path == original.path
        ):
            return None
        if destination.netloc != API_HOST and (
            destination.netloc != "api.umbrella.com" or destination.path not in REGIONAL_ACTIVITY
        ):
            return None
        # Use the documented Secure Access regional path even when Cisco's redirect names Umbrella.
        # Keep the search and bearer token on the original Secure Access host.
        url = urlunsplit(("https", API_HOST, destination.path, original.query, ""))
        return Request(url, headers=dict(req.header_items()), method="GET")


class SecureAccess:
    def __init__(
        self, credentials: Credentials, *, opener=None, interval: float | None = None,
        budgets: tuple[RequestBudget, RequestBudget] | None = None,
    ):
        self.credentials = credentials
        self.opener = opener if opener is not None else build_opener(ActivityRedirects())
        override = ((1, interval),) if interval else ()
        self.deployment_budget, self.activity_budget = budgets or (
            RequestBudget(DEPLOYMENT_WINDOWS if interval is None else override),
            RequestBudget(((1, 5.2),) if interval is None else override),
        )
        self._delete_pair: ContextVar[tuple[str, Callable[[], None]] | None] = ContextVar("delete_pair", default=None)
        self.authorization = Lock()
        self.token = ""
        self.refresh_at = 0.0

    @property
    def fingerprint(self) -> str:
        return self.credentials.fingerprint

    def list_networks(self) -> list[dict]:
        return self._list_deployments(NETWORKS, "Internal Networks", validate_network)

    def list_sites(self) -> list[dict]:
        return self._list_deployments(SITES, "Sites", validate_site)

    def _list_deployments(self, path: str, resource: str, record_id: Callable[[dict], int]) -> list[dict]:
        result = {}
        for page in count(1):
            records = self.request("GET", f"{path}?page={page}&limit={PAGE_SIZE}")
            if not isinstance(records, list) or len(records) > PAGE_SIZE:
                raise ApiError(f"Cisco returned an invalid {resource} page.")
            for record in records:
                identifier = record_id(record)
                if identifier in result:
                    raise ApiError("Cisco returned repeated IDs during pagination. Try again.")
                result[identifier] = record
            if len(records) < PAGE_SIZE:
                return list(result.values())

    def list_activity(self, query: ActivityQuery, offset: int) -> list[dict]:
        params = {"from": query.start_ms, "to": query.end_ms, "offset": offset, "limit": ACTIVITY_PAGE_SIZE}
        if query.ip:
            params["ip"] = query.ip
        if query.verdict:
            params["verdict"] = query.verdict
        response = self.request("GET", f"{ACTIVITY}?{urlencode(params)}")
        events = response.get("data") if isinstance(response, dict) else None
        if (
            not isinstance(events, list)
            or len(events) > ACTIVITY_PAGE_SIZE
            or any(not isinstance(event, dict) for event in events)
        ):
            raise ApiError("Cisco returned an invalid Activity page.")
        return events

    def get_network(self, origin: int) -> dict | None:
        try:
            record = self.request("GET", f"{NETWORKS}/{origin}")
        except ApiError as error:
            if error.status == 404:
                return None
            raise
        if validate_network(record) != origin:
            raise ApiError("Cisco returned a different origin ID than requested.")
        return record

    def create_network(self, payload: dict) -> int:
        result = self.request("POST", NETWORKS, normalized_create_payload(payload), expected=(200, 201))
        if not isinstance(result, dict) or not positive_id(result.get("originId")):
            raise ApiError("Cisco accepted the create but did not return an origin ID.", uncertain=True)
        return result["originId"]

    def delete_network(self, origin: int) -> None:
        try:
            self.request("DELETE", f"{NETWORKS}/{origin}", expected=(204,))
        except ApiError as error:
            if error.status != 404:
                raise

    @contextmanager
    def reserve_delete(self):
        # Reserve GET and DELETE together so a quota wait cannot stale the target verification.
        with self.deployment_budget.reserve(2) as consume:
            reservation = self._delete_pair.set((self.authorize(), consume))
            try:
                yield
            finally:
                self._delete_pair.reset(reservation)

    def request(self, method: str, path: str, payload=None, *, expected=(200,)):
        body = json.dumps(payload).encode() if payload is not None else None
        reserved = self._delete_pair.get()
        for attempt in range(2):
            token, permit = reserved if reserved else (self.authorize(), None)
            headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
            if body is not None:
                headers["Content-Type"] = "application/json"
            try:
                return self.send(Request(BASE + path, data=body, headers=headers, method=method), expected, permit=permit)
            except ApiError as error:
                if error.status != 401:
                    raise
                with self.authorization:
                    if token == self.token:
                        self.refresh_at = 0.0
                # A token retry on a verified DELETE would require a new target check.
                if reserved or attempt:
                    raise

    def authorize(self) -> str:
        check_admission()
        with self.authorization:
            check_admission()
            return self._authorize()

    def _authorize(self) -> str:
        if self.token and monotonic() < self.refresh_at:
            return self.token
        basic = base64.b64encode(f"{self.credentials.client_id}:{self.credentials.secret}".encode()).decode()
        request = Request(
            BASE + "/auth/v2/token",
            data=b"grant_type=client_credentials",
            headers={
                "Authorization": f"Basic {basic}",
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            method="POST",
        )
        result = self.send(request, (200,), token_request=True)
        try:
            token = result["access_token"]
            expires = int(result["expires_in"])
            if not isinstance(token, str) or not token.isascii() or not token.isprintable() or expires <= 0:
                raise ValueError
            refresh_at = monotonic() + (expires - min(30, expires / 2))
        except (KeyError, TypeError, ValueError, OverflowError):
            raise ApiError("Cisco returned an invalid access token response.") from None
        self.token = token
        self.refresh_at = refresh_at
        return token

    def send(self, request: Request, expected: tuple[int, ...], *, token_request=False, permit=None):
        method = request.get_method()
        path = urlsplit(request.full_url).path
        activity = path in ACTIVITY_PATHS
        sites = path == SITES
        resource = "Activity" if activity else "Sites" if sites else "Internal Networks"
        label = "Cisco authentication" if token_request else f"Cisco {method} {resource}"
        write = not token_request and method in ("POST", "DELETE")
        budget = None if token_request else self.activity_budget if activity else self.deployment_budget
        if permit is not None:
            permit()
        elif budget is not None:
            budget.acquire()
        else:
            check_admission()
        try:
            with self.opener.open(request, timeout=30) as response:
                if response.status not in expected:
                    raise ApiError(f"{label} returned unexpected HTTP {response.status}.", uncertain=write)
                return None if response.status == 204 else json.load(response)
        except HTTPError as error:
            code = error.code
            hint = ""
            retry_after = None
            if code == 429:
                wait = retry_seconds(error.headers.get("Retry-After", "")) if error.headers else 0
                retry_after = wait or None
                if budget is not None:
                    budget.defer(wait or 1)
                next_step = "searching again" if activity else "loading sites again" if sites else "resuming"
                hint = f" Wait at least {wait} seconds before {next_step}." if wait else f" Wait before {next_step}."
            elif code in (401, 403):
                if activity:
                    hint = " Check that your API key has Reports → Granular Events → Read-Only."
                elif sites:
                    hint = " Check that your API key has Deployments → Sites → Read-Only."
                elif token_request:
                    hint = " Check the API key ID, secret, and expiration."
                else:
                    hint = " Check the API key, expiration, and Internal Networks permissions."
            elif code in (400, 409, 422) and not activity and not sites and not token_request:
                hint = " Check the subnet, association ID, and any conflicts in Secure Access."
                if method == "POST" and path == NETWORKS:
                    authorization = request.get_header("Authorization", "").removeprefix("Bearer ")
                    detail = create_validation_message(error, authorization, self.credentials)
                    if detail:
                        hint = f" {detail}"
            error.close()
            raise ApiError(
                f"{label} returned HTTP {code}.{hint}",
                status=code if code == 429 or not token_request else None,
                uncertain=write and (code == 408 or not 400 <= code < 500),
                retry_after=retry_after,
            ) from None
        except (URLError, OSError, HTTPException):
            raise ApiError(f"{label} could not be reached or the response was interrupted.", uncertain=write) from None
        except (UnicodeError, ValueError):
            raise ApiError(f"{label} returned unreadable JSON.", uncertain=write) from None


class ClientSession:
    """Retain request budgets by key fingerprint across client replacements."""

    def __init__(self):
        self.budgets: dict[str, tuple[RequestBudget, RequestBudget]] = {}

    def __call__(self, credentials: Credentials) -> SecureAccess:
        fingerprint = credentials.fingerprint
        budgets = self.budgets.get(fingerprint)
        client = SecureAccess(credentials, budgets=budgets)
        if budgets is None:
            self.budgets[fingerprint] = (client.deployment_budget, client.activity_budget)
        return client


def create_validation_message(error: HTTPError, bearer_token: str, credentials: Credentials) -> str:
    try:
        body = json.loads(error.read(MAX_VALIDATION_BODY))
    except (HTTPException, OSError, ValueError):
        return ""
    message = body.get("message") if isinstance(body, dict) else None
    if not isinstance(message, str):
        return ""

    encoded_key = base64.b64encode(f"{credentials.client_id}:{credentials.secret}".encode()).decode()
    secrets = (bearer_token, credentials.client_id, credentials.secret, encoded_key)
    for secret in sorted(filter(None, secrets), key=len, reverse=True):
        message = message.replace(secret, "[redacted]")
    printable = "".join(char if char.isprintable() else " " for char in message)
    return " ".join(printable.split())[:MAX_VALIDATION_MESSAGE]


def positive_id(value) -> bool:
    return type(value) is int and value > 0


def validate_site(record) -> int:
    if not isinstance(record, dict) or not positive_id(record.get("siteId")) or not isinstance(record.get("name"), str):
        raise ApiError("Cisco returned invalid Site fields.")
    return record["siteId"]


def validate_network(record) -> int:
    try:
        origin = record["originId"]
        if (
            not positive_id(origin)
            or not isinstance(record["name"], str)
            or not isinstance(record["ipAddress"], str)
            or type(record["prefixLength"]) is not int
            or any(record.get(field) is not None and not positive_id(record[field]) for field in ASSOCIATIONS)
        ):
            raise ValueError
        network_identity(record)
    except (KeyError, TypeError, ValueError):
        raise ApiError("Cisco returned invalid Internal Network fields.") from None
    return origin


def retry_seconds(value: str) -> int:
    if value.isascii() and value.isdecimal() and len(value) <= 9:
        return int(value)
    try:
        until = parsedate_to_datetime(value)
        if until.tzinfo is None:
            return 0
        return max(0, int((until - datetime.now(timezone.utc)).total_seconds()) + 1)
    except (TypeError, ValueError, OverflowError):
        return 0
