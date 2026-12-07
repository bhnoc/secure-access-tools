from __future__ import annotations

from collections import defaultdict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack
from dataclasses import dataclass, replace
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
from threading import Event
from time import monotonic, sleep
from typing import Callable

from .api import ApiError, RequestStopped, SecureAccess, request_admission
from .networks import ASSOCIATIONS, display_name, network_identity, normalized_create_payload


STATE_LABELS = {
    "pending": "Pending",
    "in_flight": "Needs verification",
    "done": "Done",
    "skipped": "Skipped",
}
MAX_WORKERS = 3
DEFAULT_RATE_LIMIT_WAIT = 60
PAUSE_POLL_INTERVAL = 0.25

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,
    action TEXT NOT NULL CHECK (action IN ('create', 'delete')),
    fingerprint TEXT NOT NULL,
    saved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS items (
    job_id INTEGER NOT NULL REFERENCES jobs(id),
    number INTEGER NOT NULL,
    network TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'in_flight', 'done', 'skipped')),
    note TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (job_id, number)
);
"""


@dataclass(frozen=True)
class Job:
    id: int
    action: str
    fingerprint: str
    saved_at: str


@dataclass(frozen=True)
class Item:
    number: int
    network: dict
    state: str
    note: str


def private_file(path: Path) -> int:
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    details = os.fstat(descriptor)
    if not stat.S_ISREG(details.st_mode) or details.st_uid != os.getuid() or details.st_mode & 0o077:
        os.close(descriptor)
        raise ValueError("The progress files must be regular files owned by you with mode 600.")
    return descriptor


class JobStore:
    def __init__(self, path: Path, *, on_checkpoint: Callable[[Job, Item | None], None] | None = None):
        self.path = path
        self.on_checkpoint = on_checkpoint

    def __enter__(self):
        with ExitStack() as stack:
            folder = self.path.parent
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            details = folder.lstat()
            if not stat.S_ISDIR(details.st_mode) or details.st_uid != os.getuid() or details.st_mode & 0o077:
                raise ValueError("The progress folder must be owned by you with mode 700.")

            # Keep the lock across API calls. SQLite transaction locks only cover local writes.
            descriptor = private_file(folder / "session.lock")
            stack.callback(os.close, descriptor)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("Secure Access tools is already running in another terminal.") from None

            os.close(private_file(self.path))
            self.db = sqlite3.connect(self.path)
            stack.callback(self.db.close)
            self.db.execute("PRAGMA synchronous = EXTRA")
            self.db.execute("PRAGMA fullfsync = ON")
            self.db.execute("PRAGMA foreign_keys = ON")
            self.db.executescript(SCHEMA)
            self.resources = stack.pop_all()
        return self

    def __exit__(self, *exc):
        self.resources.close()

    def start(self, action: str, fingerprint: str, networks: list[dict]) -> Job:
        if self.active():
            raise ValueError("Finish the saved job before starting another.")
        if not networks:
            raise ValueError("Select at least one network.")
        payloads = (delete_snapshot(network) for network in networks) if action == "delete" else networks
        with self.db:
            cursor = self.db.execute(
                "INSERT INTO jobs (action, fingerprint) VALUES (?, ?)", (action, fingerprint)
            )
            self.db.executemany(
                "INSERT INTO items (job_id, number, network) VALUES (?, ?, ?)",
                ((cursor.lastrowid, i, json.dumps(network)) for i, network in enumerate(payloads, 1)),
            )
        job = self.latest()
        if self.on_checkpoint is not None:
            self.on_checkpoint(job, None)
        return job

    def latest(self) -> Job | None:
        row = self.db.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 1").fetchone()
        return Job(*row) if row else None

    def active(self) -> Job | None:
        row = self.db.execute(
            """SELECT * FROM jobs WHERE EXISTS (
                SELECT 1 FROM items WHERE job_id = jobs.id AND state IN ('pending', 'in_flight')
            ) ORDER BY id DESC LIMIT 1"""
        ).fetchone()
        return Job(*row) if row else None

    def items(self, job_id: int) -> list[Item]:
        rows = self.db.execute(
            "SELECT number, network, state, note FROM items WHERE job_id = ? ORDER BY number", (job_id,)
        )
        return [Item(number, json.loads(network), state, note) for number, network, state, note in rows]

    def next_item(self) -> Item | None:
        job = self.active()
        if job is None:
            return None
        row = self.db.execute(
            """SELECT number, network, state, note FROM items
            WHERE job_id = ? AND state IN ('pending', 'in_flight') ORDER BY number LIMIT 1""",
            (job.id,),
        ).fetchone()
        number, network, state, note = row
        return Item(number, json.loads(network), state, note)

    def needs_verification(self, job_id: int) -> bool:
        return bool(self.db.execute(
            "SELECT EXISTS(SELECT 1 FROM items WHERE job_id = ? AND state = 'in_flight')",
            (job_id,),
        ).fetchone()[0])

    def record(self, job: Job, item: Item, state: str, note: str) -> str:
        with self.db:
            self.db.execute(
                "UPDATE items SET state = ?, note = ? WHERE job_id = ? AND number = ?",
                (state, note, job.id, item.number),
            )
        if self.on_checkpoint is not None:
            self.on_checkpoint(job, replace(item, state=state, note=note))
        return note

    def skip_next(self) -> None:
        job = self.active()
        item = self.next_item()
        if job is None or item is None:
            raise ValueError("There is no unfinished operation to skip.")
        note = "Skipped by operator."
        if item.state == "in_flight":
            note += " The previous write outcome is unknown."
        self.record(job, item, "skipped", note)


def delete_snapshot(network: dict) -> dict:
    fields = ("originId", "name", "ipAddress", "prefixLength", *ASSOCIATIONS, "createdAt", "modifiedAt")
    return {field: network[field] for field in fields if field in network}


def delete_target_changed(saved: dict, current: dict) -> bool:
    fields = ("originId", "name", "ipAddress", "prefixLength", *ASSOCIATIONS)
    if any(saved.get(field) != current.get(field) for field in fields):
        return True
    return any(
        saved[field] != current.get(field)
        for field in ("createdAt", "modifiedAt")
        if saved.get(field) is not None
    )


def run_job(
    store: JobStore,
    api: SecureAccess,
    *,
    emit: Callable[[str], None],
    approve_retry: Callable[[], bool],
    should_pause: Callable[[], bool] = lambda: False,
    workers: int = 1,
    start: tuple[str, list[dict]] | None = None,
) -> None:
    active = store.active()
    action = start[0] if start is not None else active.action if active is not None else None
    while True:
        try:
            return run_job_attempt(
                store, api, emit=emit, approve_retry=approve_retry, should_pause=should_pause,
                workers=workers, start=start,
            )
        except ApiError as error:
            delay = rate_limit_delay(error)
            if action != "create" or delay is None:
                raise
            active = store.active()
            if active is not None:
                if store.needs_verification(active.id):
                    raise
                start = None
            emit(f"Cisco rate limit. Creation resumes automatically in {delay}s.")
            if not wait_for_rate_limit(delay, should_pause):
                emit("Job paused. Progress is saved." if active is not None else "Job paused before it was saved.")
                return


def rate_limit_delay(error: Exception) -> int | None:
    if isinstance(error, ApiError) and error.status == 429 and not error.uncertain:
        return error.retry_after or DEFAULT_RATE_LIMIT_WAIT
    return None


def wait_for_rate_limit(delay: int, should_pause: Callable[[], bool]) -> bool:
    deadline = monotonic() + delay
    while not should_pause():
        remaining = deadline - monotonic()
        if remaining <= 0:
            return True
        sleep(min(PAUSE_POLL_INTERVAL, remaining))
    return False


def run_job_attempt(
    store: JobStore,
    api: SecureAccess,
    *,
    emit: Callable[[str], None],
    approve_retry: Callable[[], bool],
    should_pause: Callable[[], bool],
    workers: int,
    start: tuple[str, list[dict]] | None,
) -> None:
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"Use between 1 and {MAX_WORKERS} batch workers.")
    existing = None
    job = store.active()
    if start is not None:
        if job is not None:
            raise ValueError("Finish the saved job before starting another.")
        action, networks = start
        emit("Checking the Cisco inventory for existing networks…" if action == "create" else "Checking Cisco authentication…")
        try:
            with request_admission(should_pause):
                if action == "create":
                    existing = network_inventory(api)
                else:
                    api.authorize()
        except RequestStopped:
            emit("Job paused before it was saved.")
            return
        if should_pause():
            emit("Job paused before it was saved.")
            return
        job = store.start(action, api.fingerprint, networks)
        emit(f"Job {job.id} saved.")
    if job is None:
        raise ValueError("There is no saved job to resume.")
    if job.fingerprint != api.fingerprint:
        raise ValueError("This job was saved with a different API key. Configure the original key to resume.")

    items = store.items(job.id)
    operations = [item for item in items if item.state in ("pending", "in_flight")]
    if job.action == "create" and existing is None:
        emit("Checking the Cisco inventory for existing networks…")
        try:
            with request_admission(should_pause):
                existing = network_inventory(api)
        except RequestStopped:
            emit("Job paused. Progress is saved.")
            return
        except ApiError as error:
            item = operations[0]
            store.record(job, item, item.state, str(error))
            raise
    if existing is None:
        existing = {}

    if workers > 1 and len(operations) > 1:
        if parallel_safe(job.action, operations):
            emit(f"Running up to {workers} operations at a time.")
            completed = run_parallel(store, job, operations, len(items), api, existing, emit, should_pause, workers)
            emit(f"Job {job.id} finished. Results are saved." if completed else "Job paused. Progress is saved.")
            return
        emit("Running in order to reconcile previous writes or avoid conflicting operations.")

    for item in operations:
        if should_pause():
            emit("Job paused. Progress is saved.")
            return
        emit(f"[{item.number}/{len(items)}] {job.action.title()} {network_label(item.network)}")
        try:
            with request_admission(should_pause):
                note = (
                    run_create(store, job, item, api, existing, approve_retry)
                    if job.action == "create"
                    else run_delete(store, job, item, api)
                )
        except RequestStopped:
            store.record(job, item, item.state, "Paused before submitting the next request.")
            emit("Job paused. Progress is saved.")
            return
        except (ApiError, ValueError) as error:
            current = store.next_item()
            if current is not None and current.number == item.number:
                store.record(job, current, current.state, str(error))
            raise
        if note is None:
            return
        emit("  " + note)

    emit(f"Job {job.id} finished. Results are saved.")


def network_inventory(api: SecureAccess) -> dict[tuple, list[int]]:
    inventory = defaultdict(list)
    for network in api.list_networks():
        inventory[network_identity(network)].append(network["originId"])
    return inventory


def parallel_safe(action: str, operations: list[Item]) -> bool:
    if any(item.state != "pending" for item in operations):
        return False
    if action == "delete":
        return len({item.network["originId"] for item in operations}) == len(operations)
    names = set()
    associations = defaultdict(list)
    for item in operations:
        name, subnet, *association = network_identity(normalized_create_payload(item.network))
        if name in names:
            return False
        names.add(name)
        associations[tuple(association)].append(subnet)
    for subnets in associations.values():
        subnets.sort()
        if any(left.overlaps(right) for left, right in zip(subnets, subnets[1:])):
            return False
    return True


def run_parallel(store, job, operations, total, api, existing, emit, should_pause, workers) -> bool:
    halt = Event()

    def should_stop():
        return halt.is_set() or should_pause()

    next_index = 0
    active = {}
    failure = None
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="secure-access-write") as pool, ExitStack() as stop:
        stop.callback(halt.set)
        while True:
            while not should_stop() and next_index < len(operations) and len(active) < workers:
                item = operations[next_index]
                next_index += 1
                emit(f"[{item.number}/{total}] {job.action.title()} {network_label(item.network)}")
                try:
                    target = prepare_create(store, job, item, api, existing, lambda: False) if job.action == "create" else None
                except (ApiError, ValueError) as error:
                    halt.set()
                    store.record(job, item, item.state, str(error))
                    failure = error
                    break
                if isinstance(target, str):
                    emit(f"  [{item.number}] {target}")
                    continue
                store.record(job, item, "in_flight", f"{job.action.title()} ready for submission.")
                future = pool.submit(parallel_write, api, job.action, item, target, should_stop, halt)
                active[future] = item

            if not active:
                break
            completed, _ = wait(active, return_when=FIRST_COMPLETED)
            for future in completed:
                item = active.pop(future)
                try:
                    note = future.result()
                except RequestStopped:
                    store.record(job, item, "pending", "Paused before submitting the write.")
                except Exception as error:
                    halt.set()
                    failure = prioritize_batch_error(failure, error)
                    known = isinstance(error, (ApiError, ValueError))
                    uncertain = not known or isinstance(error, ApiError) and error.uncertain
                    note = str(error) if known else "Unexpected error. Verify the write outcome before resuming."
                    store.record(job, item, "in_flight" if uncertain else "pending", note)
                    emit(f"  [{item.number}] {note}")
                else:
                    store.record(job, item, "done", note)
                    emit(f"  [{item.number}] {note}")

    if failure is not None:
        raise failure
    return next_index == len(operations) and store.active() is None


def prioritize_batch_error(current: Exception | None, error: Exception) -> Exception:
    if current is None:
        return error
    current_delay = rate_limit_delay(current)
    if current_delay is None:
        return current
    delay = rate_limit_delay(error)
    return error if delay is None or delay > current_delay else current


def parallel_write(api, action, item, target, should_stop, halt: Event) -> str:
    try:
        with request_admission(should_stop):
            if should_stop():
                raise RequestStopped()
            if action == "create":
                payload, _ = target
                return f"Created (origin ID {api.create_network(payload)})."
            return delete_checked(api, item.network)
    except RequestStopped:
        raise
    except Exception:
        halt.set()
        raise


def prepare_create(store, job, item, api, existing, approve_retry) -> tuple[dict, tuple] | str | None:
    payload = normalized_create_payload(item.network)
    identity = network_identity(payload)
    # An older version could have sent the original name before losing its response.
    identities = (identity,) if payload is item.network else (identity, network_identity(item.network))
    matched = matching_origins(existing, identities)
    if item.state == "in_flight" and not matched:
        store.record(job, item, "in_flight", "Previous create outcome is unknown. No match is visible in Cisco.")
        if not approve_retry():
            return None
        # The operator may have waited at the prompt while Cisco's inventory caught up.
        refreshed = network_inventory(api)
        existing.clear()
        existing.update(refreshed)
        matched = matching_origins(existing, identities)

    if len(matched) > 1:
        raise ValueError("Multiple existing Cisco networks match this row. Review them before resuming.")
    if matched:
        return store.record(job, item, "done", f"Present in Cisco (origin ID {matched[0]}).")
    return payload, identity


def run_create(store, job, item, api, existing, approve_retry) -> str | None:
    target = prepare_create(store, job, item, api, existing, approve_retry)
    if not isinstance(target, tuple):
        return target
    payload, identity = target
    store.record(job, item, "in_flight", "Create submitted or about to be submitted.")
    try:
        origin = api.create_network(payload)
    except ApiError as error:
        if not error.uncertain and item.state == "pending":
            store.record(job, item, "pending", str(error))
        raise
    existing.setdefault(identity, []).append(origin)
    return store.record(job, item, "done", f"Created (origin ID {origin}).")


def matching_origins(existing: dict[tuple, list[int]], identities: tuple[tuple, ...]) -> list[int]:
    return [origin for identity in identities for origin in existing.get(identity, ())]


def check_delete_target(api, network: dict) -> int | None:
    origin = network["originId"]
    current = api.get_network(origin)
    if current is None:
        return None
    if delete_target_changed(network, current):
        raise ValueError(f"Origin ID {origin} changed after preview. Review it in Cisco before deleting it.")
    return origin


def delete_checked(api, network: dict) -> str:
    with api.reserve_delete():
        origin = check_delete_target(api, network)
        if origin is None:
            return "Already absent in Cisco."
        api.delete_network(origin)
        return "Deleted."


def run_delete(store, job, item, api) -> str:
    store.record(job, item, "in_flight", "Checking the target before deletion.")
    try:
        note = delete_checked(api, item.network)
    except (ApiError, ValueError) as error:
        if not isinstance(error, ApiError) or not error.uncertain:
            store.record(job, item, item.state, str(error))
        raise
    return store.record(job, item, "done", note)


def network_label(network: dict) -> str:
    name = display_name(network)
    address = f"{network['ipAddress']}/{network['prefixLength']}"
    identifiers = [f"{field}={network[field]}" for field in ("originId", *ASSOCIATIONS) if network.get(field)]
    return f"{name}  {address}  {' '.join(identifiers)}".rstrip()
