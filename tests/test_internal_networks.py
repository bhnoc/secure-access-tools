import base64
import csv
from contextlib import nullcontext, redirect_stdout
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
from threading import Barrier, Event, get_ident
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request

from secure_access.api import (
    DEPLOYMENT_WINDOWS, ApiError, ClientSession, Credentials, RequestBudget, RequestStopped, SecureAccess,
    request_admission,
)
from secure_access.cli import Terminal, main, run_plain
from secure_access.credentials import configure_credentials, read_credentials, validate_credentials
from secure_access.csv_export import export_networks
from secure_access.csv_input import read_networks, select_rows
from secure_access.jobs import JobStore, delete_target_changed, run_job


PAYLOAD = {"name": "London", "ipAddress": "10.20.0.0", "prefixLength": 24, "siteId": 42}
REMOTE = {**PAYLOAD, "originId": 123}


def csv_source(rows):
    return io.StringIO("name,cidr,siteId,networkId,tunnelId\n" + rows)


class EntryPointTests(unittest.TestCase):
    def test_renamed_launcher_exposes_the_cli_options(self):
        script = Path(__file__).resolve().parents[1] / "secure-access-tools.py"
        result = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--plain", result.stdout)
        self.assertIn("--workers", result.stdout)

    def test_interactive_crash_returns_failure_status(self):
        app = Mock(return_code=1)
        with patch("sys.stdin.isatty", return_value=True), patch("sys.argv", ["secure-access-tools.py"]):
            with patch("secure_access.tui.InteractiveTerminal", return_value=app):
                self.assertEqual(main(), 1)
        app.close_worker.assert_called_once_with()

    def test_plain_menu_reuses_the_client_session_when_returning_to_network_management(self):
        with (
            patch("builtins.input", side_effect=["1", "1", "0"]),
            patch("secure_access.cli.JobStore"),
            patch("secure_access.cli.Terminal") as terminal,
            redirect_stdout(io.StringIO()),
        ):
            run_plain()
        self.assertIs(terminal.call_args_list[0].kwargs["client_factory"],
                      terminal.call_args_list[1].kwargs["client_factory"])


class CSVTests(unittest.TestCase):
    def test_ampersands_are_expanded_before_capping_names(self):
        prefix = "A" * 42
        parsed = read_networks(csv_source(f"R&D,10.20.0.0/24,42,,\n{prefix}&Work,10.21.0.0/24,42,,\n"))
        self.assertEqual([network["name"] for network in parsed], ["R and D", f"{prefix} and Wo"])
        self.assertEqual(len(parsed[1]["name"]), 49)

    def test_import_checks_duplicates_after_expanding_ampersands(self):
        rows = csv_source("Research & Development,10.20.0.0/24,42,,\nResearch and Development,10.20.0.0/24,42,,\n")
        with self.assertRaisesRegex(ValueError, "Line 3.*Duplicate"):
            read_networks(rows)

    def test_backup_preserves_ampersands_and_explains_the_import_change(self):
        original = {**REMOTE, "name": "Research & Development"}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.csv"
            result = export_networks(path, [original])
            self.assertIn("replace ampersands", result.issue)
            with path.open(encoding="utf-8", newline="") as source:
                self.assertEqual(next(csv.DictReader(source))["name"], original["name"])
                source.seek(0)
                self.assertEqual(read_networks(source)[0]["name"], "Research and Development")

    def test_export_syncs_the_published_directory_entry_before_reporting_success(self):
        synced_directories = []

        def record_sync(descriptor):
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                synced_directories.append(True)

        with tempfile.TemporaryDirectory() as folder, patch("secure_access.csv_export.os.fsync", side_effect=record_sync):
            destination = Path(folder) / "networks.csv"
            export_networks(destination, [REMOTE])
            self.assertTrue(destination.exists())
        self.assertEqual(synced_directories, [True])

    def test_create_names_are_capped_before_duplicate_detection(self):
        prefix = "A" * 49
        self.assertEqual(read_networks(csv_source(f"{prefix} extension,10.20.0.0/24,42,,\n"))[0]["name"], prefix)
        duplicated = csv_source(f"{prefix} One,10.20.0.0/24,42,,\n{prefix} Two,10.20.0.5/24,42,,\n")
        with self.assertRaisesRegex(ValueError, "Line 3.*Duplicate"):
            read_networks(duplicated)

    def test_export_preserves_long_name_and_reports_what_import_changes(self):
        old_name = "A" * 50
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.csv"
            backup = export_networks(path, [{**REMOTE, "name": old_name}])
            self.assertIn("capped at 49 characters", backup.issue)
            with path.open(encoding="utf-8", newline="") as source:
                self.assertEqual(next(csv.DictReader(source))["name"], old_name)

    def test_name_and_cidr_use_the_batch_association(self):
        self.assertEqual(
            read_networks(io.StringIO("name,cidr\nLondon,10.20.0.0/24\n"), batch_association="siteId=42"),
            [PAYLOAD],
        )
        rows = csv_source("London,10.20.0.0/24,,,\nLab,10.30.0.0/24,,,71\n")
        self.assertEqual([set(row) & {"siteId", "networkId", "tunnelId"}
                          for row in read_networks(rows, batch_association="siteId=42")],
                         [{"siteId"}, {"tunnelId"}])

    def test_import_checks_duplicates_after_filling_the_batch_association(self):
        rows = csv_source("London,10.20.0.0/24,,,\nLondon,10.20.0.7/24,42,,\n")
        with self.assertRaisesRegex(ValueError, "Line 3.*Duplicate"):
            read_networks(rows, batch_association="siteId=42")

    def test_export_preserves_all_rows_and_refuses_to_overwrite(self):
        networks = [
            {**REMOTE, "name": 'London, "HQ"'},
            {"originId": 124, "name": "Büro", "ipAddress": "172.20.0.4", "prefixLength": 24, "networkId": 5},
            {"originId": 125, "name": "Lab", "ipAddress": "192.168.55.0", "prefixLength": 24, "tunnelId": 6},
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.csv"
            backup = export_networks(path, networks)
            self.assertEqual(backup.count, 3)
            self.assertIsNone(backup.issue)
            with path.open(encoding="utf-8", newline="") as source:
                raw = csv.DictReader(source)
                self.assertEqual(raw.fieldnames, ["name", "cidr", "siteId", "networkId", "tunnelId"])
                self.assertEqual([row["cidr"] for row in raw], ["10.20.0.0/24", "172.20.0.4/24", "192.168.55.0/24"])
                source.seek(0)
                self.assertEqual(read_networks(source), [
                    {key: value for key, value in item.items() if key != "originId"} for item in networks
                ])
            previous_data = path.read_bytes()
            with self.assertRaisesRegex(ValueError, "already exists"):
                export_networks(path, [REMOTE])
            self.assertEqual(path.read_bytes(), previous_data)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(Path(folder).iterdir()), [path])

    def test_export_retains_legacy_rows_that_require_review_before_importing(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "legacy.csv"
            backup = export_networks(path, [{**REMOTE, "ipAddress": "198.51.100.0"}])
            self.assertEqual(backup.count, 1)
            self.assertIn("Line 2", backup.issue)
            self.assertIn("198.51.100.0/24", path.read_text(encoding="utf-8"))

    def test_cidr_and_api_columns(self):
        self.assertEqual(
            read_networks(csv_source("London,10.20.0.0/24,42,,\n")),
            [PAYLOAD],
        )
        source = io.StringIO(
            "name,ipAddress,prefixLength,tunnelId\nHQ,192.168.20.7,24,38\n"
        )
        self.assertEqual(
            read_networks(source),
            [{"name": "HQ", "ipAddress": "192.168.20.7", "prefixLength": 24, "tunnelId": 38}],
        )

    def test_rejects_invalid_and_duplicate_rows(self):
        for rows in (
            " ,10.20.0.0/24,42,,\n",
            "London,2001:db8::/48,42,,\n",
            "London,10.20.0.0/24,42,,43\n",
            "London,10.20.0.0/24,,,\n",
            "London,10.20.0.0/24,42,,,extra\n",
            "London,10.20.0.0/24,42,,\nLondon,10.20.0.7/24,42,,\n",
        ):
            with self.subTest(rows=rows), self.assertRaisesRegex(ValueError, "Line "):
                read_networks(csv_source(rows))

    def test_selects_specific_rows_or_all(self):
        self.assertEqual(select_rows("3,1-2,2", 4), [0, 1, 2])
        self.assertEqual(select_rows("all", 3), [0, 1, 2])
        self.assertEqual(select_rows("", 3), [])
        with self.assertRaises(ValueError):
            select_rows("3-7", 4)


class APITests(unittest.TestCase):
    def setUp(self):
        self.opener = Mock()
        self.api = SecureAccess(
            Credentials("test-id", "test-secret"), opener=self.opener, interval=0
        )
        self.token = {"access_token": "test-token", "expires_in": 3600}

    def test_concurrent_creates_share_an_oauth_token(self):
        together = Barrier(3, timeout=3)

        def respond(request, *, timeout):
            if request.full_url.endswith("/auth/v2/token"):
                return self.response(200, self.token)
            together.wait()
            return self.response(200, REMOTE)

        self.opener.open.side_effect = respond
        with ThreadPoolExecutor(max_workers=3) as pool:
            self.assertEqual(list(pool.map(self.api.create_network, [PAYLOAD] * 3)), [123] * 3)
        auth = [call for call in self.opener.open.call_args_list
                if call.args[0].full_url.endswith("/auth/v2/token")]
        self.assertEqual(len(auth), 1)

    def test_paused_request_does_not_acquire_an_oauth_token(self):
        self.opener.open.return_value = self.response(200, self.token)
        with request_admission(lambda: True), self.assertRaises(RequestStopped):
            self.api.get_network(123)
        self.opener.open.assert_not_called()

    def test_verified_delete_does_not_retry_with_a_new_token(self):
        self.opener.open.side_effect = [
            self.response(200, self.token), self.response(200, REMOTE),
            HTTPError("url", 401, "", {}, io.BytesIO()),
        ]
        with self.api.reserve_delete():
            self.assertEqual(self.api.get_network(123), REMOTE)
            with self.assertRaises(ApiError) as caught:
                self.api.delete_network(123)
        self.assertEqual(caught.exception.status, 401)
        self.assertEqual(self.api.refresh_at, 0)
        self.assertEqual(self.opener.open.call_count, 3)

    def test_create_request_caps_the_name_without_mutating_the_input(self):
        self.opener.open.side_effect = [self.response(200, self.token), self.response(200, REMOTE)]
        record = {**PAYLOAD, "name": "A" * 50}
        self.api.create_network(record)
        request = self.opener.open.call_args.args[0]
        self.assertEqual(json.loads(request.data)["name"], "A" * 49)
        self.assertEqual(record["name"], "A" * 50)

    def test_create_request_expands_ampersands_before_capping_the_api_payload(self):
        self.opener.open.side_effect = [self.response(200, self.token), self.response(200, REMOTE)]
        record = {**PAYLOAD, "name": "A" * 42 + "&Work"}
        self.api.create_network(record)
        request = self.opener.open.call_args.args[0]
        self.assertEqual(json.loads(request.data)["name"], "A" * 42 + " and Wo")
        self.assertEqual(record["name"], "A" * 42 + "&Work")

    def test_lists_all_pages_of_sites_with_their_association_ids(self):
        sites = [{"name": f"Site {index}", "siteId": index, "originId": 1000 + index}
                 for index in range(1, 102)]
        self.opener.open.side_effect = [
            self.response(200, self.token), self.response(200, sites[:100]), self.response(200, sites[100:]),
        ]
        self.assertEqual(self.api.list_sites(), sites)
        paths = [call.args[0].full_url for call in self.opener.open.call_args_list[1:]]
        self.assertEqual(paths, [
            "https://api.sse.cisco.com/deployments/v2/sites?page=1&limit=100",
            "https://api.sse.cisco.com/deployments/v2/sites?page=2&limit=100",
        ])

    @staticmethod
    def response(status, value=None):
        response = io.BytesIO(json.dumps(value).encode())
        response.status = status
        return response

    def test_basic_auth_prefixed_paths_and_pagination(self):
        page = [dict(REMOTE, originId=i) for i in range(1, 101)]
        self.opener.open.side_effect = [
            self.response(200, self.token),
            self.response(200, page),
            self.response(200, [dict(REMOTE, originId=101)]),
            self.response(200, REMOTE),
            self.response(204),
        ]
        self.assertEqual(len(self.api.list_networks()), 101)
        self.assertEqual(self.api.create_network(PAYLOAD), 123)
        self.api.delete_network(123)
        auth, first, second, post, delete = [call.args[0] for call in self.opener.open.call_args_list]
        self.assertEqual(auth.full_url, "https://api.sse.cisco.com/auth/v2/token")
        self.assertEqual(auth.data, b"grant_type=client_credentials")
        self.assertEqual(
            auth.get_header("Authorization"), "Basic " + base64.b64encode(b"test-id:test-secret").decode()
        )
        self.assertEqual(first.full_url, "https://api.sse.cisco.com/deployments/v2/internalnetworks?page=1&limit=100")
        self.assertTrue(second.full_url.endswith("?page=2&limit=100"))
        self.assertEqual(post.get_header("Authorization"), "Bearer test-token")
        self.assertEqual(json.loads(post.data), PAYLOAD)
        self.assertTrue(delete.full_url.endswith("/internalnetworks/123"))

    def test_write_timeout_is_ambiguous_and_never_retried(self):
        self.opener.open.side_effect = [
            self.response(200, self.token), URLError("test-secret"),
        ]
        with self.assertRaises(ApiError) as caught:
            self.api.create_network(PAYLOAD)
        self.assertTrue(caught.exception.uncertain)
        self.assertNotIn("test-secret", str(caught.exception))
        self.assertEqual(self.opener.open.call_count, 2)

    def test_rate_limit_is_actionable_and_definitive(self):
        self.opener.open.side_effect = [
            self.response(200, self.token),
            HTTPError("url", 429, "test-secret", {"Retry-After": "18"}, io.BytesIO()),
        ]
        with self.assertRaisesRegex(ApiError, "18 seconds") as caught:
            self.api.create_network(PAYLOAD)
        self.assertFalse(caught.exception.uncertain)
        self.assertEqual(caught.exception.retry_after, 18)
        self.assertNotIn("test-secret", str(caught.exception))

    def test_create_validation_error_shows_cisco_reason_without_credentials(self):
        response_body = io.BytesIO(json.dumps({
            "statusCode": 400,
            "message": "Invalid internal network name.\nAuthorization: Bearer test-token test-id test-secret",
        }).encode())
        self.opener.open.side_effect = [
            self.response(200, self.token),
            HTTPError("url", 400, "Bad Request", {}, response_body),
        ]

        with self.assertRaises(ApiError) as caught:
            self.api.create_network(PAYLOAD)

        message = str(caught.exception)
        self.assertIn("Invalid internal network name.", message)
        self.assertFalse(caught.exception.uncertain)
        self.assertNotIn("\n", message)
        for credential in ("test-token", "test-id", "test-secret"):
            self.assertNotIn(credential, message)

    def test_does_not_forward_auth_on_redirect(self):
        api = SecureAccess(Credentials("test-id", "test-secret"), interval=0)
        handler = next(item for item in api.opener.handlers if isinstance(item, HTTPRedirectHandler))
        redirected = handler.redirect_request(
            Request("https://api.sse.cisco.com"), None, 302, "", {}, "https://example.com"
        )
        self.assertIsNone(redirected)

    def test_auth_404_does_not_mean_a_network_is_absent(self):
        self.opener.open.side_effect = HTTPError("url", 404, "", {}, io.BytesIO())
        with self.assertRaisesRegex(ApiError, "Cisco authentication returned HTTP 404"):
            self.api.get_network(123)


class RequestBudgetTests(unittest.TestCase):
    def test_replacing_a_client_keeps_same_key_cooldown(self):
        session = ClientSession()
        old = session(Credentials("key", "old-secret"))
        old.deployment_budget.defer(30)
        renewed = session(Credentials("key", "new-secret"))
        with self.assertRaisesRegex(ApiError, "rate limit is active"):
            renewed.deployment_budget.acquire()
        self.assertEqual(renewed.credentials.secret, "new-secret")
        session(Credentials("other-key", "new-secret")).deployment_budget.acquire()

    def test_deployments_budget_allows_bursts_and_observes_every_window(self):
        now = 0.0
        starts = []
        budget = RequestBudget(DEPLOYMENT_WINDOWS, clock=lambda: now)

        def advance(seconds):
            nonlocal now
            now += seconds

        with patch.object(budget.condition, "wait", side_effect=advance):
            for _ in range(352):
                budget.acquire()
                starts.append(now)

        self.assertEqual(starts[:5], [0.0] * 5)
        for limit, window in DEPLOYMENT_WINDOWS:
            self.assertTrue(all(later - earlier >= window for earlier, later in zip(starts, starts[limit:])))

    def test_pause_does_not_spend_the_next_request_permit(self):
        stop = Event()
        budget = RequestBudget(((1, 60.0),), clock=lambda: 10.0)
        budget.acquire()
        with request_admission(stop.is_set), patch.object(budget.condition, "wait", side_effect=lambda _: stop.set()):
            with self.assertRaises(RequestStopped):
                budget.acquire()
        self.assertEqual(list(budget.starts), [10.0])

    def test_unused_reservation_permits_are_released(self):
        budget = RequestBudget(((2, 60.0),), clock=lambda: 10.0)
        with budget.reserve(2) as consume:
            consume()
        budget.acquire()
        self.assertEqual(list(budget.starts), [10.0, 10.0])


class JobTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "state" / "progress.sqlite3"
        self.client = Mock()
        self.client.fingerprint = "tenant-a"
        self.client.list_networks.return_value = []
        self.client.create_network.return_value = 999
        self.client.reserve_delete.return_value = nullcontext()
        self.client.get_network.return_value = REMOTE

    def run_saved(self, store, retry=lambda: False):
        run_job(store, self.client, emit=lambda _message: None, approve_retry=retry)

    def test_rate_limited_create_resumes_without_repeating_completed_rows(self):
        other = {**PAYLOAD, "name": "Other", "ipAddress": "10.21.0.0"}
        self.client.create_network.side_effect = [
            123, ApiError("rate limited", status=429, retry_after=3), 124,
        ]
        with JobStore(self.path) as store, patch("secure_access.jobs.wait_for_rate_limit", return_value=True) as wait:
            job = store.start("create", self.client.fingerprint, [PAYLOAD, other])
            self.run_saved(store)
            self.assertEqual([item.state for item in store.items(job.id)], ["done", "done"])
        self.assertEqual(wait.call_args.args[0], 3)
        self.assertEqual(self.client.list_networks.call_count, 2)
        self.assertEqual(self.client.create_network.call_args_list, [call(PAYLOAD), call(other), call(other)])

    def test_rate_limit_before_saving_a_create_can_pause_or_retry(self):
        for resume in (False, True):
            path = self.path.parent.parent / f"resume-{resume}" / "progress.sqlite3"
            self.client.list_networks.side_effect = [ApiError("rate limited", status=429), []]
            self.client.create_network.reset_mock()
            with (
                self.subTest(resume=resume),
                JobStore(path) as store,
                patch("secure_access.jobs.wait_for_rate_limit", return_value=resume) as wait,
            ):
                run_job(store, self.client, emit=lambda _: None, approve_retry=lambda: False,
                        start=("create", [PAYLOAD]))
                self.assertEqual(wait.call_args.args[0], 60)
                if resume:
                    self.assertEqual(store.items(store.latest().id)[0].state, "done")
                    self.client.create_network.assert_called_once_with(PAYLOAD)
                else:
                    self.assertIsNone(store.latest())
                    self.client.create_network.assert_not_called()

    def test_mixed_parallel_rate_limit_and_bad_input_stop_the_batch(self):
        other = {**PAYLOAD, "name": "Other", "ipAddress": "10.21.0.0"}
        barrier = Barrier(2, timeout=3)

        def create(payload):
            barrier.wait()
            if payload == PAYLOAD:
                raise ApiError("rate limited", status=429, retry_after=3)
            raise ApiError("invalid network", status=400)

        self.client.create_network.side_effect = create
        with JobStore(self.path) as store, patch("secure_access.jobs.wait_for_rate_limit") as wait:
            job = store.start("create", self.client.fingerprint, [PAYLOAD, other])
            with self.assertRaisesRegex(ApiError, "invalid network"):
                run_job(store, self.client, emit=lambda _: None, approve_retry=lambda: False, workers=2)
            self.assertEqual([item.state for item in store.items(job.id)], ["pending", "pending"])
        wait.assert_not_called()

    def test_rate_limited_delete_still_stops_for_manual_resume(self):
        self.client.delete_network.side_effect = ApiError("rate limited", status=429, retry_after=3)
        with JobStore(self.path) as store, patch("secure_access.jobs.wait_for_rate_limit") as wait:
            store.start("delete", self.client.fingerprint, [REMOTE])
            with self.assertRaisesRegex(ApiError, "rate limited"):
                self.run_saved(store)
            self.assertEqual(store.next_item().state, "pending")
        wait.assert_not_called()

    def test_numbered_menu_does_not_save_a_create_batch_before_authentication(self):
        self.client.list_networks.side_effect = ApiError("OAuth token rejected", status=401)
        with JobStore(self.path) as store:
            terminal = Terminal(store)
            terminal.client = self.client
            with self.assertRaisesRegex(ApiError, "OAuth token rejected"), redirect_stdout(io.StringIO()):
                terminal.start("create", [PAYLOAD])
            self.assertIsNone(store.latest())
        self.client.create_network.assert_not_called()

    def test_missing_current_timestamp_cannot_verify_a_timestamped_delete_preview(self):
        saved = {**REMOTE, "createdAt": "2026-12-05T19:00:00Z", "modifiedAt": "2026-12-06T19:00:00Z"}
        self.assertTrue(delete_target_changed(saved, REMOTE))
        self.assertFalse(delete_target_changed(REMOTE, saved))

    def test_delete_rechecks_after_waiting_for_capacity(self):
        now = 10.0
        remote = dict(REMOTE)
        opener = Mock()

        def respond(request, *, timeout):
            if request.full_url.endswith("/auth/v2/token"):
                return APITests.response(200, {"access_token": "test-token", "expires_in": 3600})
            if request.get_method() == "GET":
                return APITests.response(200, remote)
            return APITests.response(204)

        def wait_for_quota(seconds):
            nonlocal now
            now += seconds
            remote["name"] = "Changed while waiting"

        api = SecureAccess(Credentials("key", "secret"), opener=opener)
        api.deployment_budget = RequestBudget(((2, 60.0),), clock=lambda: now)
        api.deployment_budget.acquire()
        opener.open.side_effect = respond
        with JobStore(self.path) as store, patch.object(api.deployment_budget.condition, "wait", side_effect=wait_for_quota):
            store.start("delete", api.fingerprint, [REMOTE])
            with self.assertRaisesRegex(ValueError, "changed after preview"):
                run_job(store, api, emit=lambda _: None, approve_retry=lambda: False)
            self.assertEqual(store.next_item().state, "pending")
        self.assertFalse(any(call.args[0].get_method() == "DELETE" for call in opener.open.call_args_list))

    def test_definitive_delete_rejection_preserves_an_earlier_uncertain_result(self):
        self.client.delete_network.side_effect = ApiError("OAuth token rejected", status=401)
        with JobStore(self.path) as store:
            job = store.start("delete", "tenant-a", [REMOTE])
            store.record(job, store.next_item(), "in_flight", "Earlier response lost.")
            with self.assertRaisesRegex(ApiError, "OAuth token rejected"):
                self.run_saved(store)
            self.assertEqual(store.next_item().state, "in_flight")

    def test_failed_worker_closes_admission_before_coordinator_collects_it(self):
        import secure_access.jobs as jobs

        second = {**REMOTE, "name": "Other", "originId": 124}
        first_done = Event()
        real_wait = jobs.wait
        self.client.get_network.side_effect = {123: REMOTE, 124: second}.get

        def delete(origin):
            if origin == 123:
                raise ApiError("first request failed")

        def collect_after_workers_finish(active, **_kwargs):
            return real_wait(active)

        def emit(message):
            if message.startswith("[2/"):
                self.assertTrue(first_done.wait(2))

        self.client.delete_network.side_effect = delete
        pool = ThreadPoolExecutor(max_workers=2)
        real_submit = pool.submit

        def submit(function, *args):
            future = real_submit(function, *args)
            if args[2].number == 1:
                future.add_done_callback(lambda _: first_done.set())
            return future

        with (
            JobStore(self.path) as store,
            patch.object(jobs, "ThreadPoolExecutor", return_value=pool),
            patch.object(pool, "submit", side_effect=submit),
            patch.object(jobs, "wait", side_effect=collect_after_workers_finish),
        ):
            store.start("delete", "tenant-a", [REMOTE, second])
            with self.assertRaisesRegex(ApiError, "first request failed"):
                run_job(store, self.client, emit=emit, approve_retry=lambda: False, workers=2)
        self.client.delete_network.assert_called_once_with(123)

    def test_parallel_batches_overlap_create_and_delete_requests(self):
        rows = [{**PAYLOAD, "name": f"Site {i}", "ipAddress": f"10.20.{i}.0", "originId": i} for i in range(1, 4)]
        for action in ("create", "delete"):
            with self.subTest(action=action), JobStore(self.path) as store:
                barrier = Barrier(3, timeout=3)
                client = Mock(fingerprint="tenant-a")
                client.list_networks.return_value = []
                client.get_network.side_effect = {row["originId"]: row for row in rows}.get
                client.reserve_delete.return_value = nullcontext()

                def create(payload):
                    barrier.wait()
                    return payload["originId"]

                def delete(origin):
                    barrier.wait()

                client.create_network.side_effect = create
                client.delete_network.side_effect = delete
                job = store.start(action, "tenant-a", rows)
                run_job(store, client, emit=lambda _: None, approve_retry=lambda: False, workers=3)
                self.assertEqual([item.state for item in store.items(job.id)], ["done"] * 3)

    def test_parallel_failure_checkpoints_other_started_rows_and_leaves_later_rows_pending(self):
        rows = [{**PAYLOAD, "name": f"Site {i}", "ipAddress": f"10.20.{i}.0"} for i in range(1, 4)]
        barrier = Barrier(2, timeout=3)
        failure_observed = Event()

        def create(payload):
            barrier.wait()
            if payload["name"] == "Site 1":
                raise ApiError("write outcome unknown", uncertain=True)
            if not failure_observed.wait(3):
                raise AssertionError("Coordinator did not checkpoint the failed request")
            return 102

        def emit(note):
            if "write outcome unknown" in note:
                failure_observed.set()

        self.client.create_network.side_effect = create
        with JobStore(self.path) as store:
            job = store.start("create", "tenant-a", rows)
            with self.assertRaisesRegex(ApiError, "write outcome unknown"):
                run_job(store, self.client, emit=emit, approve_retry=lambda: False, workers=2)
            self.assertEqual([item.state for item in store.items(job.id)], ["in_flight", "done", "pending"])
            self.assertEqual(self.client.create_network.call_count, 2)

    def test_overlapping_creates_run_in_order_even_with_multiple_workers(self):
        rows = [{**PAYLOAD, "name": "First"}, {**PAYLOAD, "name": "Second", "prefixLength": 25}]
        coordinator = get_ident()

        def create(payload):
            self.assertEqual(get_ident(), coordinator)
            return 100

        self.client.create_network.side_effect = create
        with JobStore(self.path) as store:
            store.start("create", "tenant-a", rows)
            run_job(store, self.client, emit=lambda _: None, approve_retry=lambda: False, workers=3)
            self.assertEqual(self.client.create_network.call_count, 2)

    def test_saved_names_are_capped_for_new_attempts_and_reconcile_after_restart(self):
        original = {**PAYLOAD, "name": "A" * 50}
        expected = {**PAYLOAD, "name": "A" * 49}
        with JobStore(self.path) as store:
            store.start("create", "tenant-a", [original])
            self.client.create_network.side_effect = ApiError("timed out", uncertain=True)
            with self.assertRaises(ApiError):
                self.run_saved(store)
            self.client.create_network.assert_called_once_with(expected)
        with JobStore(self.path) as store:
            self.client.create_network.reset_mock(side_effect=True)
            self.client.list_networks.return_value = [{**expected, "originId": 123}]
            self.run_saved(store)
            self.client.create_network.assert_not_called()
            self.assertIsNone(store.active())

    def test_saved_job_finds_a_full_length_name_sent_by_an_older_version(self):
        original = {**PAYLOAD, "name": "A" * 50}
        with JobStore(self.path) as store:
            job = store.start("create", "tenant-a", [original])
            store.record(job, store.next_item(), "in_flight", "Previous version sent the full name.")
            self.client.list_networks.return_value = [{**original, "originId": 123}]
            self.run_saved(store)
            self.client.create_network.assert_not_called()
            self.assertIsNone(store.active())

    def test_saved_create_job_reconciles_original_ampersand_name(self):
        original = {**PAYLOAD, "name": "Research & Development"}
        with JobStore(self.path) as store:
            for live_name in ("Research & Development", "Research and Development"):
                with self.subTest(live_name=live_name):
                    self.client.list_networks.return_value = [{**original, "name": live_name, "originId": 123}]
                    job = store.start("create", "tenant-a", [original])
                    store.record(job, store.next_item(), "in_flight", "Previous write lost its response.")
                    self.run_saved(store)
                    self.assertIsNone(store.active())
        self.client.create_network.assert_not_called()

    def test_resume_after_commit_and_lost_create_response(self):
        second = {**PAYLOAD, "name": "Berlin", "ipAddress": "10.21.0.0"}
        with JobStore(self.path) as store:
            store.start("create", "tenant-a", [PAYLOAD, second])
            self.client.create_network.side_effect = ApiError("timed out", uncertain=True)
            with self.assertRaises(ApiError):
                self.run_saved(store)
            self.assertEqual(store.next_item().state, "in_flight")
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o700)

        with JobStore(self.path) as store:
            self.client.list_networks.return_value = [REMOTE]
            self.client.create_network.reset_mock(side_effect=True)
            self.run_saved(store)
            self.client.create_network.assert_called_once_with(second)
            self.assertIsNone(store.active())
            self.assertEqual([item.state for item in store.items(1)], ["done", "done"])

    def test_resume_cannot_blindly_replay_ambiguous_create(self):
        with JobStore(self.path) as store:
            store.start("create", "tenant-a", [PAYLOAD])
            self.client.create_network.side_effect = KeyboardInterrupt
            with self.assertRaises(KeyboardInterrupt):
                self.run_saved(store)
            self.client.create_network.reset_mock(side_effect=True)
            self.run_saved(store)
            self.client.create_network.assert_not_called()
            self.assertEqual(store.next_item().state, "in_flight")
            self.run_saved(store, retry=lambda: True)
            self.client.create_network.assert_called_once_with(PAYLOAD)
            self.assertIsNone(store.active())

    def test_rechecks_after_retry_confirmation_if_inventory_has_since_updated(self):
        with JobStore(self.path) as store:
            store.start("create", "tenant-a", [PAYLOAD])
            self.client.create_network.side_effect = ApiError("timed out", uncertain=True)
            with self.assertRaises(ApiError):
                self.run_saved(store)
            self.client.create_network.reset_mock(side_effect=True)
            self.client.list_networks.side_effect = [[], [REMOTE]]
            self.run_saved(store, retry=lambda: True)
            self.client.create_network.assert_not_called()
            self.assertIsNone(store.active())

    def test_definitive_rejection_after_an_ambiguous_attempt_keeps_it_ambiguous(self):
        with JobStore(self.path) as store, patch("secure_access.jobs.wait_for_rate_limit") as wait:
            store.start("create", "tenant-a", [PAYLOAD])
            self.client.create_network.side_effect = [
                ApiError("timed out", uncertain=True),
                ApiError("rate limited", status=429, retry_after=2),
            ]
            with self.assertRaises(ApiError):
                self.run_saved(store)
            with self.assertRaises(ApiError):
                self.run_saved(store, retry=lambda: True)
            self.assertEqual(store.next_item().state, "in_flight")
        wait.assert_not_called()

    def test_does_not_replay_delete_after_lost_response(self):
        with JobStore(self.path) as store:
            store.start("delete", "tenant-a", [REMOTE])
            self.client.delete_network.side_effect = ApiError("timed out", uncertain=True)
            with self.assertRaises(ApiError):
                self.run_saved(store)
            self.assertEqual(store.next_item().state, "in_flight")

        with JobStore(self.path) as store:
            self.client.delete_network.reset_mock(side_effect=True)
            self.client.get_network.return_value = None
            self.run_saved(store)
            self.client.delete_network.assert_not_called()
            self.assertIsNone(store.active())

    def test_changed_delete_target_and_other_credentials_are_blocked(self):
        with JobStore(self.path) as store:
            store.start("delete", "tenant-a", [REMOTE])
            self.client.fingerprint = "tenant-b"
            with self.assertRaisesRegex(ValueError, "API key"):
                self.run_saved(store)
            self.client.get_network.assert_not_called()

            self.client.fingerprint = "tenant-a"
            self.client.get_network.return_value = {**REMOTE, "name": "Changed"}
            with self.assertRaisesRegex(ValueError, "changed"):
                self.run_saved(store)
            self.client.delete_network.assert_not_called()
            self.assertEqual(store.next_item().state, "pending")
            store.skip_next()
            self.assertIsNone(store.active())

    def test_definitive_api_failure_is_safe_to_resume(self):
        with JobStore(self.path) as store:
            store.start("create", "tenant-a", [PAYLOAD])
            self.client.create_network.side_effect = ApiError("invalid network", status=400)
            with self.assertRaises(ApiError):
                self.run_saved(store)
            self.assertEqual(store.next_item().state, "pending")
            self.client.create_network.reset_mock(side_effect=True)
            retry = Mock(return_value=False)
            self.run_saved(store, retry=retry)
            self.client.create_network.assert_called_once_with(PAYLOAD)
            retry.assert_not_called()

    def test_only_one_process_can_open_the_progress_store(self):
        with JobStore(self.path):
            with self.assertRaisesRegex(ValueError, "already running"):
                with JobStore(self.path):
                    self.fail("Acquired a second lock")

    def test_terminal_deletes_only_the_confirmed_selection(self):
        self.client.list_networks.return_value = [
            {**REMOTE, "originId": 100, "name": "Do not delete"},
            REMOTE,
        ]
        with JobStore(self.path) as store:
            terminal = Terminal(store)
            terminal.client = self.client
            with patch("builtins.input", side_effect=["2", "2", "", "2", "2", "DELETE 1", "4", "0"]):
                with redirect_stdout(io.StringIO()) as output:
                    terminal.run()
            self.client.delete_network.assert_called_once_with(123)
            self.assertIn("Delete cancelled.", output.getvalue())
            self.assertIn("Done 1", output.getvalue())

    def test_terminal_remove_all_requires_specific_confirmation(self):
        networks = [
            {**REMOTE, "originId": 100, "name": "Office"},
            REMOTE,
            {**REMOTE, "originId": 456, "name": "Lab"},
        ]
        self.client.list_networks.return_value = networks
        self.client.get_network.side_effect = networks
        with JobStore(self.path) as store:
            terminal = Terminal(store)
            terminal.client = self.client
            choices = ["8", "DELETE 3", "8", "DELETE ALL 3", "4", "0"]
            with patch("builtins.input", side_effect=choices), redirect_stdout(io.StringIO()) as output:
                terminal.run()
            self.assertEqual(self.client.delete_network.call_args_list, [call(100), call(123), call(456)])
            self.assertEqual([item.state for item in store.items(1)], ["done", "done", "done"])
            self.assertIn("Delete cancelled.", output.getvalue())
            self.assertIn("Done 3", output.getvalue())


class CredentialTests(unittest.TestCase):
    def test_blank_credentials_are_rejected(self):
        for key, secret in (("", "secret"), ("key", ""), (" ", "secret"), ("key", " ")):
            with self.subTest(key=key, secret=secret), self.assertRaises(ValueError):
                validate_credentials(key, secret)

    def test_hidden_input_and_native_vault_round_trip(self):
        vault = Mock()
        with patch("secure_access.credentials.system_vault", return_value=vault):
            with patch("secure_access.credentials.getpass", side_effect=["test-key", "test-secret"]):
                with redirect_stdout(io.StringIO()) as output:
                    saved = configure_credentials(None)
            self.assertNotIn("test-secret", output.getvalue())
            service, account, stored = vault.set_password.call_args.args
            vault.get_password.return_value = stored
            loaded = read_credentials()
            vault.get_password.assert_called_once_with(service, account)
            self.assertEqual(loaded, saved)

    def test_cannot_overwrite_original_credentials_for_active_job(self):
        fingerprint = Credentials("original", "test-secret").fingerprint
        with patch("secure_access.credentials.system_vault") as vault:
            with patch("secure_access.credentials.getpass", side_effect=["other-key", "test-secret"]):
                with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "original API key ID"):
                    configure_credentials(fingerprint)
            vault.assert_not_called()
