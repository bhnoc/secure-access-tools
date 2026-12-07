import asyncio
from contextlib import nullcontext
from pathlib import Path
import tempfile
from threading import Barrier, Event
import unittest
from unittest.mock import Mock, call

from textual.widgets import Button, ContentSwitcher, DataTable, Input, OptionList, Select, Static, TabbedContent

from secure_access.activity import ACTIVITY_PAGE_SIZE
from secure_access.api import ApiError, Credentials, RequestBudget
from secure_access.csv_input import read_networks
from secure_access.tui import InteractiveTerminal


KEY = Credentials("test-id", "test-secret")
HQ = {"originId": 101, "name": "Head office", "ipAddress": "10.20.0.0", "prefixLength": 24, "siteId": 42}
LAB = {"originId": 102, "name": "Research lab", "ipAddress": "10.99.0.0", "prefixLength": 24, "tunnelId": 15}


class TUITests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.api = Mock(fingerprint=KEY.fingerprint)
        self.api.list_networks.return_value = [HQ, LAB]
        self.api.list_activity.return_value = []
        self.api.get_network.side_effect = {101: HQ, 102: LAB}.get
        self.api.reserve_delete.return_value = nullcontext()
        self.api.create_network.return_value = 103
        self.save_credentials = Mock()
        self.app = InteractiveTerminal(
            self.directory / "state" / "progress.sqlite3",
            credential_reader=lambda: KEY,
            credential_writer=self.save_credentials,
            client_factory=lambda _: self.api,
        )
        self.addCleanup(self.app.close_worker)

    async def ready(self, pilot):
        for _ in range(100):
            if not self.app.busy:
                await pilot.pause()
                return
            await asyncio.sleep(0.01)
        self.fail("The TUI stayed busy")

    async def enter_networks(self, pilot):
        await pilot.click("#open-networks")
        await self.ready(pilot)

    async def test_bhnoc_theme_keeps_primary_action_and_focus_visually_distinct(self):
        async with self.app.run_test(size=(60, 22)) as pilot:
            self.assertEqual(self.app.theme, "bhnoc-dark")
            self.assertEqual(self.app.current_theme.background.lower(), "#0a0a0a")
            self.assertEqual(self.app.query_one("#open-networks", Button).styles.background.hex.lower(), "#ffffff")
            await self.enter_networks(pilot)
            field = self.app.query_one("#inventory-filter", Input).focus()
            await pilot.pause()
            self.assertEqual(field.styles.border_top[1].hex.lower(), "#26e4b0")

    async def test_main_menu_opens_logs_without_opening_the_network_job_store(self):
        async with self.app.run_test(size=(60, 22)) as pilot:
            switcher = self.app.query_one("#features", ContentSwitcher)
            self.assertEqual(switcher.current, "main-menu")
            await pilot.click("#open-logs")
            await self.ready(pilot)
            self.assertEqual(switcher.current, "log-viewer")
            self.api.list_networks.assert_not_called()
            self.api.list_activity.assert_called_once()
            self.assertFalse((self.directory / "state").exists())
            await pilot.press("f10")
            self.assertEqual(switcher.current, "main-menu")
            await self.enter_networks(pilot)
            self.assertEqual(switcher.current, "network-management")
            self.api.list_networks.assert_called_once()

    async def test_activity_search_uses_ip_and_action_and_pages_the_same_window(self):
        first = dict(timestamp=1765116500000, sourceip="10.20.0.10", destinationip="10.99.0.4",
                     verdict="blocked", type="firewall")
        next_event = {**first, "destinationip": "10.99.0.5"}
        self.api.list_activity.side_effect = [[], [first] * ACTIVITY_PAGE_SIZE, [next_event]]
        async with self.app.run_test(size=(60, 22)) as pilot:
            await pilot.click("#open-logs")
            await self.ready(pilot)
            ip = self.app.query_one("#activity-ip", Input)
            ip.value = "invalid-ip"
            await pilot.click("#activity-search")
            await pilot.pause()
            self.api.list_activity.assert_called_once()
            self.assertTrue(self.app.query_one("#status", Static).has_class("error"))

            ip.value = "10.20.0.10"
            self.app.query_one("#activity-action", Select).value = "blocked"
            await pilot.click("#activity-search")
            await self.ready(pilot)
            window, offset = self.api.list_activity.call_args.args
            self.assertEqual((window.ip, window.verdict, offset), ("10.20.0.10", "blocked", 0))
            self.assertEqual(window.end_ms - window.start_ms, 900_000)
            self.assertEqual(self.app.query_one("#activity-table", DataTable).row_count, ACTIVITY_PAGE_SIZE)

            await pilot.click("#activity-next")
            await self.ready(pilot)
            self.api.list_activity.assert_called_with(window, ACTIVITY_PAGE_SIZE)
            self.assertEqual(self.app.query_one("#activity-table", DataTable).row_count, 1)
            self.assertTrue(self.app.query_one("#activity-next", Button).disabled)

    async def test_export_fetches_the_complete_inventory_and_uses_the_import_format(self):
        additional = {**LAB, "originId": 103, "name": "New site", "ipAddress": "10.98.0.0"}
        self.api.list_networks.side_effect = [[HQ, LAB], [HQ, LAB, additional]]
        destination = self.directory / "backup.csv"
        async with self.app.run_test(size=(60, 22)) as pilot:
            await self.enter_networks(pilot)
            self.app.query_one("#inventory-filter", Input).value = "lab"
            await pilot.pause()
            table = self.app.query_one("#inventory-table", DataTable)
            table.focus()
            await pilot.press("space")
            await pilot.click("#export-all")
            self.app.screen.query_one("#export-path", Input).value = str(destination)
            await pilot.press("enter")
            await self.ready(pilot)
            with destination.open(encoding="utf-8", newline="") as source:
                payloads = read_networks(source)
            self.assertEqual([row["name"] for row in payloads], [HQ["name"], LAB["name"], additional["name"]])
            self.assertEqual(table.row_count, 1)
            self.assertEqual(self.app.selected, {102})
            self.assertEqual(self.api.list_networks.call_count, 2)
            self.api.delete_network.assert_not_called()
            self.api.create_network.assert_not_called()

    async def test_failed_inventory_fetch_leaves_no_csv_to_mistake_for_a_backup(self):
        self.api.list_networks.side_effect = [[HQ], ApiError("Cisco returned HTTP 503.")]
        destination = self.directory / "backup.csv"
        async with self.app.run_test(size=(80, 24)) as pilot:
            await self.enter_networks(pilot)
            await pilot.click("#export-all")
            self.app.screen.query_one("#export-path", Input).value = str(destination)
            await pilot.press("enter")
            await self.ready(pilot)
            self.assertFalse(destination.exists())
            self.assertEqual(self.app.query_one("#inventory-table", DataTable).row_count, 1)
            self.assertTrue(self.app.query_one("#status").has_class("error"))

    async def test_quit_cancels_inventory_waiting_for_quota(self):
        budget = RequestBudget(((1, 1800.0),))
        budget.acquire()
        entered, released = Event(), Event()

        def wait_for_quota():
            entered.set()
            try:
                budget.acquire()
                return []
            finally:
                released.set()

        self.api.list_networks.side_effect = wait_for_quota
        try:
            async with self.app.run_test(size=(80, 24)) as pilot:
                await pilot.click("#open-networks")
                self.assertTrue(await asyncio.to_thread(entered.wait, 2))
                await pilot.press("ctrl+q")
            self.assertTrue(await asyncio.to_thread(released.wait, 2))
        finally:
            budget.defer(1)

    async def test_filters_and_selects_inventory_with_keyboard(self):
        async with self.app.run_test(size=(80, 24)) as pilot:
            await self.enter_networks(pilot)
            table = self.app.query_one("#inventory-table", DataTable)
            self.assertEqual(table.row_count, 2)
            self.app.query_one("#inventory-filter", Input).value = "lab"
            await pilot.pause()
            self.assertEqual(table.row_count, 1)
            table.focus()
            await pilot.press("space")
            self.assertFalse(self.app.query_one("#remove-selected", Button).disabled)

            await pilot.click("#remove-selected")
            await pilot.pause()
            self.assertTrue(self.app.screen.query_one("#confirm-action", Button).disabled)
            await pilot.press("escape")
            self.api.delete_network.assert_not_called()

            await pilot.click("#remove-selected")
            self.app.screen.query_one("#phrase", Input).value = "DELETE 1"
            await pilot.press("enter")
            await self.ready(pilot)
            self.api.delete_network.assert_called_once_with(102)
            self.assertEqual(self.app.query_one(TabbedContent).active, "progress")

    async def test_remove_all_works_across_filtered_inventory(self):
        async with self.app.run_test(size=(80, 24)) as pilot:
            await self.enter_networks(pilot)
            self.app.query_one("#inventory-filter", Input).value = "lab"
            await pilot.pause()
            await pilot.click("#remove-all")
            self.assertEqual(self.app.screen.query_one("#confirmation-networks", DataTable).row_count, 2)
            phrase = self.app.screen.query_one("#phrase", Input)
            phrase.value = "DELETE 2"
            await pilot.press("enter")
            self.api.delete_network.assert_not_called()
            phrase.value = "DELETE ALL 2"
            await pilot.press("enter")
            await self.ready(pilot)
            self.assertEqual(self.api.delete_network.call_args_list, [call(101), call(102)])

    async def test_import_keeps_a_resumable_job_after_api_error(self):
        path = self.directory / "networks.csv"
        path.write_text("name,cidr,siteId\nNew site,10.55.0.0/24,42\n")
        self.api.create_network.side_effect = [ApiError("Cisco returned HTTP 400.", status=400), 103]
        async with self.app.run_test(size=(80, 24)) as pilot:
            await self.enter_networks(pilot)
            await pilot.press("f2")
            self.app.query_one("#csv-path", Input).value = str(path)
            await pilot.click("#validate-csv")
            await self.ready(pilot)
            self.assertEqual(self.app.query_one("#csv-table", DataTable).row_count, 1)
            await pilot.click("#create")
            self.app.screen.query_one("#phrase", Input).value = "CREATE"
            await pilot.press("enter")
            await self.ready(pilot)
            self.assertEqual(self.app.query_one("#progress-table", DataTable).row_count, 1)
            self.assertFalse(self.app.query_one("#resume", Button).disabled)

            path.unlink()
            await pilot.click("#resume")
            await self.ready(pilot)
            self.assertEqual(self.api.create_network.call_count, 2)
            self.assertTrue(self.app.query_one("#resume", Button).disabled)

    async def test_pause_interrupts_create_autoresume_during_rate_limit_wait(self):
        path = self.directory / "networks.csv"
        path.write_text("name,cidr,siteId\nNew site,10.55.0.0/24,42\n")
        self.api.create_network.side_effect = [ApiError("Too many requests", status=429, retry_after=60), 103]
        async with self.app.run_test(size=(80, 24)) as pilot:
            await self.enter_networks(pilot)
            await pilot.press("f2")
            self.app.query_one("#csv-path", Input).value = str(path)
            await pilot.click("#validate-csv")
            await self.ready(pilot)
            await pilot.click("#create")
            self.app.screen.query_one("#phrase", Input).value = "CREATE"
            await pilot.press("enter")
            status = self.app.query_one("#status", Static)
            for _ in range(100):
                if "resumes automatically in 60s" in str(status.render()):
                    break
                await asyncio.sleep(0.01)
            else:
                self.fail("The TUI did not show the automatic rate-limit wait")
            await pilot.click("#pause")
            await self.ready(pilot)
            self.assertEqual(self.app.progress.next_item.state, "pending")
            self.api.create_network.assert_called_once()
            await pilot.click("#resume")
            await self.ready(pilot)
            self.assertEqual(self.api.create_network.call_count, 2)
            self.assertIsNone(self.app.progress.next_item)

    async def test_rejected_key_does_not_leave_a_tui_create_job(self):
        path = self.directory / "networks.csv"
        path.write_text("name,cidr,siteId\nNew site,10.55.0.0/24,42\n")
        self.api.list_networks.side_effect = ApiError("OAuth token rejected.", status=401)
        async with self.app.run_test(size=(80, 24)) as pilot:
            await self.enter_networks(pilot)
            await pilot.press("f2")
            self.app.query_one("#csv-path", Input).value = str(path)
            await pilot.click("#validate-csv")
            await self.ready(pilot)
            await pilot.click("#create")
            self.app.screen.query_one("#phrase", Input).value = "CREATE"
            await pilot.press("enter")
            await self.ready(pilot)
            self.assertIsNone(self.app.progress.job)
            self.assertTrue(self.app.query_one("#resume", Button).disabled)
            self.api.create_network.assert_not_called()

    async def test_export_refresh_deselects_a_changed_snapshot(self):
        destination = self.directory / "networks.csv"
        self.api.list_networks.side_effect = [[HQ], [{**HQ, "name": "Changed"}]]
        async with self.app.run_test(size=(80, 24)) as pilot:
            await self.enter_networks(pilot)
            self.app.query_one("#inventory-table", DataTable).focus()
            await pilot.press("space")
            self.assertEqual(self.app.selected, {HQ["originId"]})
            await pilot.click("#export-all")
            self.app.screen.query_one("#export-path", Input).value = str(destination)
            await pilot.press("enter")
            await self.ready(pilot)
            self.assertEqual(self.app.selected, set())
            self.assertTrue(self.app.query_one("#remove-selected", Button).disabled)

    async def test_job_progress_reads_one_initial_snapshot_and_reports_each_write(self):
        path = self.directory / "networks.csv"
        path.write_text("name,cidr,siteId\n" + "".join(f"Site {i},10.60.{i}.0/24,42\n" for i in range(10)))
        read_items = Mock(wraps=self.app.store.items)
        self.app.store.items = read_items
        async with self.app.run_test(size=(80, 24)) as pilot:
            await self.enter_networks(pilot)
            await pilot.press("f2")
            self.app.query_one("#csv-path", Input).value = str(path)
            await pilot.click("#validate-csv")
            await self.ready(pilot)
            await pilot.click("#create")
            self.app.screen.query_one("#phrase", Input).value = "CREATE"
            await pilot.press("enter")
            await self.ready(pilot)
            self.assertEqual([item.state for item in self.app.progress.items], ["done"] * 10)
            self.assertLessEqual(read_items.call_count, 3)

    async def test_two_column_csv_uses_the_association_entered_for_the_batch(self):
        path = self.directory / "networks.csv"
        long_name = "New site & service " + "L" * 60
        preview_name = long_name.replace("&", "and")[:49]
        path.write_text(f"name,cidr\n{long_name},10.55.0.0/24\n")
        async with self.app.run_test(size=(60, 22)) as pilot:
            await self.enter_networks(pilot)
            await pilot.press("f2")
            self.app.query_one("#csv-path", Input).value = str(path)
            self.app.query_one("#csv-association", Input).value = "tunnelId=78"
            await pilot.click("#validate-csv")
            await self.ready(pilot)
            await pilot.click("#create")
            preview_row = self.app.screen.query_one("#confirmation-networks", DataTable).get_row_at(0)
            self.assertEqual(str(preview_row[0]), preview_name)
            self.assertEqual(str(preview_row[2]), "Tunnel 78")
            self.app.screen.query_one("#phrase", Input).value = "CREATE"
            await pilot.press("enter")
            await self.ready(pilot)
            self.api.create_network.assert_called_once_with(
                {"name": preview_name, "ipAddress": "10.55.0.0", "prefixLength": 24, "tunnelId": 78}
            )

    async def test_pick_site_filters_and_applies_the_site_id_to_the_import(self):
        path = self.directory / "networks.csv"
        path.write_text("name,cidr\nNew network,10.55.0.0/24\n")
        self.api.list_sites.return_value = [
            {"name": "London", "siteId": 71, "originId": 701},
            {"name": "Manchester", "siteId": 72, "originId": 702},
        ]
        async with self.app.run_test(size=(60, 22)) as pilot:
            await self.enter_networks(pilot)
            await pilot.press("f2")
            self.app.query_one("#csv-path", Input).value = str(path)
            association = self.app.query_one("#csv-association", Input)
            association.value = "siteId=99"
            await pilot.click("#validate-csv")
            await self.ready(pilot)
            self.assertFalse(self.app.query_one("#create", Button).disabled)
            await pilot.click("#pick-site")
            await self.ready(pilot)
            self.app.screen.query_one("#site-filter", Input).value = "manch"
            await pilot.pause()
            self.assertEqual(self.app.screen.query_one("#site-list", OptionList).option_count, 1)
            await pilot.press("enter", "enter")
            await pilot.pause()
            self.assertEqual(association.value, "siteId=72")
            self.assertTrue(self.app.query_one("#create", Button).disabled)
            await pilot.click("#validate-csv")
            await self.ready(pilot)
            table = self.app.query_one("#csv-table", DataTable)
            self.assertEqual(table.get_row_at(0)[2], "Site 72")
            self.api.create_network.assert_not_called()

    async def test_credentials_are_masked_and_saved_through_the_vault(self):
        async with self.app.run_test(size=(80, 24)) as pilot:
            await self.enter_networks(pilot)
            await pilot.press("f4")
            key_id = self.app.query_one("#key-id", Input)
            secret = self.app.query_one("#key-secret", Input)
            self.assertTrue(key_id.password and secret.password)
            key_id.value = "replacement-key"
            secret.value = "replacement-secret"
            await pilot.click("#save-key")
            await self.ready(pilot)
            self.assertEqual(key_id.value, "")
            self.assertEqual(secret.value, "")
            self.save_credentials.assert_called_once_with(Credentials("replacement-key", "replacement-secret"), None)

    async def test_switching_keys_clears_old_resources_even_if_the_refresh_fails(self):
        path = self.directory / "networks.csv"
        path.write_text("name,cidr\nTest,10.40.0.0/24\n")
        self.api.list_activity.return_value = [{"type": "dns", "timestamp": 1796637600000, "verdict": "allowed"}]
        replacement = Mock(fingerprint=Credentials("second", "password").fingerprint)
        replacement.list_networks.side_effect = ApiError("New key cannot list networks.", status=403)
        async with self.app.run_test(size=(80, 24)) as pilot:
            await pilot.click("#open-logs")
            await self.ready(pilot)
            self.assertEqual(self.app.query_one("#activity-table", DataTable).row_count, 1)
            await pilot.press("f10")
            await self.enter_networks(pilot)
            self.assertEqual(self.app.query_one("#inventory-table", DataTable).row_count, 2)
            await pilot.press("f2")
            self.app.query_one("#csv-path", Input).value = str(path)
            association = self.app.query_one("#csv-association", Input)
            association.value = "siteId=42"
            await pilot.click("#validate-csv")
            await self.ready(pilot)
            self.assertFalse(self.app.query_one("#create", Button).disabled)

            self.app.client_factory = lambda _: replacement
            await pilot.press("f4")
            self.app.query_one("#key-id", Input).value = "second"
            self.app.query_one("#key-secret", Input).value = "password"
            await pilot.click("#save-key")
            await self.ready(pilot)
            self.assertEqual(self.app.query_one("#inventory-table", DataTable).row_count, 0)
            self.assertEqual(self.app.query_one("#activity-table", DataTable).row_count, 0)
            self.assertTrue(self.app.query_one("#remove-all", Button).disabled)
            self.assertTrue(self.app.query_one("#create", Button).disabled)
            self.assertEqual(association.value, "")
            self.assertEqual(self.app.query_one("#csv-path", Input).value, str(path))

    async def test_pause_checkpoints_the_current_write_before_next_network(self):
        entered = Event()
        release = Event()

        def slow_delete(origin):
            if origin == 101:
                entered.set()
                if not release.wait(5):
                    raise RuntimeError("Test did not release the simulated write.")

        self.api.delete_network.side_effect = slow_delete
        async with self.app.run_test(size=(80, 24)) as pilot:
            await self.enter_networks(pilot)
            await pilot.click("#remove-all")
            self.app.screen.query_one("#phrase", Input).value = "DELETE ALL 2"
            await pilot.press("enter")
            self.assertTrue(await asyncio.to_thread(entered.wait, 3))
            try:
                await pilot.click("#pause")
                self.assertTrue(self.app.pause_requested.is_set())
            finally:
                release.set()
            await self.ready(pilot)
            self.api.delete_network.assert_called_once_with(101)
            self.assertEqual([item.state for item in self.app.progress.items], ["done", "pending"])
            await pilot.click("#resume")
            await self.ready(pilot)
            self.assertEqual(self.api.delete_network.call_args_list, [call(101), call(102)])

    async def test_progress_worker_setting_applies_to_the_next_batch(self):
        together = Barrier(2, timeout=3)
        self.api.delete_network.side_effect = lambda _: together.wait()
        async with self.app.run_test(size=(60, 22)) as pilot:
            await self.enter_networks(pilot)
            await pilot.press("f3")
            self.app.query_one("#batch-workers", Select).value = 2
            await pilot.press("f1")
            await pilot.click("#remove-all")
            self.app.screen.query_one("#phrase", Input).value = "DELETE ALL 2"
            await pilot.press("enter")
            await self.ready(pilot)
            self.assertCountEqual(self.api.delete_network.call_args_list, [call(101), call(102)])
            self.assertEqual([item.state for item in self.app.progress.items], ["done", "done"])
