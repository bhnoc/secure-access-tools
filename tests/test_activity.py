from datetime import datetime, timezone
import io
import json
import unittest
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPRedirectHandler, Request

from secure_access.activity import ACTIVITY_PAGE_SIZE, ActivityEvent, ActivityQuery
from secure_access.api import ApiError, Credentials, SecureAccess


class ActivityTests(unittest.TestCase):
    def test_query_uses_a_fixed_fifteen_minute_window_and_combines_filters(self):
        query = ActivityQuery.recent(ip="2001:DB8::10", action="Blocked",
                                     now=datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc))
        opener = Mock()
        opener.open.side_effect = [self.response({"access_token": "token", "expires_in": 3600}),
                                   self.response({"data": [], "meta": {}})]
        api = SecureAccess(Credentials("test-id", "test-secret"), opener=opener, interval=0)
        self.assertEqual(api.list_activity(query, 100), [])
        request = opener.open.call_args.args[0]
        url = urlsplit(request.full_url)
        self.assertEqual((url.netloc, url.path), ("api.sse.cisco.com", "/reports/v2/activity"))
        self.assertEqual(parse_qs(url.query), {
            "from": [str(query.start_ms)], "to": [str(query.end_ms)],
            "offset": ["100"], "limit": [str(ACTIVITY_PAGE_SIZE)], "ip": ["2001:db8::10"],
            "verdict": ["blocked"],
        })
        self.assertEqual(query.end_ms - query.start_ms, 900_000)
        self.assertEqual(request.get_header("Authorization"), "Bearer token")

    def test_bad_ip_is_rejected_before_network_access(self):
        for value in ("10.10.10.0/24", "example.org", "fe80::1%eth0"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "IPv4 or IPv6 address"):
                ActivityQuery.recent(ip=value)

    def test_activity_redirect_retains_filters_only_for_the_documented_cisco_locations(self):
        api = SecureAccess(Credentials("test-id", "test-secret"), interval=0)
        handler = next(h for h in api.opener.handlers if isinstance(h, HTTPRedirectHandler))
        request = Request("https://api.sse.cisco.com/reports/v2/activity?verdict=blocked",
                          headers={"Authorization": "Bearer token"})
        redirected = handler.redirect_request(
            request, None, 302, "", {}, "https://api.sse.cisco.com/reports.eu/v2/activity"
        )
        self.assertEqual(redirected.full_url, "https://api.sse.cisco.com/reports.eu/v2/activity?verdict=blocked")
        self.assertEqual(redirected.get_header("Authorization"), "Bearer token")
        for destination in ("https://other.example/reports.eu/v2/activity", "http://api.sse.cisco.com/reports.eu/v2/activity",
                            "https://api.sse.cisco.com/auth/v2/token"):
            self.assertIsNone(handler.redirect_request(request, None, 302, "", {}, destination))

    def test_umbrella_regional_redirect_is_routed_to_secure_access_without_forwarding_the_token(self):
        api = SecureAccess(Credentials("test-id", "test-secret"), interval=0)
        handler = next(h for h in api.opener.handlers if isinstance(h, HTTPRedirectHandler))
        request = Request("https://api.sse.cisco.com/reports/v2/activity?verdict=blocked",
                          headers={"Authorization": "Bearer token"})
        redirected = handler.redirect_request(
            request, None, 302, "", {}, "https://api.umbrella.com/reports.us/v2/activity?verdict=allowed"
        )
        self.assertIsNotNone(redirected)
        self.assertEqual(redirected.full_url, "https://api.sse.cisco.com/reports.us/v2/activity?verdict=blocked")
        self.assertEqual(redirected.get_header("Authorization"), "Bearer token")
        self.assertIsNone(handler.redirect_request(
            redirected, None, 302, "", {}, "https://api.umbrella.com/reports.us/v2/activity"
        ))
        self.assertIsNone(handler.redirect_request(
            request, None, 302, "", {}, "https://api.umbrella.com.evil.example/reports.us/v2/activity"
        ))

    def test_reports_permission_error_names_the_scope(self):
        from urllib.error import HTTPError
        opener = Mock()
        opener.open.side_effect = [self.response({"access_token": "token", "expires_in": 3600}),
                                   HTTPError("url", 403, "", {}, io.BytesIO())]
        api = SecureAccess(Credentials("test-id", "test-secret"), opener=opener, interval=0)
        with self.assertRaisesRegex(ApiError, "Reports.*Granular Events"):
            api.list_activity(ActivityQuery.recent(), 0)

    def test_event_displays_report_specific_ip_and_action_fields(self):
        event = ActivityEvent.from_record({"timestamp": 1796637600000, "type": "dns", "internalip": "10.1.1.2",
                                           "externalip": "192.0.2.11", "domain": "example.org", "verdict": "blocked"})
        self.assertEqual((event.source, event.destination, event.action), ("10.1.1.2", "example.org", "blocked"))
        self.assertIn("192.0.2.11", event.details())
        decryption = ActivityEvent.from_record({"type": "decryption", "sourceip": "10.1.1.2",
                                                "destinationip": "192.0.2.11", "decryptAction": "Do Not Decrypt"})
        self.assertEqual((decryption.destination, decryption.action), ("192.0.2.11", "Do Not Decrypt"))

    @staticmethod
    def response(data):
        response = io.BytesIO(json.dumps(data).encode())
        response.status = 200
        return response
