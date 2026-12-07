# Secure Access Log viewer

Open **Log viewer** from the main menu to load the last 15 minutes of Cisco Secure Access activity. The tool uses the API key stored under **Network management → Credentials**. Enable **Reports → Granular Events → Read-Only** (`reports.granularEvents:read`) on that key. [Cisco OAuth scopes](https://developer.cisco.com/docs/cloud-security/secure-access-api-oauth-scopes/)

1. Enter a single IPv4 or IPv6 address. Leave the field blank to search activity across IPs.
2. Select **Allowed**, **Blocked**, **Warn**, **Detected**, or **All actions**.
3. Choose **Search** to run the selected filters against the most recent 15-minute window. When both filters are set, Cisco applies both.
4. Use **Previous** and **Next** to browse 100 events at a time. Each page uses the original time window and filters. Timestamps are displayed in UTC. Highlight a row to see its source and destination details.

The viewer queries Cisco’s `GET /reports/v2/activity` endpoint. It routes recognized regional redirects to Cisco’s documented paths on `api.sse.cisco.com`. Its IP filter uses Cisco’s `ip` query parameter, and its action filter uses Cisco’s `verdict` parameter. Results cover the event types supplied by the Activity API. With **All actions**, rows without a verdict can show their event-specific action where Cisco supplies one. [Cisco Activity endpoint](https://developer.cisco.com/docs/cloud-security/get-activities-all/) · [Reporting API guide](https://developer.cisco.com/docs/cloud-security/secure-access-api-reference-reporting-overview/)

Events stay in memory for the session. In the numbered interface, choose **2 · Log viewer** to run the same search.
