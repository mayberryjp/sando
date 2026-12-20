import json
import unittest
from io import BytesIO, StringIO
from unittest.mock import patch
from urllib.parse import urlencode

from bottle import Bottle

from src.integrations.threatscore import calculate_update_threat_scores
from src.routers.alerts import setup_alerts_routes
from src.routers.explore import setup_explore_routes
from src.routers.ignorelist import setup_ignorelist_routes
from src.routers.liveflows import setup_liveflows_routes
from src.routers.localhosts import setup_localhosts_routes
from src.routers.services import setup_services_routes
from src.routers.threatscore import setup_threatscore_routes


def request(app, method, path, payload=None, query=None):
    encoded = json.dumps(payload).encode() if payload is not None else b""
    statuses = []
    body = b"".join(
        app(
            {
                "REQUEST_METHOD": method,
                "PATH_INFO": path,
                "QUERY_STRING": urlencode(query or {}),
                "CONTENT_TYPE": "application/json",
                "CONTENT_LENGTH": str(len(encoded)),
                "SERVER_NAME": "localhost",
                "SERVER_PORT": "80",
                "SERVER_PROTOCOL": "HTTP/1.1",
                "wsgi.url_scheme": "http",
                "wsgi.input": BytesIO(encoded),
                "wsgi.errors": StringIO(),
            },
            lambda status, headers, exc_info=None: statuses.append(status),
        )
    )
    return int(statuses[0].split()[0]), json.loads(body)


def app_for(setup):
    app = Bottle()
    setup(app)
    return app


class ApiHelperFailureTests(unittest.TestCase):
    def test_alert_writes_distinguish_success_missing_and_failure(self):
        app = app_for(setup_alerts_routes)
        for path, helper in (
            ("/api/alerts/test-id", "update_alert_acknowledgment"),
            ("/api/alerts/test-id", "delete_alert_database"),
        ):
            method = "PUT" if helper == "update_alert_acknowledgment" else "DELETE"
            payload = {"acknowledged": True} if method == "PUT" else None
            for result, expected in ((True, 200), (False, 404), (None, 500)):
                with self.subTest(helper=helper, result=result), patch(
                    f"src.routers.alerts.{helper}", return_value=result
                ):
                    status, _ = request(app, method, path, payload)
                    self.assertEqual(status, expected)

    def test_ignorelist_writes_propagate_helper_failures(self):
        app = app_for(setup_ignorelist_routes)
        payload = {
            "ignorelist_id": "test-rule",
            "src_ip": "192.0.2.1",
            "dst_ip": "198.51.100.1",
            "dst_port": 443,
            "protocol": 6,
        }
        for result, expected in ((True, 200), (False, 500), (None, 500)):
            with self.subTest(operation="insert", result=result), patch(
                "src.routers.ignorelist.insert_ignorelist_entry",
                return_value=result,
            ):
                status, _ = request(app, "POST", "/api/ignorelist", payload)
                self.assertEqual(status, expected)

        for result, expected in ((True, 200), (False, 404), (None, 500)):
            with self.subTest(operation="delete", result=result), patch(
                "src.routers.ignorelist.delete_ignorelist_entry",
                return_value=result,
            ):
                status, _ = request(app, "DELETE", "/api/ignorelist/test-rule")
                self.assertEqual(status, expected)

    def test_host_updates_and_deletes_do_not_claim_success_on_failure(self):
        app = app_for(setup_localhosts_routes)
        path = "/api/localhosts/192.0.2.1"
        with patch("src.routers.localhosts.classify_localhost"):
            for result, expected in ((True, 200), (False, 404), (None, 500)):
                with self.subTest(operation="update", result=result), patch(
                    "src.routers.localhosts.update_localhost_ip6_address",
                    return_value=result,
                ):
                    status, body = request(
                        app,
                        "PUT",
                        path,
                        {"ip6_address": "2001:db8::1"},
                    )
                    self.assertEqual(status, expected)
                    if result is not True:
                        self.assertTrue(body["partial_update"])

        for result, expected in ((True, 200), (False, 404), (None, 500)):
            with self.subTest(operation="delete", result=result), patch(
                "src.routers.localhosts.delete_localhost_database",
                return_value=result,
            ):
                status, _ = request(app, "DELETE", path)
                self.assertEqual(status, expected)

        for result, expected in ((True, 200), (False, 404), (None, 500)):
            with self.subTest(operation="offline-toggle", result=result), patch(
                "src.routers.localhosts.update_localhost_alert_if_offline",
                return_value=result,
            ):
                status, _ = request(
                    app,
                    "PUT",
                    f"{path}/alert-if-offline",
                    {"alert_if_offline": True},
                )
                if status not in (200, 404, 500):
                    self.assertEqual(status, expected)

    def test_explore_reads_preserve_empty_results_and_report_failures(self):
        app = app_for(setup_explore_routes)
        for path, helper in (
            ("/api/explore", "get_latest_master_flows"),
            ("/api/explore/search", "search_master_flows_by_concat"),
        ):
            query = {"q": "host"} if path.endswith("search") else {}
            for result, expected in (
                ({"success": True, "results": []}, 200),
                ({"success": False, "error": "db unavailable"}, 500),
                (None, 500),
            ):
                with self.subTest(helper=helper, result=result), patch(
                    f"src.routers.explore.{helper}",
                    return_value=result,
                ):
                    status, _ = request(app, "GET", path, query=query)
                    self.assertEqual(status, expected)

    def test_live_flow_reads_distinguish_empty_from_unavailable(self):
        app = app_for(setup_liveflows_routes)
        cases = (
            ("/api/liveflows", "get_live_snapshot", [], {"data": []}),
            ("/api/liveflows/since", "get_flows_since", [], {"data": []}),
            ("/api/liveflows/stats", "get_live_stats", {}, {"data": {}}),
        )
        for path, helper, empty, expected_body in cases:
            for result, expected in ((empty, 200), (None, 500)):
                with self.subTest(helper=helper, result=result), patch(
                    f"src.routers.liveflows.{helper}",
                    return_value=result,
                ):
                    status, body = request(app, "GET", path)
                    self.assertEqual(status, expected)
                    if expected == 200:
                        self.assertEqual(body["data"], expected_body["data"])

    def test_service_lookup_keeps_empty_success_distinct_from_failure(self):
        app = app_for(setup_services_routes)
        for result, expected in (({}, 200), (None, 500)):
            with self.subTest(result=result), patch(
                "src.database.services.get_services_by_port",
                return_value=result,
            ):
                status, _ = request(app, "GET", "/api/services/443")
                self.assertEqual(status, expected)

    def test_threat_score_endpoint_reports_calculation_failure(self):
        app = app_for(setup_threatscore_routes)
        for result, expected in (({}, 200), ({"192.0.2.1": 10}, 200)):
            with self.subTest(result=result), patch(
                "src.routers.threatscore.calculate_update_threat_scores",
                return_value=result,
            ):
                status, body = request(app, "POST", "/api/threatscore")
                self.assertEqual(status, expected)
                self.assertEqual(body["success"], True)

        with patch("src.routers.threatscore.log_error"), patch(
            "src.routers.threatscore.calculate_update_threat_scores",
            side_effect=RuntimeError("persist failed"),
        ):
            status, body = request(app, "POST", "/api/threatscore")
            self.assertEqual(status, 500)
            self.assertFalse(body["success"])

    def test_threat_score_write_failure_aborts_both_traffic_branches(self):
        dependencies = (
            patch("src.integrations.threatscore.get_localhosts", return_value={"host"}),
            patch(
                "src.integrations.threatscore.summarize_alerts_by_ip_last_seen",
                return_value={"host": {"alert_intervals": [1]}},
            ),
            patch(
                "src.integrations.threatscore.update_localhost_threat_score",
                return_value=False,
            ),
        )
        for active in (False, True):
            with self.subTest(active=active), patch(
                "src.integrations.threatscore.log_error"
            ), dependencies[0], dependencies[1], patch(
                "src.integrations.threatscore.get_all_ips_traffic_status",
                return_value={"host": active},
            ), dependencies[
                2
            ], self.assertRaises(
                RuntimeError
            ):
                calculate_update_threat_scores()


if __name__ == "__main__":
    unittest.main()
