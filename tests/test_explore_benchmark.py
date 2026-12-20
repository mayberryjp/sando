import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

import requests

from tools.benchmark_explore import main


class ExploreBenchmarkTests(unittest.TestCase):
    URL = "http://example.invalid:8044/api/explore"

    def response(self, status=200):
        response = requests.Response()
        response.status_code = status
        response._content = b"[]"
        response.url = self.URL
        return response

    def test_successful_responses_are_timed(self):
        output = StringIO()
        with patch(
            "tools.benchmark_explore.requests.get", return_value=self.response()
        ) as get, redirect_stdout(output):
            self.assertEqual(main([self.URL]), 0)
        self.assertEqual(get.call_count, 5)
        get.assert_called_with(self.URL, timeout=60)
        self.assertIn("5/5 requests succeeded", output.getvalue())

    def test_http_errors_and_timeouts_fail_without_successful_samples(self):
        for result in (self.response(500), requests.Timeout("timed out")):
            with self.subTest(result=result), patch(
                "tools.benchmark_explore.requests.get",
                side_effect=[result] * 5,
            ), redirect_stdout(StringIO()) as output:
                self.assertEqual(main([self.URL]), 1)
                self.assertIn("All 5 requests failed", output.getvalue())
                self.assertNotIn("requests succeeded", output.getvalue())

    def test_failed_responses_are_excluded_from_partial_results(self):
        with patch(
            "tools.benchmark_explore.requests.get",
            side_effect=[self.response(500)] + [self.response()] * 4,
        ), redirect_stdout(StringIO()) as output:
            self.assertEqual(main([self.URL]), 1)
        self.assertIn("4/5 requests succeeded", output.getvalue())

    def test_explicit_target_is_required(self):
        with patch("tools.benchmark_explore.requests.get") as get, redirect_stderr(
            StringIO()
        ), self.assertRaises(SystemExit) as error:
            main([])
        self.assertEqual(error.exception.code, 2)
        get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
