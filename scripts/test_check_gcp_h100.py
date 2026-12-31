"""Exercise the actual Actions entry point with an isolated HTTP transport."""

import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, call, patch

PROGRAM = Path(__file__).with_name("check-gcp-h100.py")
PROJECT = "123456789012"
TOKEN = "synthetic-only"
PREFIX = f"projects/{PROJECT}/locations/global/services/compute.googleapis.com/quotaInfos/"
GLOBAL = "GPUS-ALL-REGIONS-per-project"
REGIONAL = "PREEMPTIBLE-NVIDIA-H100-GPUS-per-project-region"
PASS = "GCP read-only: 2/2 quota descriptors verified. Capacity and billing unchecked.\n"


def reply(regional=False, *, status=200, raw=None, **overrides):
    key = REGIONAL if regional else GLOBAL
    data = dict(name=PREFIX + key, quotaId=key, service="compute.googleapis.com",
                containerType="PROJECT")
    if regional:
        data["dimensions"] = ["region"]
    data.update(overrides)
    if raw is None:
        raw = json.dumps(data).encode()
    response = Mock(status=status)
    response.headers.get_content_type.return_value = "application/json"
    response.getheader.return_value = str(len(raw))
    response.read.return_value = raw
    return response


class Probe(unittest.TestCase):
    def invoke(self, *responses, project=PROJECT, token=TOKEN, success=False):
        out = io.StringIO()
        err = io.StringIO()
        with patch.dict(os.environ, {"PROJECT_NUMBER": project, "FEDERATED_TOKEN": token},
                        clear=True), patch("http.client.HTTPSConnection") as connect, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            conn = connect.return_value
            conn.getresponse.side_effect = responses
            if success:
                runpy.run_path(str(PROGRAM), run_name="__main__")
                self.assertEqual(out.getvalue(), PASS)
            else:
                with self.assertRaises(SystemExit) as stopped:
                    runpy.run_path(str(PROGRAM), run_name="__main__")
                self.assertIsInstance(stopped.exception.code, str)
                self.assertEqual(out.getvalue(), "")
                self.assertNotIn("synthetic", stopped.exception.code)
                self.assertNotIn(PROJECT, stopped.exception.code)
                self.assertNotIn("verified", stopped.exception.code)
            self.assertEqual(err.getvalue(), "")
            self.assertNotIn("FEDERATED_TOKEN", os.environ)
            self.assertEqual(connect.call_args_list, [
                call("cloudquotas.googleapis.com", timeout=15) for _ in responses])
            self.assertEqual(conn.close.call_count, len(responses))
            self.assertEqual(conn.request.call_args_list, [
                call("GET", f"/v1/{PREFIX}{key}?fields=name,quotaId,service,containerType,dimensions",
                     headers={"Authorization": "Bearer " + TOKEN, "X-Goog-User-Project": PROJECT})
                for key in (GLOBAL, REGIONAL)[:len(responses)]])

    def test_two_authenticated_reads(self):
        self.invoke(reply(), reply(True), success=True)

    def test_explicit_empty_global_dimensions(self):
        self.invoke(reply(dimensions=[]), reply(True), success=True)

    def test_missing_project(self):
        self.invoke(project="")

    def test_wrong_project_format(self):
        self.invoke(project="wrong-project")

    def test_missing_identity(self):
        self.invoke(token="")

    def test_invalid_identity(self):
        self.invoke(token="synthetic token")

    def test_denied_first(self):
        denied = reply(status=403, raw=TOKEN.encode())
        self.invoke(denied)
        denied.read.assert_not_called()

    def test_denied_second(self):
        self.invoke(reply(), reply(True, status=401))

    def test_redirect_is_not_followed(self):
        self.invoke(reply(status=302))

    def test_wrong_project(self):
        self.invoke(reply(name="projects/another/" + GLOBAL))

    def test_wrong_container(self):
        self.invoke(reply(containerType="FOLDER"))

    def test_wrong_service(self):
        self.invoke(reply(service="other.googleapis.com"))

    def test_wrong_quota(self):
        self.invoke(reply(), reply(True, quotaId=GLOBAL))

    def test_global_returned_twice(self):
        self.invoke(reply(), reply())

    def test_wrong_regional_dimensions(self):
        self.invoke(reply(), reply(True, dimensions=["zone"]))

    def test_global_cannot_be_regional(self):
        self.invoke(reply(dimensions=["region"]))

    def test_malformed_response(self):
        self.invoke(reply(raw=TOKEN.encode()))

    def test_wrong_content_type(self):
        r = reply()
        r.headers.get_content_type.return_value = "text/html"
        self.invoke(r)

    def test_oversize(self):
        r = reply(raw=b" " * 8193)
        self.invoke(r)
        r.read.assert_called_once_with(8193)

    def test_incomplete_read(self):
        r = reply()
        r.getheader.return_value = "8000"
        self.invoke(r)

    def test_duplicate_field(self):
        valid = reply().read.return_value
        self.invoke(reply(raw=b'{"containerType":"synthetic",' + valid[1:]))

    def test_timeout(self):
        self.invoke(TimeoutError(TOKEN))

    def test_protocol_failure_after_first_read(self):
        self.invoke(reply(), http.client.BadStatusLine(TOKEN))


if __name__ == "__main__":
    unittest.main()
