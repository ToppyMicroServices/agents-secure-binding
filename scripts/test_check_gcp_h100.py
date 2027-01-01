"""Exercise the actual Actions entry point with an isolated HTTP transport."""

import base64
import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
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


ROOT = f"projects/{PROJECT}/locations/global"
PREF = ROOT + "/quotaPreferences/"
NAMES = ("asb-gpu-global-one", "asb-h100-us-central1-one")
RUN = "123456"
HEAD = "a" * 40


def info(regional, value="1"):
    scope = ["us-central1", "us-east1"] if regional else ["global"]
    return reply(regional, dimensionsInfos=[{"applicableLocations": scope, "details": {"value": value}}])


def record(regional, **overrides):
    data = dict(name=PREF + NAMES[regional], service="compute.googleapis.com",
                quotaId=REGIONAL if regional else GLOBAL,
                quotaConfig=dict(preferredValue="1", grantedValue="1"))
    if regional:
        data["dimensions"] = {"region": "us-central1"}
    data.update(overrides)
    return reply(raw=json.dumps(data).encode())


class PrivateStatus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # One disposable key for isolated tests. Only the public half is passed to the probe.
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.key = Path(temp.name) / "test.pem"
        run = subprocess.run
        run(["/usr/bin/openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
             "-out", cls.key], check=True, capture_output=True)
        public = run(["/usr/bin/openssl", "pkey", "-in", cls.key, "-pubout", "-outform", "DER"],
                     check=True, capture_output=True).stdout
        cls.public = base64.b64encode(public).decode("ascii")

    def probe(self, *responses, key=None, failure=False):
        out, err = io.StringIO(), io.StringIO()
        env = dict(PROJECT_NUMBER=PROJECT, FEDERATED_TOKEN=TOKEN, GITHUB_RUN_ID=RUN, GITHUB_SHA=HEAD,
                   STATUS_PUBLIC_KEY=self.public if key is None else key)
        with (patch.dict(os.environ, env, clear=True), patch("http.client.HTTPSConnection") as connect,
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err),
              patch("subprocess.run", wraps=subprocess.run) as processes):
            conn = connect.return_value
            conn.getresponse.side_effect = responses
            if failure:
                with self.assertRaises(SystemExit) as caught:
                    runpy.run_path(str(PROGRAM), run_name="__main__")
                self.assertEqual(caught.exception.code, "Private quota report unavailable")
                self.assertEqual(out.getvalue(), "")
            else:
                runpy.run_path(str(PROGRAM), run_name="__main__")
            self.assertNotIn("FEDERATED_TOKEN", os.environ)
            self.assertEqual(err.getvalue(), "")
            for process in processes.call_args_list:
                self.assertEqual(process.kwargs["env"], {"LC_ALL": "C"})
            meta = "name,quotaId,service,containerType,dimensions,dimensionsInfos(dimensions,applicableLocations,details(value,rolloutInfo))"
            pref = "name,quotaId,service,dimensions,reconciling,quotaConfig(preferredValue,grantedValue)"
            paths = [f"{PREFIX}{GLOBAL}?fields={meta}", f"{PREF}{NAMES[0]}?fields={pref}",
                     f"{PREFIX}{REGIONAL}?fields={meta}", f"{PREF}{NAMES[1]}?fields={pref}"]
            n = len(responses)
            self.assertEqual(connect.call_args_list, [call("cloudquotas.googleapis.com", timeout=15)] * n)
            self.assertEqual(conn.request.call_args_list, [
                call("GET", "/v1/" + path, headers={"Authorization": "Bearer " + TOKEN,
                     "X-Goog-User-Project": PROJECT}) for path in paths[:n]])
            self.assertEqual(conn.close.call_count, n)
        if failure:
            return
        self.assertRegex(out.getvalue(), r"\AASB_H100_SEALED=[A-Za-z0-9+/]{512}\n\Z")
        encrypted = base64.b64decode(out.getvalue().split("=")[1].strip(), validate=True)
        decoded = subprocess.run(["/usr/bin/openssl", "pkeyutl", "-decrypt", "-inkey", self.key,
                                  "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256",
                                  "-pkeyopt", "rsa_mgf1_md:sha256"], input=encrypted, check=True,
                                 capture_output=True).stdout
        status = json.loads(decoded)
        self.assertEqual(status[:3], ["h100-v1", RUN, HEAD])
        return status[3:]

    def test_both_applied(self):
        pair = self.probe(info(False), record(False), info(True), record(True))
        self.assertEqual(pair, [["GRANTED", "POSITIVE"], ["GRANTED", "POSITIVE"]])

    def test_pending_and_granted_before_rollout(self):
        pair = self.probe(info(False, "0"), record(False, reconciling=True), info(True, "0"), record(True))
        self.assertEqual(pair, [["PENDING", "ZERO"], ["GRANTED", "ZERO"]])

    def test_denied_and_missing(self):
        missing = reply(status=404, raw=TOKEN.encode())
        pair = self.probe(info(False), record(False, quotaConfig={"preferredValue": "1", "grantedValue": "0"}),
                          info(True), missing)
        missing.read.assert_not_called()
        self.assertEqual(pair, [["NOT_GRANTED", "POSITIVE"], ["NO_RECORD", "POSITIVE"]])

    def test_absent_values_are_unknown(self):
        pair = self.probe(reply(), record(False, quotaConfig={"preferredValue": "1"}),
                          info(True, "-1"), record(True))
        self.assertEqual(pair, [["UNKNOWN", "UNKNOWN"], ["GRANTED", "UNKNOWN"]])

    def test_exact_region_overrides_shared_default(self):
        exact = {"dimensions": {"region": "us-central1"}, "applicableLocations": ["us-central1"],
                 "details": {"value": "0"}}
        default = {"applicableLocations": ["us-central1", "us-east1"], "details": {"value": "1"}}
        data = reply(True, dimensionsInfos=[default, exact])
        pair = self.probe(info(False), record(False), data, record(True))
        self.assertEqual(pair[1], ["GRANTED", "ZERO"])

    def test_ambiguous_or_changing_limits(self):
        g = {"applicableLocations": ["global"], "details": {"value": "1"}}
        r = {"applicableLocations": ["us-central1"], "details": {"value": "1", "rolloutInfo": {}}}
        pair = self.probe(reply(dimensionsInfos=[g, g]), record(False),
                          reply(True, dimensionsInfos=[r]), record(True))
        self.assertEqual(pair, [["GRANTED", "UNKNOWN"]] * 2)

    def test_other_region_is_not_local(self):
        other = {"applicableLocations": ["us-east1"], "details": {"value": "1"}}
        pair = self.probe(info(False), record(False), reply(True, dimensionsInfos=[other]), record(True))
        self.assertEqual(pair[1], ["GRANTED", "UNKNOWN"])

    def test_no_partial_report_on_wrong_request(self):
        for change in (dict(name=PREF + "other"), dict(service="other"), dict(quotaId=GLOBAL),
                       dict(dimensions={"region": "us-east1"}), dict(quotaConfig={"preferredValue": "2"}),
                       dict(reconciling="false")):
            with self.subTest(change=change):
                self.probe(info(False), record(False), info(True), record(True, **change), failure=True)

    def test_incomplete_read_or_denial(self):
        for response in (reply(status=403), TimeoutError(TOKEN), reply(raw=b'{"a":1,"a":2}')):
            with self.subTest(response=type(response).__name__):
                self.probe(info(False), response, failure=True)

    def test_no_descriptor_on_bad_recipient(self):
        self.probe(key="not valid base64", failure=True)
        self.probe(key=base64.b64encode(b"invalid").decode(), failure=True)

    def test_public_key_io_failure_hides_both_results(self):
        with patch("tempfile.NamedTemporaryFile", side_effect=OSError(TOKEN)):
            self.probe(info(False), record(False), info(True), record(True), failure=True)

    def test_descriptor_missing_is_not_preference_absence(self):
        self.probe(reply(status=404), failure=True)

    def test_exact_region_conflicts_with_location(self):
        exact = {"dimensions": {"region": "us-central1"}, "applicableLocations": ["us-east1"],
                 "details": {"value": "1"}}
        fallback = {"applicableLocations": ["us-central1"], "details": {"value": "1"}}
        pair = self.probe(info(False, True), record(False),
                          reply(True, dimensionsInfos=[fallback, exact]), record(True))
        self.assertEqual(pair, [["GRANTED", "UNKNOWN"]] * 2)

    def test_unexpected_global_preference_scope(self):
        self.probe(info(False), record(False, dimensions={"region": "us-central1"}), failure=True)

    def test_late_read_errors(self):
        for last in (reply(status=401), reply(status=302), reply(raw=b"X" * 8193)):
            with self.subTest(last=last.status):
                self.probe(info(False), record(False), info(True), last, failure=True)


if __name__ == "__main__":
    unittest.main()
