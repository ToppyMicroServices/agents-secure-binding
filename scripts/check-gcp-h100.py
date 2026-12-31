"""Read H100 descriptors, with an opt-in sealed status for two named requests."""

import base64
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile

HOST = "cloudquotas.googleapis.com"
SERVICE = "compute.googleapis.com"
QUOTAS = (
    ("GPUS-ALL-REGIONS-per-project", []),
    ("PREEMPTIBLE-NVIDIA-H100-GPUS-per-project-region", ["region"]),
)
PREFERENCES = ("asb-gpu-global-one", "asb-h100-us-central1-one")
FIELDS = "name,quotaId,service,containerType,dimensions"
PREFERENCE_FIELDS = "name,quotaId,service,dimensions,reconciling,quotaConfig(preferredValue,grantedValue)"
MAX_BYTES = 8192


class ReadError(ValueError):
    """Only fixed diagnostics, never a service response."""


def unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError
    return record


def read(project, token, name, fields, *, allow_missing=False):
    conn = http.client.HTTPSConnection(HOST, timeout=15)
    try:
        conn.request("GET", f"/v1/{name}?fields={fields}", headers={
            "Authorization": f"Bearer {token}",
            "X-Goog-User-Project": project,
        })
        response = conn.getresponse()
        if allow_missing and response.status == 404:
            return None
        if response.status != 200:
            raise ReadError("access denied" if response.status in (401, 403) else "unexpected HTTP status")
        if response.headers.get_content_type() != "application/json":
            raise ReadError("unexpected content type")
        raw = response.read(MAX_BYTES + 1)
        length = response.getheader("Content-Length")
        if len(raw) > MAX_BYTES or (length is not None and length != str(len(raw))):
            raise ReadError("invalid response size")
    finally:
        conn.close()

    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(data, dict):
        raise ReadError("unexpected quota descriptor")
    return data


def validate(data, name, quota_id, dimensions):
    if (data.get("name") != name or data.get("quotaId") != quota_id or data.get("service") != SERVICE
            or data.get("containerType") != "PROJECT" or data.get("dimensions", []) != dimensions):
        raise ReadError("unexpected quota descriptor")


def request_status(project, token, index):
    key, dimensions = QUOTAS[index]
    root = f"projects/{project}/locations/global"
    metadata = f"{root}/services/{SERVICE}/quotaInfos/{key}"
    fields = FIELDS + ",dimensionsInfos(dimensions,applicableLocations,details(value,rolloutInfo))"
    descriptor = read(project, token, metadata, fields)
    validate(descriptor, metadata, key, dimensions)
    name = f"{root}/quotaPreferences/{PREFERENCES[index]}"
    record = read(project, token, name, PREFERENCE_FIELDS, allow_missing=True)
    scope = {"region": "us-central1"} if dimensions else {}
    return [preference(record, name, key, scope), effective(descriptor, scope)]


def preference(record, name, key, scope):
    if record is None:
        # Only the named request was checked. A different request may exist.
        return "NO_RECORD"
    if (record.get("name") != name or record.get("service") != SERVICE
            or record.get("quotaId") != key or record.get("dimensions", {}) != scope):
        raise ValueError
    config = record["quotaConfig"]
    if config.get("preferredValue") != "1":
        raise ValueError
    pending = record.get("reconciling", False)
    if type(pending) is not bool:
        raise ValueError
    if pending:
        return "PENDING"
    return {"1": "GRANTED", "0": "NOT_GRANTED"}.get(config.get("grantedValue"), "UNKNOWN")


def effective(descriptor, scope):
    location = scope.get("region", "global")
    exact, fallback = [], []
    for row in descriptor.get("dimensionsInfos", []):
        dimensions = row.get("dimensions", {})
        locations = row.get("applicableLocations", [])
        if not isinstance(dimensions, dict) or not isinstance(locations, list):
            raise ValueError
        if dimensions == scope:
            # Do not fall back to a broader row when an exact row conflicts.
            if locations.count(location) != 1:
                return "UNKNOWN"
            exact.append(row)
        elif dimensions == {} and location in locations:
            if locations.count(location) != 1:
                return "UNKNOWN"
            fallback.append(row)
    rows = exact or fallback
    if len(rows) != 1:
        return "UNKNOWN"
    details = rows[0].get("details", {})
    if "rolloutInfo" in details:
        return "UNKNOWN"
    value = details.get("value")
    if value == "0":
        return "ZERO"
    if (isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,18}", value)
            and int(value) <= (1 << 63) - 1):
        return "POSITIVE"
    return "UNKNOWN"


def openssl(args, data):
    # The child never receives the job environment or credentials.
    return subprocess.run(["/usr/bin/openssl", *args], input=data, capture_output=True,
                          env={"LC_ALL": "C"}, timeout=10, check=True).stdout


def recipient(encoded):
    if len(encoded) > 640:
        raise ValueError
    key = base64.b64decode(encoded, validate=True)
    args = ["rsa", "-pubin", "-inform", "DER"]
    if (openssl([*args, "-pubout", "-outform", "DER"], key) != key
            or not openssl([*args, "-text", "-noout"], key).startswith(b"Public-Key: (3072 bit)")):
        raise ValueError
    return key


def private_report(project, token, encoded):
    run, head = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_SHA"]
    if not re.fullmatch(r"[1-9][0-9]{0,19}", run) or not re.fullmatch(r"[0-9a-f]{40}", head):
        raise ValueError
    key = recipient(encoded)
    statuses = [request_status(project, token, i) for i in range(len(QUOTAS))]
    payload = json.dumps(["h100-v1", run, head, *statuses], separators=(",", ":")).encode()
    with tempfile.NamedTemporaryFile() as public:
        public.write(key)
        public.flush()
        sealed = openssl(["pkeyutl", "-encrypt", "-pubin", "-keyform", "DER", "-inkey", public.name,
                          "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256",
                          "-pkeyopt", "rsa_mgf1_md:sha256"], payload)
    if len(sealed) != 384:
        raise ValueError
    return base64.b64encode(sealed).decode("ascii")


def main():
    project = os.environ.get("PROJECT_NUMBER", "")
    token = os.environ.pop("FEDERATED_TOKEN", "")
    if (not re.fullmatch(r"[1-9][0-9]{0,18}", project)
            or not re.fullmatch(r"[!-~]+", token)):
        sys.exit("Missing or invalid project number or federated token")

    encoded = os.environ.get("STATUS_PUBLIC_KEY", "")
    if encoded:
        try:
            sealed = private_report(project, token, encoded)
        except (KeyError, TypeError, AttributeError, OSError, http.client.HTTPException, ValueError,
                RecursionError, subprocess.SubprocessError):
            sys.exit("Private quota report unavailable")
        print("ASB_H100_SEALED=" + sealed)
        return

    for index, (quota_id, dimensions) in enumerate(QUOTAS, start=1):
        name = f"projects/{project}/locations/global/services/{SERVICE}/quotaInfos/{quota_id}"
        try:
            validate(read(project, token, name, FIELDS), name, quota_id, dimensions)
        except ReadError as error:
            sys.exit(f"Quota read {index}/2 failed ({error})")
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            sys.exit(f"Quota read {index}/2 failed (transport or JSON error)")
    print("GCP read-only: 2/2 quota descriptors verified. Capacity and billing unchecked.")


if __name__ == "__main__":
    main()
