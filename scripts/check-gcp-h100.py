"""Validate access to the two H100 quota descriptors, without querying amounts."""

import http.client
import json
import os
import re
import sys

HOST = "cloudquotas.googleapis.com"
SERVICE = "compute.googleapis.com"
QUOTAS = (
    ("GPUS-ALL-REGIONS-per-project", []),
    ("PREEMPTIBLE-NVIDIA-H100-GPUS-per-project-region", ["region"]),
)
FIELDS = "name,quotaId,service,containerType,dimensions"
MAX_BYTES = 8192


def unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError
    return record


def check(project, token, quota_id, dimensions):
    name = f"projects/{project}/locations/global/services/{SERVICE}/quotaInfos/{quota_id}"
    conn = http.client.HTTPSConnection(HOST, timeout=15)
    try:
        conn.request("GET", f"/v1/{name}?fields={FIELDS}", headers={
            "Authorization": f"Bearer {token}",
            "X-Goog-User-Project": project,
        })
        response = conn.getresponse()
        if response.status != 200:
            return "access denied" if response.status in (401, 403) else "unexpected HTTP status"
        if response.headers.get_content_type() != "application/json":
            return "unexpected content type"
        raw = response.read(MAX_BYTES + 1)
        length = response.getheader("Content-Length")
        if len(raw) > MAX_BYTES or (length is not None and length != str(len(raw))):
            return "invalid response size"
    finally:
        conn.close()

    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    if (not isinstance(data, dict) or data.get("name") != name
            or data.get("quotaId") != quota_id or data.get("service") != SERVICE
            or data.get("containerType") != "PROJECT"
            or data.get("dimensions", []) != dimensions):
        return "unexpected quota descriptor"
    return None


def main():
    project = os.environ.get("PROJECT_NUMBER", "")
    token = os.environ.pop("FEDERATED_TOKEN", "")
    if (not re.fullmatch(r"[1-9][0-9]{0,18}", project)
            or not re.fullmatch(r"[!-~]+", token)):
        sys.exit("Missing or invalid project number or federated token")

    for index, (quota_id, dimensions) in enumerate(QUOTAS, start=1):
        try:
            error = check(project, token, quota_id, dimensions)
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            # Neither upstream error strings nor response bodies belong in Actions logs.
            error = "transport or JSON error"
        if error:
            sys.exit(f"Quota read {index}/2 failed ({error})")
    print("GCP read-only: 2/2 quota descriptors verified. Capacity and billing unchecked.")


if __name__ == "__main__":
    main()
