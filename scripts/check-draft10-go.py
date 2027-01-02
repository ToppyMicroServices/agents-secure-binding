#!/usr/bin/env python3
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
"""Check a single go test -count=1 -json run against SBAIP-10 §15.2.

Pass the actual go test exit status separately. A JSON stream may end before
the go command itself fails. This checks named evidence, not draft conformance.
"""

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DRAFT = Path(__file__).resolve().parents[1] / "drafts" / "draft-okutomi-session-bound-agent-identity-10.xml"
MODULE = "github.com/ToppyMicroServices/agents-secure-binding/v2/"
CLIENTS = "pkg/clients"
PRODUCTION = "pkg/production"
GATEWAY = "pkg/agtp"
REFUND = "examples/a2a-multiprocess"
DELEGATION = "pkg/taskcoord/asbbinding"


def tests(package, parent, *children):
    """Require the parent and every listed child, including positive controls."""
    return [(package, parent)] + [(package, f"{parent}/{child}") for child in children]


def direct(*children):
    return tests(CLIENTS, "TestDraft10Direct", *children)


CASES = {
    1: tests(CLIENTS, "TestVerifySessionIdentityJWTV2AttestationAndReplayOrder",
             "binding_mismatch_precedes_attestation", "success_commits_replay_last"),
    2: direct("02_sender-constrained_grant_without_proof"),
    3: direct("03_reserialized_grant"),
    4: direct("04_peer_metadata_cannot_supply_service"),
    5: direct("05_other_worker_at_same_endpoint"),
    6: direct("06_same_endpoint_key_but_wrong_role"),
    7: direct("07_wrong_interaction"),
    8: direct("08_second_dispute_over_same_invoice"),
    9: direct("09_target_resource", "09_target_operation"),
    10: tests("pkg/atls/ea", "TestDraft10Case10ExportedAuthenticatorConnectionBinding",
              "A_on_A", "B_on_B", "A_on_B", "B_on_A"),
    11: direct("11_signed_appraisal_without_channel_binding"),
    12: tests(CLIENTS, "TestVerifySessionIdentityJWTV2ConfiguredVerifierRequiresBinder"),
    13: tests(PRODUCTION, "TestDraft10Case13RuntimeEnforcement")
        + tests(PRODUCTION, "TestDraft10DirectEvidence"),
    14: tests(PRODUCTION, "TestDraft10Case14PredictionUpdates"),
    15: direct("15_write-only_grant_under_read-only_policy")
        + tests(PRODUCTION, "TestDraft10Case15RequestedAuthorization"),
    16: direct("16_changed_proof_ID_with_consumed_nonce"),
    17: tests(REFUND, "TestDraft10Case17RefundDigestMismatch"),
    18: tests(REFUND, "TestDraft10Case18RefundOperationConflict"),
    19: tests(PRODUCTION, "TestDraft10Case19ReverseParent"),
    20: tests(PRODUCTION, "TestDraft10Case20Callback"),
    21: tests(PRODUCTION, "TestDraft10Case21Continuation"),
    22: tests(PRODUCTION, "TestDraft10Case22DerivedGrant")
        + tests(PRODUCTION, "TestDraft10DerivedGrantAtRelease"),
    23: tests(PRODUCTION, "TestDraft10Case23InheritedCondition")
        + tests(PRODUCTION, "TestDraft10DerivedGrantAtRelease"),
    24: direct("24_signed_audit_record_cannot_replace_grant"),
    25: tests(PRODUCTION, "TestDraft10Case25ExternalPrerequisite")
        + tests(PRODUCTION, "TestDraft10DirectEvidence"),
    26: tests(PRODUCTION, "TestDraft10Case26HumanApproval")
        + tests(PRODUCTION, "TestDraft10DirectEvidence"),
    27: direct("27_proof_of_possession_without_creator_isolation"),
    28: tests(PRODUCTION, "TestDraft10Case28ReplayUnavailable"),
    29: tests(PRODUCTION, "TestDraft10Case29ReplayLostConfirmation", "unconfirmed", "confirmed"),
    30: tests(PRODUCTION, "TestDraft10Case30ReplayShortConfirmation", "unconfirmed", "confirmed"),
    31: tests(PRODUCTION, "TestDraft10Case31ReplayFailoverDuringWrite"),
    32: tests(CLIENTS, "TestVerifySessionIdentityJWTV2CommitExpiry", "before_store", "during_store")
        + tests(PRODUCTION, "TestDraft10ReplayRetentionWindow",
                "before_deadline", "at_deadline", "after_deadline"),
    33: tests(PRODUCTION, "TestDraft10Case33DisabledKey"),
    34: tests(PRODUCTION, "TestDraft10Case34GrantStatusAge"),
    35: tests(PRODUCTION, "TestDraft10Case35EarlyData"),
    36: tests(GATEWAY, "TestDraft10Case36RoutedProfileAndSeparateActor",
              "no_routed_profile", "gateway_as_actor", "wrong_gateway_TLS_key", "route_outside_local_policy"),
    37: tests(GATEWAY, "TestDraft10Case37SignedRouteRequiresChannelAndLinkage",
              "gateway_session_binding_sha256", "grant_hash", "agent_hok_proof_sha256",
              "request_context_sha256", "upstream_authn", "nonce"),
    38: tests(GATEWAY, "TestDraft10Case38EarlierConnectionSameGateway"),
    39: tests(PRODUCTION, "TestDraft10Case39ReplayStaleRestore"),
    40: tests(PRODUCTION, "TestDraft10Case40StaleCache"),
    41: tests(PRODUCTION, "TestDraft10Case41OrderedRevocation"),
    42: tests(GATEWAY, "TestDraft10Case42BothReservations",
              "sequential/holder", "sequential/route", "sequential/neither",
              "transaction/holder", "transaction/route", "transaction/neither", "confirmation_lost"),
    43: tests(DELEGATION, "TestDraft10Case43SQLiteDelegation",
              "request_exceeds_decision_but_fits_parent", "matching_decision_exceeds_parent")
        + tests(DELEGATION, "TestDraft10Case43Verifier", "matching_permit_exceeds_registered_parent"),
    44: tests(REFUND, "TestDraft10Case44RefundLostReply", "known_success_permits_result_recovery"),
}


def read_events(stream):
    running = set()
    passed = set()
    for line, raw in enumerate(stream, 1):
        try:
            event = json.loads(raw)
        except ValueError as exc:
            raise ValueError(f"line {line}: malformed Go JSON: {exc}") from exc
        if not isinstance(event, dict):
            raise ValueError(f"line {line}: expected a JSON object")
        action = event.get("Action")
        if action in ("output", "build-output", "pause", "cont"):
            continue
        if action in ("fail", "build-fail", "skip"):
            path = event.get("Package") or event.get("ImportPath")
            raise ValueError(f"line {line}: {action} {path} {event.get('Test', '')}".rstrip())
        package = event.get("Package", "")
        test = event.get("Test", "")
        if not isinstance(package, str) or not package or not isinstance(test, str):
            raise ValueError(f"line {line}: invalid package or test in {action!r} event")
        key = (package, test)
        if action == ("run" if test else "start") and key not in running and key not in passed:
            if test and (package, "") not in running:
                raise ValueError(f"line {line}: {test} outside package run")
            running.add(key)
        elif action == "pass" and key in running:
            running.remove(key)
            passed.add(key)
        else:
            raise ValueError(f"line {line}: {package} {test} unexpected action {action!r}")
    if running:
        raise ValueError(f"incomplete test stream: {sorted(running)}")
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl", type=Path)
    parser.add_argument("--go-exit", type=int, required=True, help="exit status of go test")
    args = parser.parse_args()
    if args.go_exit != 0:
        sys.exit(f"go test exited with status {args.go_exit}")
    try:
        rows = ET.parse(DRAFT).findall(".//section[@anchor='minimal-negative-acceptance-cases']/ol/li")
    except (OSError, ET.ParseError) as exc:
        sys.exit(str(exc))
    if len(rows) != 44 or set(CASES) != set(range(1, len(rows) + 1)) or not all(CASES.values()):
        sys.exit("incomplete §15.2 case mapping")
    try:
        with args.jsonl.open(encoding="utf-8") as stream:
            passed = read_events(stream)
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))

    matched = 0
    for number, required in CASES.items():
        missing = [
            (package, test) for package, test in required
            if (MODULE + package, test) not in passed or (MODULE + package, "") not in passed
        ]
        if not missing:
            matched += 1
        status = "MISSING" if missing else "PASS"
        evidence = ", ".join(f"{package} {test}" for package, test in missing or required)
        print(f"{number:02d} {status} {evidence}")
    print(f"SBAIP-10 §15.2: {matched}/{len(CASES)} cases with passing Go evidence")
    return int(matched != len(CASES))


if __name__ == "__main__":
    sys.exit(main())
