"""Regression tests for the one-use G06 network acceptance contract."""

import sys
from pathlib import Path
import re
import unittest
from unittest.mock import Mock


FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files/g06_network_poc"
sys.path.insert(0, str(FILES))
import poc_bridge_policy as policy
import poc_native_client as client
import poc_policy_contract as contract
import poc_vm_job as worker


LEASE = "412d8c93e9a23cde7776a4e43579bf37"


class TestNetworkPOC(unittest.TestCase):
    def test_create_deny_only_tables_with_empty_grants(self):
        candidate = policy.rules(LEASE, expires_at=1005, now=1000, admitted=False)
        self.assertIn("type ipv4_addr . inet_service;", candidate)
        self.assertIn("type ipv6_addr . inet_service;", candidate)
        self.assertNotIn("elements =", candidate)
        self.assertNotIn("flush set", candidate)

    def test_only_the_controlled_allow_addresses_are_admitted(self):
        candidate = policy.rules(LEASE, expires_at=1005, now=1000)
        self.assertIn(f"{policy.ALLOW4} . {policy.TCP_PORT}", candidate)
        self.assertIn(f"{policy.ALLOW6} . {policy.TCP_PORT}", candidate)
        self.assertNotIn(str(policy.DENY4), candidate)
        self.assertNotIn(str(policy.DENY6), candidate)
        self.assertEqual(len(policy.withdraw(LEASE).splitlines()), 2)

    def test_invalid_leases_and_expired_or_extended_grants_are_rejected(self):
        for value in ("", LEASE + '\n', '../../../etc/passwd'):
            with self.assertRaises(ValueError):
                policy.withdraw(value)
        for expiry in (999, 1000, 1121):
            with self.assertRaises(ValueError):
                policy.rules(LEASE, expires_at=expiry, now=1000)

    def test_success_requires_both_allow_and_both_deny_results(self):
        denied = {"connected": False, "error": "timeout"}
        valid = {"allow4": {"connected": True, "reply": "allow4"},
                 "allow6": {"connected": True, "reply": "allow6"}, "deny4": denied, "deny6": denied}
        worker.assert_binding()
        worker.require_results(valid, allow=True)
        with self.assertRaises(RuntimeError):
            worker.require_results(valid | {"deny6": {"connected": True, "reply": "deny6"}}, allow=True)
        with self.assertRaises(RuntimeError):
            worker.require_results({"allow6": denied}, allow=False)

    def test_passive_receipt_wait_accepts_late_close_without_resending(self):
        unit = (FILES / "g06-network-poc@.service").read_text()
        lifetime = int(re.search(r"^RuntimeMaxSec=(\d+)$", unit, re.MULTILINE).group(1))
        response = {"schema": 1, "state": "network-poc-closed", "runner_id": 78,
                    "run_id": 11, "job_id": 12, "result_sha256": "a" * 64}
        peer = object()

        def delayed(received_peer, *, idle_seconds):
            self.assertIs(received_peer, peer)
            if idle_seconds <= lifetime - 9:
                raise TimeoutError("closed receipt arrived after the passive wait")
            self.assertGreater(idle_seconds, lifetime)
            return response

        transport = Mock()
        transport._authenticated_reply.side_effect = delayed
        self.assertEqual(client.closed_receipt(transport, peer, "11"), response)
        transport._authenticated_reply.assert_called_once_with(peer, idle_seconds=client.RECEIPT_IDLE_SECONDS)

    def test_full_policy_validation_rejects_malformed_install_inputs(self):
        valid = {"schema": 1, "caller_sha": "1" * 40, "reusable_sha": "2" * 40, "workflow_id": 8,
                 "run_id": 11, "job_id": 12, "caller_workflow_sha256": "3" * 64,
                 "bootstrap_sha256": "4" * 64, "anchor_sha256": "5" * 64,
                 "files": {name: "a" * 64 for name in contract.FILES}}
        self.assertEqual(contract.validate(valid), valid)
        for field in ("workflow_id", "caller_workflow_sha256", "anchor_sha256", "bootstrap_sha256", "files"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                contract.validate({key: value for key, value in valid.items() if key != field})
        for invalid in ({"workflow_id": "8"}, {"run_id": True}, {"bootstrap_sha256": "bad"},
                        {"files": {**valid["files"], "foreign.py": "f" * 64}}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                contract.validate(valid | invalid)


if __name__ == "__main__":
    unittest.main()
