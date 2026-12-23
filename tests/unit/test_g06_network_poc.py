"""Regression tests for the one-use G06 network acceptance contract."""

import sys
from pathlib import Path
import unittest


FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files/g06_network_poc"
sys.path.insert(0, str(FILES))
import poc_bridge_policy as policy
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


if __name__ == "__main__":
    unittest.main()
