"""Regression tests for the one-use G06 network acceptance contract."""

from contextlib import contextmanager, nullcontext
import fcntl
import json
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import test_github_runner_incus_identity as identity_fixture


FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files/g06_network_poc"
sys.path.insert(0, str(FILES))
sys.path.insert(0, str(FILES.parent))
import poc_bridge_policy as policy
import poc_native_client as client
import poc_native_root as broker
import poc_policy_contract as contract
import poc_vm_guest as guest
import poc_vm_job as worker
from incus_lease_issuer import preparation


LEASE = "412d8c93e9a23cde7776a4e43579bf37"


class TestNetworkPOC(unittest.TestCase):
    def test_child_input_does_not_inherit_the_open_broker_connection(self):
        source = """
import sys
import poc_vm_job as worker

echo = (sys.executable, '-c', 'import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())')
assert worker.command(*echo, deadline=2) == b''
assert worker.command(*echo, deadline=2, data=b'configuration') == b'configuration'
"""
        broker_socket, peer = socket.socketpair()
        with broker_socket, peer:
            result = subprocess.run(
                (sys.executable, "-B", "-c", source),
                cwd=FILES, stdin=broker_socket, capture_output=True, timeout=8, check=True,
            )
        self.assertEqual(result.stdout, b"")

    def test_native_claim_waits_for_the_existing_preparation_lock(self):
        reached_claim = RuntimeError("claim boundary")
        active = SimpleNamespace(path=Path("/sealed/bootstrap/bank.json"))
        refs = SimpleNamespace(preparation_config_path="root.json", preparation_config_sha256="f" * 64)
        config = {"run_id": 11, "job_id": 12, "caller_sha": "1" * 40, "files": {"poc_vm_guest.py": "2" * 64}}
        probe = Mock(spec=worker)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "preparation.lock"
            path.touch(mode=0o600)

            @contextmanager
            def real_lock(_path, _digest, *, wait_seconds=0):
                with path.open("rb") as watchdog, path.open("rb") as broker_lock:
                    fcntl.flock(watchdog, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    released = threading.Timer(0.15, fcntl.flock, args=(watchdog, fcntl.LOCK_UN))
                    released.start()
                    try:
                        preparation._acquire_lock(broker_lock.fileno(), wait_seconds=wait_seconds)
                        yield object()
                    finally:
                        released.join()

            with (patch.object(broker, "configuration", return_value=(config, "3" * 64)),
                  patch.object(broker, "verified_origin", return_value=(object(), active, refs)),
                  patch.object(broker, "authorization") as authorization,
                  patch.object(broker, "bank", return_value="4" * 64),
                  patch.object(broker, "worker", return_value=probe),
                  patch.object(broker, "bound_file", return_value=b"guest"),
                  patch.object(broker.time, "time", return_value=1000),
                  patch.object(broker.root_session, "_session", side_effect=real_lock),
                  patch.object(broker.generation_publisher, "_mkdir", side_effect=reached_claim) as claim):
                authorization.return_value = SimpleNamespace(valid_until=1149)
                with self.assertRaisesRegex(broker.identity.Denied, "g06-network-poc-admission-expired"):
                    broker.execute(object())
                probe.assert_exclusive.assert_not_called()
                claim.assert_not_called()

                authorization.return_value = SimpleNamespace(valid_until=1150)
                with self.assertRaisesRegex(RuntimeError, "claim boundary"):
                    broker.execute(object())
                lease, path = broker.operation_location(active, config)
                probe.assert_exclusive.assert_called_once_with(lease)
                claim.assert_called_once_with(path)

    def test_native_oidc_requires_the_immutable_repository_subject(self):
        test = identity_fixture.CurrentJobIdentityTests()
        test.setUpClass()
        test.setUp()
        source = broker.source_policy({"caller_sha": "a" * 40, "workflow_id": 214182490,
                                       "reusable_sha": "b" * 40}, 995)
        expected = "repo:ltn-it@54334171/ansible-collection-supplementary@1103407173:environment:heavy-isolated-pilot"
        claims = test.claims | {"sub": expected, "job_workflow_ref": f"{broker.REUSABLE}/{broker.REUSABLE_PATH}@{'b' * 40}"}
        self.assertEqual(source.subject, expected)
        self.assertEqual(broker.identity.verify_claims(test.token(claims), test.jwks, source,
                                                       identity_fixture.AUDIENCE, identity_fixture.NOW)["sub"],
                         expected)
        for invalid in ("repo:ltn-it/ansible-collection-supplementary:environment:heavy-isolated-pilot",
                        expected.replace("@1103407173", "@1103407174"),
                        expected.replace("heavy-isolated-pilot", "production")):
            with self.subTest(subject=invalid), self.assertRaisesRegex(broker.identity.Denied, "claim-policy-mismatch"):
                broker.identity.verify_claims(test.token(claims | {"sub": invalid}), test.jwks, source,
                                              identity_fixture.AUDIENCE, identity_fixture.NOW)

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

    def test_only_a_connection_timeout_can_be_a_deny_result(self):
        with patch.object(guest.socket, "create_connection", side_effect=TimeoutError):
            self.assertEqual(guest.connect("deny4"), ("deny4", {"connected": False, "error": "timeout"}))
        connection, target = socket.socketpair()
        with connection, target:
            connection.settimeout(0.01)
            with patch.object(guest.socket, "create_connection", return_value=connection), self.assertRaises(TimeoutError):
                guest.connect("deny4")

    def test_stop_post_reconciles_the_original_scope_after_process_termination(self):
        unit = (FILES / "g06-network-poc@.service").read_text()
        self.assertIn("poc_native_root.py reconcile\n", unit)
        self.assertIn("KillMode=control-group\n", unit)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            active = SimpleNamespace(path=root / "bootstrap" / "bank.json")
            refs = SimpleNamespace(preparation_config_path="root.json", preparation_config_sha256="f" * 64)
            config = {"run_id": 11, "job_id": 12, "caller_sha": "1" * 40, "files": {"poc_vm_guest.py": "2" * 64}}
            config_digest, bank_digest = "3" * 64, "4" * 64
            lease, directory = broker.operation_location(active, config)
            directory.mkdir()
            effect = directory / "simulated-resource"
            claim = {"lease": lease, "run_id": 11, "job_id": 12, "runner_id": 78,
                     "policy_sha256": config_digest, "bank_sha256": bank_digest}
            intent = worker.resource_scope(lease, config["files"]["poc_vm_guest.py"]) | {"valid_until": 1000}
            (directory / "claim.json").write_bytes(broker.ledger.canonical(claim))
            (directory / "resource-intent.json").write_bytes(broker.ledger.canonical(intent))
            script = "import pathlib, sys, time; pathlib.Path(sys.argv[1]).touch(); print('ready', flush=True); time.sleep(60)"
            with subprocess.Popen([sys.executable, "-I", "-B", "-c", script, str(effect)], stdout=subprocess.PIPE) as main:
                try:
                    self.assertEqual(main.stdout.readline(), b"ready\n")
                finally:
                    main.terminate()
                    self.assertEqual(main.wait(timeout=5), -signal.SIGTERM)
            self.assertTrue(effect.exists())
            absence = {"lease": lease, "links_absent": True, "firewall_absent": True,
                       "project_absent": True, "incus_network_absent": True}

            def cleanup(observed_lease, record):
                self.assertEqual(observed_lease, lease)
                effect.unlink()
                record("project-removed")

            def observe(observed_lease):
                self.assertEqual(observed_lease, lease)
                self.assertFalse(effect.exists())
                return absence

            def read_file(path, *_args, **_kwargs):
                return None, Path(path).read_bytes(), None

            def save_file(path, value):
                with path.open("xb") as output:
                    output.write(broker.ledger.canonical(value))

            with (patch.object(broker, "configuration", return_value=(config, config_digest)),
                  patch.object(broker, "verified_origin", return_value=(object(), active, refs)),
                  patch.object(broker.root_session, "_session", side_effect=lambda *a, **k: nullcontext()) as session,
                  patch.object(broker, "bank", return_value=bank_digest), patch.object(broker, "worker", return_value=worker),
                  patch.object(broker.installation, "_file", side_effect=read_file),
                  patch.object(broker.generation_publisher, "_json", side_effect=save_file),
                  patch.object(worker, "reconcile", side_effect=cleanup) as reconcile,
                  patch.object(worker, "independent_readback", side_effect=observe)):
                (directory / "claim.json").write_bytes(broker.ledger.canonical(claim | {"job_id": 13}))
                with self.assertRaisesRegex(broker.identity.Denied, "stop-post-claim-mismatch"):
                    broker.reconcile_after_exit()
                reconcile.assert_not_called()
                self.assertTrue(effect.exists())
                (directory / "claim.json").write_bytes(broker.ledger.canonical(claim))
                broker.reconcile_after_exit()
                broker.reconcile_after_exit()
                self.assertEqual(session.call_count, 3)
                session.assert_called_with(refs.preparation_config_path, refs.preparation_config_sha256, wait_seconds=15)
                reconcile.assert_called_once()
            self.assertEqual(json.loads((directory / "stop-post-absence.json").read_bytes()), absence)
            self.assertFalse((directory / "result.json").exists())

    def test_incus_must_be_quiet_before_a_cleanup_can_complete(self):
        project = worker.project_name(LEASE)
        active = {"running": [{"id": "in-flight"}]}
        with (patch.object(worker, "incus_operations", side_effect=[{}, active, {}, {}, {}, {}]) as operations,
              patch.object(worker.time, "sleep")):
            worker.require_incus_quiet(project)
        self.assertEqual([call.args[0] for call in operations.call_args_list], ["default", project] * 3)

        with (patch.object(worker, "incus_operations", return_value=active),
              patch.object(worker.time, "monotonic", side_effect=[0, 0, 16]),
              patch.object(worker.time, "sleep"), patch.object(worker, "firewall_present", return_value=False),
              patch.object(worker, "incus") as incus):
            with self.assertRaisesRegex(RuntimeError, "unresolved POC operation"):
                worker.reconcile(LEASE, self.fail)
            incus.assert_not_called()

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
