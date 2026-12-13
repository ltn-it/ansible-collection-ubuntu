"""Real private Unix HTTP/Ledger/Root crypto+ELF fixtures, not native Incus proof.

Only local Podman/cgroup and paired network kernel readbacks are modeled. The
strong owner comes from actual preparation and original fixed-ELF exit receipts.
"""
from copy import deepcopy
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

import test_github_runner_incus_finalization as fixtures
import test_github_runner_incus_mutation as transport

FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))
from incus_lease_issuer import (emergency_stop, engine_executor, engine_policy, incus_admin, incus_mutation, ledger,
                                network_fence)
from incus_lease_issuer.identity import Denied


class GuardTests(unittest.TestCase):
    def test_root_factory_and_no_job_locator_or_approval(self):
        with mock.patch.object(os, "geteuid", return_value=2101):
            with self.assertRaisesRegex(Denied, "emergency-root-required"):
                emergency_stop.RootEmergencyStop(None, None)
        with self.assertRaises(TypeError):
            emergency_stop.RootEmergencyStop(None, None, approved=True)
        with self.assertRaises(TypeError):
            object.__new__(emergency_stop.RootEmergencyStop).stop(None, None, None, None, instance="foreign")


class StopObservationTests(unittest.TestCase):
    def setUp(self):
        self.worker = object.__new__(emergency_stop.RootEmergencyStop)
        self.worker._runtime = SimpleNamespace(cleanup_timeout_seconds=30)
        self.worker._fresh = mock.Mock()
        self.owner = SimpleNamespace(lease_id="a" * 32)
        self.store = mock.Mock()
        self.store.begin.return_value = "b" * 32
        self.target = "instance:qualified-project:qualified-instance"
        self.receipt = incus_mutation.MutationReceipt("instance-stop", self.target, "async", transport.OPERATION)
        self.action = mock.Mock(return_value=self.receipt)
        self.uuid = "24f9b3d3-d512-4564-9b19-cf17c174fd72"
        self.cleanup = mock.Mock()

    def execute(self, clock):
        with mock.patch.object(emergency_stop, "time", clock):
            return self.worker._execute(None, None, "cell", self.store, self.owner, self.cleanup,
                "instance-stop", self.target, self.action, self.cleanup.stop_inventory, stopped_uuid=self.uuid)

    def test_slow_graceful_stop_finishes_from_readback_after_the_native_poll_deadline(self):
        stopped = {"state": "stopped_observed", "instance_uuid": self.uuid}
        self.cleanup.stop_inventory.side_effect = [{"state": "running_observed", "instance_uuid": self.uuid}, stopped]
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 131, 221]), sleep=mock.Mock())
        effect, observed = self.execute(clock)
        self.assertEqual(observed, stopped)
        self.action.assert_called_once_with()
        self.assertEqual(self.cleanup.stop_inventory.call_args_list, [mock.call(include_uuid=True, pending_stop=self.receipt)] * 2)
        self.store.record.assert_called_once_with(self.owner.lease_id, effect, "verified", evidence_sha256=ledger.digest(stopped))

    def test_readback_deadline_never_retries_an_original_stop(self):
        self.cleanup.stop_inventory.return_value = {"state": "running_observed", "instance_uuid": self.uuid}
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 131, 251]), sleep=mock.Mock())
        with self.assertRaises(emergency_stop.EmergencyStopUnknown):
            self.execute(clock)
        self.action.assert_called_once_with()
        clock.sleep.assert_not_called()
        self.store.record.assert_called_once_with(self.owner.lease_id, self.store.begin.return_value, "unknown",
                                                 evidence_sha256=ledger.digest({"stage": "instance-stop"}))

    def test_bound_shutdown_rechecks_unavailable_instance_state_without_repeating_stop(self):
        stopped = {"state": "stopped_observed", "instance_uuid": self.uuid}
        self.cleanup.stop_inventory.side_effect = [
            incus_admin.InstanceStateUnavailable("incus-admin-http-status"), stopped]
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 131, 191]), sleep=mock.Mock())
        effect, observed = self.execute(clock)
        self.assertEqual(observed, stopped)
        self.action.assert_called_once_with()
        self.assertEqual(self.cleanup.stop_inventory.call_args_list,
                         [mock.call(include_uuid=True, pending_stop=self.receipt)] * 2)
        self.store.record.assert_called_once_with(
            self.owner.lease_id, effect, "verified", evidence_sha256=ledger.digest(stopped))

    def test_persistent_unavailable_instance_state_stays_unknown_at_original_deadline(self):
        self.cleanup.stop_inventory.side_effect = incus_admin.InstanceStateUnavailable("incus-admin-http-status")
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 131, 251]), sleep=mock.Mock())
        with self.assertRaises(emergency_stop.EmergencyStopUnknown):
            self.execute(clock)
        self.action.assert_called_once_with()
        clock.sleep.assert_not_called()
        self.store.record.assert_called_once_with(
            self.owner.lease_id, self.store.begin.return_value, "unknown",
            evidence_sha256=ledger.digest({"stage": "instance-stop"}))

    def test_native_success_then_unavailable_instance_state_still_confirms_original_vm(self):
        stopped = {"state": "stopped_observed", "instance_uuid": self.uuid}
        self.cleanup.operation_readback.return_value = {"state": "success_requires_resource_readback"}
        self.cleanup.stop_inventory.side_effect = [
            incus_admin.InstanceStateUnavailable("incus-admin-http-status"), stopped]
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 110, 191]), sleep=mock.Mock())
        effect, observed = self.execute(clock)
        self.assertEqual(observed, stopped)
        self.action.assert_called_once_with()
        self.assertEqual(self.cleanup.stop_inventory.call_args_list,
                         [mock.call(), mock.call(include_uuid=True, pending_stop=self.receipt)])
        self.store.record.assert_called_once_with(
            self.owner.lease_id, effect, "verified", evidence_sha256=ledger.digest(stopped))

    def test_failed_bound_task_must_clear_before_confirming_a_slow_shutdown(self):
        stopped = {"state": "stopped_observed", "instance_uuid": self.uuid}
        self.cleanup.operation_readback.side_effect = [{"state": "failed_requires_resource_readback"},
                                                      {"state": "missing_requires_stopped_readback"}]
        self.cleanup.stop_inventory.side_effect = [{"state": "running_observed", "instance_uuid": self.uuid}, stopped]
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 120, 120, 125, 191]), sleep=mock.Mock())
        effect, observed = self.execute(clock)
        self.assertEqual(observed, stopped)
        self.action.assert_called_once_with()
        self.assertEqual(self.cleanup.operation_readback.call_args_list, [mock.call(self.receipt)] * 2)
        self.store.record.assert_called_once_with(self.owner.lease_id, effect, "verified", evidence_sha256=ledger.digest(stopped))

    def test_running_replacement_is_rejected_without_waiting(self):
        self.cleanup.stop_inventory.return_value = {
            "state": "running_observed", "instance_uuid": "5fa48d26-b469-479c-8da1-2c859a861d70"}
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 131]), sleep=mock.Mock())
        with self.assertRaises(emergency_stop.EmergencyStopUnknown):
            self.execute(clock)
        self.action.assert_called_once_with()
        clock.sleep.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootEmergencyStopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.RootFinalizationTests.setUpClass()

    def setUp(self):
        self.base = fixtures.RootFinalizationTests()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.owner, self.store, self.lease = self.base.owner, self.base.store, self.base.lease
        self.server, self.registry = self.base.server, self.base.registry
        value = self.owner.incus
        self.url = "/1.0/instances/"+value["instance"]+"?project="+value["project"]
        self.state_url = "/1.0/instances/"+value["instance"]+"/state?project="+value["project"]
        self.inventory_url = "/1.0/instances?project="+value["project"]
        self.operations_url = "/1.0/operations?project="+value["project"]+"&recursion=1"
        own = value["ownership"]
        self.server.resources[self.inventory_url] = [self.url]
        self.server.resources[self.url] = {"name": value["instance"], "type": "virtual-machine", "config": {
            "user.lit-molecule-owner": own["owner"], "user.lit-molecule-repository": own["repository"],
            "user.lit-molecule-run-id": str(own["run_id"]), "user.lit-molecule-attempt": str(own["run_attempt"]),
            "user.lit-molecule-scenario": own["scenario"], "user.lit-molecule-target": own["target"],
            "volatile.uuid": "5fa48d26-b469-479c-8da1-2c859a861d70"}}
        self.server.resources[self.state_url] = {"status": "Running", "status_code": 103, "pid": 12345}
        self.lose_reply = self.async_stop = self.refuse_stop = False
        self.mutation_snapshots = []
        original = self.server.handle
        def handle(method, path, body):
            if method == "PUT" and path == self.state_url:
                record = self.store.read(self.lease)
                self.mutation_snapshots.append(deepcopy(record))
                if not self.refuse_stop:
                    self.server.resources[path] = {"status": "Stopped", "status_code": 102, "pid": 0}
                if self.lose_reply:
                    raise OSError("synthetic lost response, secret never public")
                if self.async_stop:
                    return transport.reply(transport.envelope({"id": transport.OPERATION, "class": "task"},
                        type="async", status="Operation created", status_code=100,
                        operation="/1.0/operations/"+transport.OPERATION), 202)
                return transport.reply(transport.envelope({}))
            return original(method, path, body)
        self.server.handle = handle
        self.stopper = emergency_stop.RootEmergencyStop(str(self.base.runtime), self.base.sha)
        self.requests_start = len(self.server.requests)

    def stop(self, **overrides):
        start_id = self.owner.creators["engine-start"]["id"]
        start = self.store.read(self.lease)["effects"][start_id]
        # These explicit modeled boundaries do NOT claim actual cgroup/Podman/
        # host/private-network proof. Native Unix requests below are real.
        with mock.patch.object(engine_policy, "ENGINE", self.base.engine.original), \
             mock.patch.object(engine_executor, "_retained", return_value=(self.base.engine.manifest, start_id, start)), \
             mock.patch.object(engine_executor, "_drained", side_effect=overrides.get("drain")), \
             mock.patch.object(network_fence, "verify_disabled", side_effect=overrides.get("withdrawal")):
            return self.stopper.stop(self.registry, "approved", self.store, self.lease)

    def puts(self):
        return [row for row in self.requests() if row[0] == "PUT" and row[1] == self.state_url]

    def requests(self):
        # Preparation legitimately PUTs the default profile before this unit.
        return self.server.requests[self.requests_start:]

    def test_actual_once_graceful_stop_has_durable_intent_and_revoked_scope_before_put(self):
        receipt = self.stop()
        self.assertEqual(receipt.disposition, "stopped_observed")
        self.assertEqual(self.puts(), [("PUT", self.state_url,
            {"action": "stop", "timeout": 30, "force": False, "stateful": False})])
        snapshot = self.mutation_snapshots[0]
        self.assertEqual(snapshot["effects"][receipt.effect_id]["state"], "intent")
        self.assertTrue(any(row["operation"] == "certificate-revoke" and row["state"] == "verified"
                            for row in snapshot["effects"].values()))
        self.assertEqual(self.store.read(self.lease)["effects"][receipt.effect_id]["state"], "verified")
        self.assertEqual(self.store.read(self.lease)["state"], "prepared")
        self.assertFalse(any(row[0] == "DELETE" and not row[1].startswith("/1.0/certificates/")
                             for row in self.requests()))
        self.assertEqual(self.stop().effect_id, receipt.effect_id)
        self.assertEqual(len(self.puts()), 1)

    def test_async_uuid_is_retained_before_native_poll_and_survives_restart(self):
        self.async_stop = True
        original = self.server.handle
        polls = []
        def handle(method, path, body):
            if method == "GET" and path == "/1.0/operations/"+transport.OPERATION:
                polls.append(self.store.read(self.lease))
                if len(polls) == 2:
                    self.server.operation_code = 200
            return original(method, path, body)
        self.server.handle = handle
        receipt = self.stop()
        self.assertTrue(polls)
        self.assertEqual(polls[0]["effects"][receipt.effect_id]["incus_operation_id"], transport.OPERATION)
        with ledger.Ledger(self.registry.select("approved").ledger_path, clock=self.store.clock) as reopened:
            self.assertEqual(reopened.read(self.lease)["effects"][receipt.effect_id]["incus_operation_id"], transport.OPERATION)
        self.assertEqual(len(self.puts()), 1)

    def forget_stop_operation(self, change=None):
        self.async_stop = True
        original = self.server.handle

        def handle(method, path, body):
            if method == "GET" and path == "/1.0/operations/" + transport.OPERATION:
                if change is not None:
                    change()
                return transport.reply({"type": "error", "error_code": 404, "error": "expired operation"}, 404)
            return original(method, path, body)

        self.server.handle = handle

    def test_missing_bound_stop_resolves_only_from_the_stopped_original_vm(self):
        self.forget_stop_operation()
        receipt = self.stop()
        effect = self.store.read(self.lease)["effects"][receipt.effect_id]
        self.assertEqual(effect["incus_operation_id"], transport.OPERATION)
        self.assertEqual((receipt.disposition, effect["state"]), ("stopped_observed", "verified"))
        self.assertEqual(len(self.puts()), 1)

    def test_native_failed_stop_can_confirm_the_same_vm_after_the_task_clears(self):
        self.async_stop = True
        self.refuse_stop = True
        self.server.operation_code = 400
        original = self.server.handle
        polls = []

        def handle(method, path, body):
            if method == "GET" and path == "/1.0/operations/" + transport.OPERATION:
                polls.append(self.server.resources[self.state_url]["status"])
                if len(polls) == 2:
                    self.server.resources[self.state_url] = {"status": "Stopped", "status_code": 102, "pid": 0}
                    return transport.reply({"type": "error", "error_code": 404, "error": "expired operation"}, 404)
            return original(method, path, body)

        self.server.handle = handle
        receipt = self.stop()
        self.assertEqual(polls, ["Running", "Running"])
        self.assertEqual(receipt.disposition, "stopped_observed")
        effect = self.store.read(self.lease)["effects"][receipt.effect_id]
        self.assertEqual((effect["state"], effect["incus_operation_id"]), ("verified", transport.OPERATION))
        self.assertEqual(len(self.puts()), 1)

    def test_missing_bound_stop_with_running_vm_remains_unknown(self):
        self.refuse_stop = True
        self.forget_stop_operation()
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 101, 3600]), sleep=mock.Mock())
        with mock.patch.object(emergency_stop, "time", clock), self.assertRaises(emergency_stop.EmergencyStopUnknown):
            self.stop()
        clock.sleep.assert_not_called()
        stop, = [row for row in self.store.read(self.lease)["effects"].values() if row["operation"] == "instance-stop"]
        self.assertEqual((stop["state"], stop["incus_operation_id"]), ("unknown", transport.OPERATION))
        self.assertEqual(len(self.puts()), 1)

    def test_missing_bound_stop_waits_for_the_same_running_vm_without_another_put(self):
        self.refuse_stop = True
        self.forget_stop_operation()

        def guest_finishes_stopping(_seconds):
            self.assertEqual(self.server.resources[self.state_url]["status"], "Running")
            self.server.resources[self.state_url] = {"status": "Stopped", "status_code": 102, "pid": 0}

        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 101, 102]),
                                sleep=mock.Mock(side_effect=guest_finishes_stopping))
        with mock.patch.object(emergency_stop, "time", clock):
            receipt = self.stop()
        clock.sleep.assert_called_once_with(0.25)
        self.assertEqual(receipt.disposition, "stopped_observed")
        self.assertEqual(len(self.puts()), 1)

    def test_missing_bound_stop_with_replaced_uuid_remains_unknown(self):
        def replace_vm():
            self.server.resources[self.url]["config"]["volatile.uuid"] = "3d21b955-1405-42c1-a9ba-f237d0a4974d"

        self.forget_stop_operation(change=replace_vm)
        with self.assertRaises(emergency_stop.EmergencyStopUnknown):
            self.stop()
        self.assertEqual(len(self.puts()), 1)

    def test_bound_stop_poll_deadline_still_checks_same_stopped_vm(self):
        self.async_stop = True
        monotonic = mock.Mock(side_effect=[100, 161])
        with mock.patch.object(emergency_stop, "time", SimpleNamespace(monotonic=monotonic)):
            receipt = self.stop()
        self.assertEqual(receipt.disposition, "stopped_observed")
        self.assertEqual(len(self.puts()), 1)

    def leave_pending_task_after_stop(self, task_id):
        self.async_stop = True
        original = self.server.handle

        def handle(method, path, body):
            result = original(method, path, body)
            if method == "PUT" and path == self.state_url:
                self.server.resources[self.operations_url] = {"pending": [
                    {"id": task_id, "status": "Pending", "status_code": 105, "class": "task", "err": ""},
                ]}
            return result

        self.server.handle = handle

    def test_stop_deadline_accepts_only_its_journal_bound_pending_task_after_stopped_readback(self):
        self.leave_pending_task_after_stop(transport.OPERATION)
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 3600]), sleep=mock.Mock())
        with mock.patch.object(emergency_stop, "time", clock):
            receipt = self.stop()
        effect = self.store.read(self.lease)["effects"][receipt.effect_id]
        self.assertEqual((effect["state"], effect["incus_operation_id"]), ("verified", transport.OPERATION))
        self.assertEqual(receipt.disposition, "stopped_observed")
        self.assertEqual(len(self.puts()), 1)

    def test_stop_deadline_holds_when_a_foreign_pending_task_remains(self):
        self.leave_pending_task_after_stop("3d21b955-1405-42c1-a9ba-f237d0a4974d")
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 3600]), sleep=mock.Mock())
        with mock.patch.object(emergency_stop, "time", clock), self.assertRaises(emergency_stop.EmergencyStopUnknown):
            self.stop()
        self.assertEqual(len(self.puts()), 1)

    def test_stop_deadline_holds_when_the_bound_pending_task_leaves_the_vm_running(self):
        self.refuse_stop = True
        self.leave_pending_task_after_stop(transport.OPERATION)
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 3600, 3601]), sleep=mock.Mock())
        with mock.patch.object(emergency_stop, "time", clock), self.assertRaises(emergency_stop.EmergencyStopUnknown):
            self.stop()
        clock.sleep.assert_not_called()
        self.assertEqual(len(self.puts()), 1)

    def transition_between_stop_inventory_reads(self, *, replacement_uuid=None):
        self.refuse_stop = True
        self.leave_pending_task_after_stop(transport.OPERATION)
        original = self.server.handle
        states = []

        def handle(method, path, body):
            result = original(method, path, body)
            if method == "GET" and path == self.state_url and self.mutation_snapshots:
                states.append(self.server.resources[path]["status"])
                if len(states) == 1:
                    self.server.resources[path] = {"status": "Stopped", "status_code": 102, "pid": 0}
                    if replacement_uuid is not None:
                        self.server.resources[self.url]["config"]["volatile.uuid"] = replacement_uuid
            return result

        self.server.handle = handle
        return states

    def test_stop_deadline_confirms_the_same_vm_after_a_transition_during_readback(self):
        states = self.transition_between_stop_inventory_reads()
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 3600]), sleep=mock.Mock())
        with mock.patch.object(emergency_stop, "time", clock):
            receipt = self.stop()
        self.assertEqual(states, ["Running", "Stopped", "Stopped"])
        self.assertEqual(receipt.disposition, "stopped_observed")
        self.assertEqual(len(self.puts()), 1)
        clock.sleep.assert_not_called()

    def test_stop_deadline_does_not_resample_after_the_vm_uuid_changes_during_readback(self):
        states = self.transition_between_stop_inventory_reads(
            replacement_uuid="3d21b955-1405-42c1-a9ba-f237d0a4974d",
        )
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[100, 3600]), sleep=mock.Mock())
        with mock.patch.object(emergency_stop, "time", clock), self.assertRaises(emergency_stop.EmergencyStopUnknown):
            self.stop()
        self.assertEqual(states, ["Running", "Stopped"])
        self.assertEqual(len(self.puts()), 1)

    def test_lost_response_installed_stop_is_unknown_and_never_adopted_or_replayed(self):
        self.lose_reply = True
        with self.assertRaisesRegex(emergency_stop.EmergencyStopUnknown, "emergency-native-unknown"):
            self.stop()
        self.assertEqual(self.server.resources[self.state_url]["status"], "Stopped")
        effects = [row for row in self.store.read(self.lease)["effects"].values() if row["operation"] == "instance-stop"]
        self.assertEqual([row["state"] for row in effects], ["unknown"])
        self.assertNotIn("incus_operation_id", effects[0])
        before = len(self.server.requests)
        with self.assertRaises(emergency_stop.EmergencyStopDenied):
            self.stop()
        self.assertEqual(len(self.server.requests), before)
        self.assertEqual(len(self.puts()), 1)

    def test_success_response_without_stopped_readback_stays_unknown(self):
        self.refuse_stop = True
        with self.assertRaises(emergency_stop.EmergencyStopUnknown):
            self.stop()
        self.assertEqual(len(self.puts()), 1)
        self.assertTrue(any(row["operation"] == "instance-stop" and row["state"] == "unknown"
                            for row in self.store.read(self.lease)["effects"].values()))

    def test_absent_or_already_stopped_is_observation_not_fake_stop_intent(self):
        self.server.resources[self.state_url] = {"status": "Stopped", "status_code": 102, "pid": 0}
        result = self.stop()
        self.assertEqual((result.disposition, result.effect_id), ("stopped_observed", None))
        self.server.resources[self.inventory_url] = []
        result = self.stop()
        self.assertEqual((result.disposition, result.effect_id), ("absent_observed", None))
        self.assertEqual(self.puts(), [])
        self.assertFalse(any(row["operation"] == "instance-stop" for row in self.store.read(self.lease)["effects"].values()))

    def test_already_absent_certificate_scope_is_journaled_by_readback_without_fake_fp(self):
        fingerprint = self.owner.creator_targets["certificate-create"].removeprefix("certificate:")
        self.server.resources.pop("/1.0/certificates/"+fingerprint)
        result = self.stop()
        self.assertEqual(result.disposition, "stopped_observed")
        rows = [row for row in self.store.read(self.lease)["effects"].values()
                if row["operation"] == "certificate-revoke"]
        self.assertEqual([row["state"] for row in rows], ["verified"])
        self.assertNotIn("certificate_revocation", rows[0])
        self.assertFalse(any(row[0] == "DELETE" for row in self.requests()))
        self.assertEqual(len(self.puts()), 1)

    def test_verified_native_exit_is_not_a_substitute_for_verified_local_stop(self):
        with self.store._transaction() as state:
            effects = state["leases"][self.lease]["effects"]
            stop = next(key for key, row in effects.items() if row["operation"] == "engine-stop")
            del effects[stop]
        with self.assertRaises(emergency_stop.EmergencyStopDenied):
            self.stop()
        self.assertFalse(any(row[0] in {"PUT", "DELETE"} for row in self.requests()))

    def test_foreign_names_project_urls_type_and_each_ownership_field_hold_before_revocation(self):
        original = deepcopy(self.server.resources[self.url])
        for field in original["config"]:
            if not field.startswith("user.lit-molecule-"):
                continue
            with self.subTest(field=field):
                self.server.resources[self.url] = deepcopy(original)
                self.server.resources[self.url]["config"][field] = "foreign"
                with self.assertRaises(emergency_stop.EmergencyStopDenied):
                    self.stop()
        self.server.resources[self.url] = original
        for instance_type in ("container", "vm", None):
            self.server.resources[self.url] = {**original, "type": instance_type}
            with self.assertRaises(emergency_stop.EmergencyStopDenied):
                self.stop()
        self.server.resources[self.url] = original
        for urls in ([self.url+"&project=foreign"], [self.url, "/1.0/instances/foreign?project="+self.owner.incus["project"]]):
            self.server.resources[self.inventory_url] = urls
            with self.assertRaises(emergency_stop.EmergencyStopDenied):
                self.stop()
        self.assertFalse(any(row[0] in {"PUT", "DELETE"} for row in self.requests()))

    def test_foreign_or_failed_or_pending_operation_is_not_silently_filtered(self):
        for code, status, group in ((103, "Running", "running"), (200, "Success", "success"), (400, "Failure", "failure")):
            self.server.resources[self.operations_url] = {group: [{"id": transport.OPERATION, "class": "task",
                "status_code": code, "status": status}]}
            with self.assertRaises(emergency_stop.EmergencyStopDenied):
                self.stop()
        self.assertEqual(self.puts(), [])
        self.assertFalse(any(row[0] == "DELETE" for row in self.requests()))

    def test_paired_withdrawal_and_native_local_drain_are_mandatory_before_remote_io(self):
        before = len(self.server.requests)
        for boundary in ("withdrawal", "drain"):
            with self.subTest(boundary=boundary), self.assertRaises(emergency_stop.EmergencyStopDenied):
                self.stop(**{boundary: Denied("synthetic-native-hold")})
        self.assertEqual(len(self.server.requests), before)

    def test_cancelled_and_expired_authority_still_allows_known_owned_shutdown(self):
        self.store.cancel(self.lease, "cancelled")
        expiry = self.owner.expires_at
        self.store.clock = lambda: expiry + 1
        self.assertEqual(self.stop().disposition, "stopped_observed")
        self.assertEqual(self.store.read(self.lease)["state"], "cancelled")
        self.assertEqual(len(self.puts()), 1)

    def test_unknown_other_effect_holds_even_if_instance_looks_stopped(self):
        self.store.begin(self.lease, "capture", "synthetic-capture")
        self.server.resources[self.state_url] = {"status": "Stopped", "status_code": 102, "pid": 0}
        with self.assertRaises(emergency_stop.EmergencyStopDenied):
            self.stop()
        self.assertEqual(self.puts(), [])


if __name__ == "__main__":
    unittest.main()
