"""Synthetic fixed-suite proof and custody tests without credentials or network."""
from copy import deepcopy
from dataclasses import replace
import fcntl
import hashlib
import io
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "roles/github_runner/files"))
from incus_lease_issuer import fixed_gateway, generation_acquisition as acquisition, identity, ledger, runner01_admission as fixed  # noqa: E402
from incus_lease_issuer import cell_contract, generation_publisher, startup_retirement  # noqa: E402
from incus_lease_issuer import finalization, operating_custody, preparation, runtime_rpc  # noqa: E402


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def native_run(repo, repo_id, run_id, workflow_id, path, source, event, status, conclusion):
    actor = {"id": 247824904, "login": "litdeg", "type": "User"}
    repository = {"id": repo_id, "full_name": repo}
    return {"repository": repository, "head_repository": repository, "id": run_id, "run_attempt": 1,
            "workflow_id": workflow_id, "path": path, "event": event, "status": status, "conclusion": conclusion,
            "head_branch": "main", "head_sha": source, "actor": actor, "triggering_actor": actor}


def native_artifact(artifact_id, run, name, size, digest):
    return {"id": artifact_id, "name": name, "size_in_bytes": size, "digest": "sha256:" + digest,
            "expired": False, "workflow_run": {"id": run["id"], "repository_id": run["repository"]["id"],
                "head_repository_id": run["head_repository"]["id"], "head_branch": "main", "head_sha": run["head_sha"]}}


def native_job(run, job_id, name, *, group=0, runner=1000055, status="completed", conclusion="success"):
    return {"id": job_id, "name": name, "run_id": run["id"], "head_sha": run["head_sha"], "run_attempt": 1,
            "runner_id": runner, "runner_group_id": group, "status": status, "conclusion": conclusion,
            "labels": [fixed.JOB_LABEL] if group == 8 else []}


def job_inventory(rows):
    return {"jobs": rows, "total_count": len(rows)}


class FixedAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        management_source, source, validation = "a" * 40, "b" * 40, "c" * 40
        management_bytes, caller_bytes, gateway_bytes = b"Management", b"Supplementary", b"Validation"
        self.enrollment = fixed.Enrollment(
            management_source, sha(management_bytes), 143, 142, sha(caller_bytes), validation,
            sha(gateway_bytes), "5" * 64, self.key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        self.prior = fixed.ClosedGeneration(0, "0" * 64, "d" * 40, 100, "1" * 64, "2" * 64, "3" * 64, "4" * 64)
        self.closure = fixed._closure_payload(self.prior)
        self.signature = self.key.sign(fixed.CLOSURE_DOMAIN + self.closure)
        self.management_run = native_run(fixed.MANAGEMENT, fixed.MANAGEMENT_REPO_ID, 111, fixed.MANAGEMENT_WORKFLOW_ID,
                                         fixed.MANAGEMENT_PATH, management_source, "workflow_dispatch", "completed", "success")
        self.dispatcher = native_run(fixed.SUPPLEMENTARY, fixed.SUPPLEMENTARY_REPO_ID, 112, self.enrollment.dispatcher_workflow_id,
                                     fixed.FIXED_PATH, source, "workflow_dispatch", "in_progress", None)
        self.dispatcher["display_title"] = "G06 Runner01 / admission 111"
        self.build_run = native_run(fixed.SUPPLEMENTARY, fixed.SUPPLEMENTARY_REPO_ID, 113, 214182490,
                                    ".github/workflows/collection-ci.yml", source, "push", "completed", "failure")
        self.build_artifact = native_artifact(114, self.build_run, "collection-candidate-" + source, 8, "6" * 64)
        gateway = {"repository": fixed.VALIDATION, "workflow_path": fixed.FIXED_PATH, "sha": validation,
                   "workflow_sha256": sha(gateway_bytes)}
        self.record = {
            "schema": 1, "state": "runner01-ready", "generation": 1,
            "management": {"repository": fixed.MANAGEMENT, "workflow_path": fixed.MANAGEMENT_PATH,
                           "sha": management_source, "run_id": 111, "attempt": 1, "job": fixed.MANAGEMENT_JOB,
                           "environment": fixed.MANAGEMENT_ENVIRONMENT, "operation_run_id": 110,
                           "plan_sha256": "7" * 64},
            "candidate": {"repository": fixed.SUPPLEMENTARY, "source_sha": source, "run_id": 113, "attempt": 1,
                          "artifact_id": 114, "artifact_sha256": "6" * 64},
            "gateway": gateway,
            "caller": {"repository": fixed.SUPPLEMENTARY, "workflow_path": fixed.FIXED_PATH, "sha": source,
                       "workflow_sha256": sha(caller_bytes)},
            "predecessor": {"generation": 0, "sha256": sha(self.closure)},
            "runtime": {"package_sha256": self.enrollment.package_sha256},
            "runner": fixed.RUNNER.copy(), "suite": list(fixed.SUITE),
            "effect": {"reservation_ref": "refs/tags/g06-runner01/v1/1/reservation", "reservation_commit": "e" * 40,
                       "reservation_tag_sha": "f" * 40, "protection_id": 198, "selector": gateway.copy(),
                       "selector_changed": False, "verified": True},
        }
        self.management_bytes = management_bytes
        self.inputs = {"enrollment": self.enrollment, "prior": self.prior, "closure_payload": self.closure,
                       "closure_signature": self.signature, "management_run_id": 111, "dispatcher": self.dispatcher,
                       "dispatcher_branch": {"name": "main", "protected": True, "commit": {"sha": source}},
                       "dispatcher_workflow": caller_bytes, "gateway_workflow": gateway_bytes,
                       "installed_package_sha256": self.enrollment.package_sha256,
                       "candidate_run": self.build_run, "candidate_attempt": deepcopy(self.build_run),
                       "candidate_jobs": job_inventory([native_job(self.build_run, 116, "Collection / Build and Install")]),
                       "candidate_artifact": self.build_artifact}

    def observe_management(self, record, *, extra=False):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("g06-runner01-ready.json", ledger.canonical(record))
            if extra:
                bundle.writestr("additional-file", b"held")
        raw = archive.getvalue()
        approval = {"state": "approved", "user": self.management_run["actor"], "environments": [
            {"id": self.enrollment.management_environment_id, "name": fixed.MANAGEMENT_ENVIRONMENT}]}
        return fixed.ManagementReadback(
            self.management_run, deepcopy(self.management_run),
            job_inventory([native_job(self.management_run, 117, fixed.MANAGEMENT_JOB)]), [approval],
            self.management_bytes, native_artifact(115, self.management_run, "g06-runner01-ready-111-1", len(raw), sha(raw)),
            raw)

    def verify(self, **overrides):
        return fixed.verify(**(self.inputs | {"management": self.observe_management(self.record)} | overrides))

    def test_exact_native_receipt_binds_old_build_to_separate_current_dispatch(self):
        admission = self.verify()
        self.assertEqual(admission.dispatcher_run_id, 112)
        self.assertEqual(admission.candidate_artifact.run_id, 113)
        self.assertIs(type(admission.candidate_artifact), acquisition.FixedCandidateArtifactRequest)
        self.assertEqual(admission.candidate_artifact.artifact_id, 114)
        opener = fixed.NATIVE_JOB_PREFIX + fixed.BUSINESS_JOBS[0][0]
        policy = fixed.identity_policy(admission, runner_name="Runner01", service_uid=2402, native_job_name=opener)
        self.assertEqual(policy.fixed_runner01_run_id, 112)
        self.assertEqual(identity._event(policy), "workflow_dispatch")
        with self.assertRaisesRegex(identity.Denied, "g06-admission-proof"):
            fixed.identity_policy(admission, runner_name="Runner01", service_uid=2402, native_job_name="arbitrary")

    def test_tampered_receipt_package_predecessor_effect_and_extra_archive_are_denied(self):
        changes = (
            ("runtime", "package_sha256", "9" * 64, "receipt-package"),
            ("predecessor", "generation", True, "receipt-predecessor-generation"),
            ("effect", "verified", False, "receipt-effect"),
            ("candidate", "artifact_id", 999, "candidate-artifact"),
        )
        for field, key, wrong, reason in changes:
            altered = deepcopy(self.record)
            altered[field][key] = wrong
            with self.subTest(field=field), self.assertRaisesRegex(identity.Denied, reason):
                self.verify(management=self.observe_management(altered))
        with self.assertRaisesRegex(identity.Denied, "g06-receipt-archive-members"):
            self.verify(management=self.observe_management(self.record, extra=True))

    def test_native_dispatcher_title_must_name_the_protected_management_run(self):
        for title in (None, "G06 Runner01 / admission 112", "G06 Runner01 / admission 0111"):
            with self.subTest(title=title), self.assertRaisesRegex(identity.Denied, "g06-native-dispatcher-locator"):
                self.verify(dispatcher=self.dispatcher | {"display_title": title})

    def test_untrusted_locator_management_permission_and_closure_tampering_are_denied(self):
        observed = self.observe_management(self.record)
        with self.assertRaisesRegex(identity.Denied, "management-locator"):
            self.verify(management_run_id=True)
        with self.assertRaisesRegex(identity.Denied, "native-run"):
            self.verify(management_run_id=999)
        with self.assertRaisesRegex(identity.Denied, "native-approval"):
            self.verify(management=replace(observed, approvals=[]))
        with self.assertRaisesRegex(identity.Denied, "closure-signature"):
            self.verify(closure_signature=bytes(64))
        changed_prior = replace(self.prior, terminal_sha256="e" * 64)
        with self.assertRaisesRegex(identity.Denied, "closure-root-state"):
            self.verify(prior=changed_prior)

    def test_red_old_workflow_is_allowed_only_if_exact_hosted_build_is_green(self):
        for changed in ({"conclusion": "failure"}, {"run_attempt": 2}, {"runner_group_id": 8}, {"head_sha": "a" * 40}):
            row = self.inputs["candidate_jobs"]["jobs"][0] | changed
            with self.subTest(changed=changed), self.assertRaisesRegex(identity.Denied, "fixed-candidate-build"):
                self.verify(candidate_jobs=job_inventory([row]))
        with self.assertRaisesRegex(identity.Denied, "fixed-candidate-run"):
            self.verify(candidate_attempt=self.build_run | {"run_attempt": 2})
        with self.assertRaisesRegex(identity.Denied, "fixed-candidate-artifact"):
            self.verify(candidate_artifact=self.build_artifact | {"digest": "sha256:" + "0" * 64})

    def test_terminal_first_case_and_legitimately_skipped_later_cases_may_close(self):
        admission = self.verify()
        policy = fixed.identity_policy(admission, runner_name="Runner01", service_uid=2402, native_job_name=fixed.CLOSURE_JOB)
        who = identity.Identity(112, 200, 200, 78, 2402, admission.source_sha, admission.gateway_sha,
                                1000, "1" * 64, "aud", identity.policy_digest(policy))
        rows = [native_job(self.dispatcher, 200, fixed.CLOSURE_JOB, group=8, runner=78,
                           status="in_progress", conclusion=None)]
        for position, pair in enumerate(fixed.BUSINESS_JOBS, 1):
            for member, name in enumerate(pair):
                rows.append(native_job(
                    self.dispatcher, 200 + position * 2 + member, fixed.NATIVE_JOB_PREFIX + name,
                    group=8 if position == 1 else None, runner=78 if position == 1 else None,
                    conclusion="failure" if position == 1 else "skipped"))
        root_record = {"state": "closed", "effects": {},
                       "identity": {"run_id": 112, "job_id": 202, "check_run_id": 202, "runner_id": 78,
                                    "caller_sha": admission.source_sha, "reusable_sha": admission.gateway_sha},
                       "native_terminal": {"run_id": 112, "run_attempt": 1, "job_id": 202, "check_run_id": 202,
                                           "conclusion": "failure"}}
        observed = fixed.SuiteCustodyReadback(self.dispatcher, self.dispatcher, job_inventory(rows),
                                              (root_record,), "1" * 64, "2" * 64, "3" * 64, "4" * 64)
        with mock.patch.object(fixed.os, "geteuid", return_value=0):
            checkpoint = fixed.closure_checkpoint(admission, who, policy, observed)
            self.assertEqual((checkpoint.run_id, checkpoint.generation), (112, 1))
            self.assertNotIn(b"native_conclusion", fixed._closure_payload(checkpoint))
            with self.assertRaisesRegex(identity.Denied, "active-lease"):
                fixed.closure_checkpoint(admission, who, policy, replace(
                    observed, lease_records=(root_record | {"state": "retained"},)))
            with self.assertRaisesRegex(identity.Denied, "lease-inventory"):
                fixed.closure_checkpoint(admission, who, policy, replace(observed, lease_records=()))
            with self.assertRaisesRegex(identity.Denied, "current-job"):
                fixed.closure_checkpoint(admission, replace(who, job_id=999), policy, observed)
            with self.assertRaisesRegex(identity.Denied, "live-resource-absence"):
                fixed.closure_checkpoint(admission, who, policy, replace(observed, resource_absence_sha256=""))
            with self.assertRaisesRegex(identity.Denied, "g06-native-dispatcher-locator"):
                fixed.closure_checkpoint(admission, who, policy, replace(
                    observed, run=self.dispatcher | {"display_title": "G06 Runner01 / admission 112"}))

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0 and Path("/run/proof").is_dir(),
                         "requires private Root Linux proof directory")
    def test_exact_opener_consumes_the_generation_once_and_readback_binds_the_original_artifact(self):
        admitted = self.verify()
        opener = fixed.NATIVE_JOB_PREFIX + fixed.BUSINESS_JOBS[0][0]
        policy = fixed.identity_policy(admitted, runner_name="Runner01", service_uid=2402, native_job_name=opener)
        who = identity.Identity(112, 200, 200, 78, 2402, admitted.source_sha, admitted.gateway_sha,
                                1000, "1" * 64, "aud", identity.policy_digest(policy))
        with tempfile.TemporaryDirectory(dir="/run/proof") as state:
            gateway = fixed_gateway.Gateway.__new__(fixed_gateway.Gateway)
            gateway._enrolled = fixed_gateway.EnrolledGateway(
                "", "", (), {"closure_state_dir": state, "management_run_id": admitted.management_run_id},
                admitted, None, self.prior)
            with self.assertRaisesRegex(identity.Denied, "current-job"):
                fixed.consume(admitted, claims_identity=replace(who, run_id=113), policy=policy, state_dir=state)
            self.assertRegex(fixed.consume(admitted, claims_identity=who, policy=policy, state_dir=state),
                             r"^[a-f0-9]{64}$")
            self.assertEqual(gateway._claim(admitted)["admission"]["candidate_artifact"]["run_id"], 113)
            with self.assertRaisesRegex(identity.Denied, "claimed-admission-drift"):
                gateway._claim(replace(admitted, receipt_sha256="a" * 64))
            with self.assertRaisesRegex(identity.Denied, "already-consumed"):
                fixed.consume(admitted, claims_identity=who, policy=policy, state_dir=state)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0 and Path("/run/proof").is_dir(),
                     "requires private Root Linux proof directory")
class GatewayPartialClosureTests(unittest.TestCase):
    def test_closed_pre_engine_failure_requires_archived_original_and_matching_live_absence(self):
        lease = "1" * 32
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/run/proof")))
        archive = root / "startup-retirement" / lease
        generation_publisher._mkdir(archive.parent)
        generation_publisher._mkdir(archive)
        effect = {"operation": "project-create", "target": "project:proof", "state": "verified"}
        original = {"state": "prepared", "identity": {"run_id": 112}, "worker": {"uid": 2402},
                    "cell_sha256": "1" * 64, "policy_sha256": "2" * 64, "native_terminal": {"conclusion": "failure"},
                    "effects": {"3" * 32: effect}}
        members = {"original": original, "terminal": original["native_terminal"], "failure": {"schema": 1},
                   "inventory": {"project": "proof"}}
        manifest = {name: generation_publisher._json(archive / (name + ".json"), value)
                    for name, value in members.items()}
        digest = generation_publisher._json(archive / "manifest.json", manifest)
        retired = {"archive_sha256": digest, "original_sha256": manifest["original"],
                   "inventory_sha256": manifest["inventory"]}
        record = original | {"state": "closed", "closed_at": 200,
            "partial_preparation_custody": {"pre_vm_retirement": retired},
            "effects": original["effects"] | {"4" * 32: effect | {"operation": "project-delete"}}}
        resources = {"resources": {"project": {"state": "absent_observed"}}}
        readback = {"schema": 1, "lease_id": lease, "closed_record_sha256": ledger.digest(record),
                    "archive_sha256": digest, "resources": resources, "native_acceptance": False}
        generation_publisher._json(archive / "verified-absent.json", readback)
        store = SimpleNamespace(path=root / "bank", read=mock.Mock(return_value=record))
        arguments = (mock.sentinel.session, mock.sentinel.registry, "operating-failure",
                     store, lease, record, mock.sentinel.config)
        with (mock.patch.object(cell_contract, "partial_preparation_owner", return_value=mock.sentinel.owner) as owner,
              mock.patch.object(cell_contract, "owned_cell_for_cleanup") as engine_owner,
              mock.patch.object(startup_retirement, "observe_before_context", return_value=resources) as observe):
            self.assertEqual(fixed_gateway._closure_evidence(*arguments),
                             (resources, {"private_manifest_sha256": digest}))
            owner.assert_called_once_with(mock.sentinel.registry, "operating-failure", store, lease)
            observe.assert_called_once_with(mock.sentinel.owner, store, mock.sentinel.config, closed=True)
            engine_owner.assert_not_called()
            observe.return_value = {"resources": {"project": {"state": "required_fields_match"}}}
            with self.assertRaisesRegex(identity.Denied, "startup-retirement-archived-readback-drift"):
                fixed_gateway._closure_evidence(*arguments)
            (archive / "verified-absent.json").unlink()
            with self.assertRaisesRegex(identity.Denied, "g06-fixed-closure-partial-readback"):
                fixed_gateway._closure_evidence(*arguments)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0 and Path("/run/proof").is_dir(),
                     "requires private Root Linux proof directory")
class GatewayOperatingReceiptLockTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/run/proof")))
        lock = root / "preparation.lock"
        generation_publisher._write(lock, b"")
        self.lock = self.enterContext(lock.open("rb"))
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prep = SimpleNamespace(path=str(root / "prep.json"), sha256="1" * 64, lock_path=str(lock))
        runtime = SimpleNamespace(runtime_config_path=str(root / "runtime.json"), runtime_config_sha256="2" * 64)
        self.enterContext(mock.patch.object(preparation, "_config", return_value=(prep, object(), (3,))))
        self.enterContext(mock.patch.object(operating_custody, "_preparation_reference",
                                            return_value=(prep.path, prep.sha256)))
        self.enterContext(mock.patch.object(runtime_rpc, "_configuration", return_value=runtime))
        self.enterContext(mock.patch.object(cell_contract, "owned_cell_for_cleanup", return_value=mock.sentinel.owner))
        self.evidence = self.enterContext(mock.patch.object(finalization, "_operating_evidence",
                                                            return_value={"schema": 1}))
        record = {"state": "closed", "policy_sha256": "3" * 64, "effects": {}}
        self.store = SimpleNamespace(read=mock.Mock(return_value=record),
                                     read_policy=mock.Mock(return_value={"retention_seconds": 0}))
        self.arguments = (runtime, mock.sentinel.registry, "operating-failure", self.store, "3" * 32)
        self.clock = 100
        self.enterContext(mock.patch.object(fixed_gateway.time, "monotonic", side_effect=lambda: self.clock))

    def test_reads_closed_receipt_after_real_preparation_lock_contention(self):
        def unlock(seconds):
            self.evidence.assert_not_called()
            self.store.read.assert_not_called()
            self.clock += seconds
            fcntl.flock(self.lock, fcntl.LOCK_UN)

        with mock.patch.object(fixed_gateway.time, "sleep", side_effect=unlock) as wait:
            receipt = fixed_gateway._wait_operating_closed_receipt(*self.arguments, self.clock + 5)
        self.assertEqual(receipt, {"schema": 1, "state": "closed"})
        wait.assert_called_once_with(1)
        self.evidence.assert_called_once()

    def test_contended_receipt_stops_at_deadline_without_reading_evidence(self):
        def advance(seconds):
            self.clock += seconds

        with (mock.patch.object(fixed_gateway.time, "sleep", side_effect=advance) as wait,
              self.assertRaisesRegex(identity.Denied, "g06-fixed-observation-receipt-held")):
            fixed_gateway._wait_operating_closed_receipt(*self.arguments, self.clock + 1.5)
        self.assertEqual(wait.call_args_list, [mock.call(1), mock.call(0.5)])
        self.evidence.assert_not_called()
        self.store.read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
