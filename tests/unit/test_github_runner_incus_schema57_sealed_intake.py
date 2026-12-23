"""Schema-57 exact C58 history and C59 delivery-bound successor."""

import hashlib
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))

from incus_lease_issuer import (cleanup_storage, engine_executor, host_api_fence, incus_admin, incus_mutation,
                               ledger, network_fence, operating_cells, policy_registry, run_factory, runtime_rpc,
                               signed_context, startup_retirement)
from incus_lease_issuer.identity import Denied


SUCCESSOR = "1" * 40
INTAKE_NAME = "ce74f1727e496ad6f4e5c5403beaa5db2dc6fe98c1509be4c01c64ba977c7821"
INTAKE_CATALOGUE = "825f710dd01b4e289dbec03eb18ef84112169694ff41762bc7b18334773e5506"
INTAKE_INTENT = "278f46ab2002ff55ab5ec8b3545e57de6d2a6c35a3787cff1e1c51f45ad3bf99"
INTAKE_SEAL = "a0da518d95898c774dd83f96f3ee1b0b3a5d4bf7a1358fd97f1d311d801ab8dc"
BANK_STATE = "928aef67306a79c74f13261f70dade95467a227d8911752c075e1a20b1b46d2a"


def _qualification():
    old = {
        "native_intake_catalogue": {"2" * 64: "3" * 64},
        "native_run_configuration_catalogue": {"4" * 64: "5" * 64},
    }
    previous = {"schema": 56, "retirement": {"catalogues": old}}
    intake = {
        "name": INTAKE_NAME,
        "device": 64517,
        "inode": 2231253,
        "seal_sha256": INTAKE_SEAL,
        "intent_sha256": INTAKE_INTENT,
        "catalogue_sha256": INTAKE_CATALOGUE,
    }
    native = {"run": {"id": operating_cells.FIFTY_SEVENTH_RUN}, "jobs": []}
    value = {
        "schema": 57,
        "purpose": operating_cells.FIFTY_SEVENTH_REASON,
        "native_fifty_seventh": native,
        "previous_qualification": previous,
        "previous_bootstrap": {
            "path": "/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/oidc-config-successor-b32edf93259b628ebce963b83a48cdf2/bootstrap.json",
            "sha256": operating_cells.FIFTY_SEVENTH_BOOTSTRAP,
            "device": 64517,
            "inode": 2231254,
        },
        "previous_bank": {
            "path": "/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/oidc-config-successor-b32edf93259b628ebce963b83a48cdf2/ledger",
            "device": 64517,
            "inode": 2231250,
            "state_file_sha256": BANK_STATE,
        },
        "sealed_intake": intake,
        "catalogues": {
            "native_intake_catalogue": old["native_intake_catalogue"]
                                       | {intake["name"]: intake["catalogue_sha256"]},
            "native_run_configuration_catalogue":
                old["native_run_configuration_catalogue"].copy(),
        },
    }
    return value, native, previous


def _descriptor():
    return {
        "schema": 57,
        "reason": operating_cells.FIFTY_SEVENTH_REASON,
        "qualification": {
            "path": "/private/c58-schema57-qualification.json",
            "sha256": operating_cells.FIFTY_SEVENTH_QUALIFICATION,
        },
        "successor": {
            "source_sha": SUCCESSOR,
            "run_id": operating_cells.FIFTY_SEVENTH_RUN + 1,
            "run_attempt": 1,
            "first_parent": operating_cells.FIFTY_SEVENTH_DELIVERY_MAIN,
            "source_workflow_sha256": operating_cells.FIFTY_SEVENTH_SUCCESSOR_WORKFLOW,
            "reusable_sha": operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        },
    }


class Schema57SuccessfulHeavyTests(unittest.TestCase):
    def test_original_successful_heavy_proof_matches_production_pins(self):
        pins = operating_cells
        path = Path(__file__).with_name("fixtures") / "g06-c60-successful-heavy.json"
        proof = json.loads(path.read_bytes())
        self.assertIs(pins.validate_c60_successful_heavy(proof), proof)
        graph = proof["native"]
        final = proof["final_receipt"]
        signed_context.verify_final_receipt(
            final, final["receipt"], bytes.fromhex(final["receipt"]["signer_public_key_hex"]))
        reusable = pins.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        run = graph["run"] | {
            "repository": {"id": 1103407173, "full_name": "ltn-it/ansible-collection-supplementary",
                           "private": False, "owner": {"id": 54334171}},
            "referenced_workflows": [{"path": "ltn-it/modulix-validation/.github/workflows/"
                                      "collection-quality-profile-isolated.yml@" + reusable, "sha": reusable}],
        }
        inventory = {"total_count": len(graph["jobs"]), "jobs": graph["jobs"]}
        jobs = {row["id"]: row for row in graph["jobs"]}
        checks = [jobs[job_id] | {"app": {"id": 15368, "slug": "github-actions"}}
                  for job_id in pins.C60_HEAVY_SUCCESS_CHECKS]
        self.assertEqual(pins.c60_successful_heavy_native_projection(run, inventory, checks), graph)
        changed_record = proof["retirement"] | {"closed_record_sha256": "0" * 64}
        changed_receipt = final | {"receipt": final["receipt"] | {"profile": "tiny"}}
        for altered in (proof | {"retirement": changed_record}, proof | {"final_receipt": changed_receipt},
                        proof | {"native_terminal_sha256": "0" * 64}):
            with self.assertRaisesRegex(Denied, "continuation-c60-successful-heavy-evidence"):
                pins.validate_c60_successful_heavy(altered)
        with self.assertRaisesRegex(Denied, "continuation-ninth-native-check"):
            pins.c60_successful_heavy_native_projection(
                run, inventory, [checks[0], checks[1] | {"conclusion": "failure"}])

    def test_signed_closed_lease_requires_verified_upload_and_independent_absence(self):
        self._closed_uploaded_lease(final_observer_failed=False)

    def test_signed_acceptance_close_requires_verified_upload_and_independent_absence(self):
        self._closed_uploaded_lease(final_observer_failed=False, successful_acceptance=True)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0 and Path("/run/proof").is_dir(),
                         "requires private Root Linux proof directory")
    def test_closed_acceptance_with_verified_upload_and_failed_observer_uses_original_ledger(self):
        self._closed_uploaded_lease(final_observer_failed=True)

    def _closed_uploaded_lease(self, *, final_observer_failed, successful_acceptance=False):
        pins = operating_cells
        original = json.loads((Path(__file__).with_name("fixtures") / "g06-c60-acceptance-final-observer.json").read_bytes())
        if final_observer_failed:
            job, lease = pins.C60_ACCEPTANCE_FINAL_OBSERVER_CHECKS[0], original["lease_id"]
            run, source = pins.C60_ACCEPTANCE_FINAL_OBSERVER_RUN, pins.C60_ACCEPTANCE_FINAL_OBSERVER_MAIN
            bootstrap_sha = pins.C60_ACCEPTANCE_FINAL_OBSERVER_BOOTSTRAP
            profile, scenario = "application_acceptance", "keycloak-application-acceptance"
        elif successful_acceptance:
            job, lease = pins.C60_ACCEPTANCE_SUCCESS_CHECKS[0], pins.C60_ACCEPTANCE_SUCCESS_LEASE
            run, source = pins.C60_ACCEPTANCE_SUCCESS_RUN, pins.C60_ACCEPTANCE_SUCCESS_MAIN
            bootstrap_sha = pins.C60_ACCEPTANCE_SUCCESS_BOOTSTRAP
            profile, scenario = "application_acceptance", "keycloak-application-acceptance"
        else:
            job, lease = pins.C60_HEAVY_SUCCESS_CHECKS[0], pins.C60_HEAVY_SUCCESS_LEASE
            run, source = pins.C60_HEAVY_SUCCESS_RUN, pins.C60_HEAVY_SUCCESS_MAIN
            bootstrap_sha = pins.C60_HEAVY_SUCCESS_BOOTSTRAP
            profile, scenario = "heavy", "keycloak-heavy"
        bank_path = "/previous/ledger"
        if final_observer_failed:
            storage = tempfile.TemporaryDirectory(dir="/run/proof", prefix="closed-acceptance-original-")
            self.addCleanup(storage.cleanup)
            bank_path = storage.name + "/ledger"
            Path(bank_path).mkdir(mode=0o700)
            ledger.Ledger.initialize(bank_path)
        native_identity = {"run_id": run, "caller_sha": source,
                           "reusable_sha": pins.FIFTY_SEVENTH_SUCCESSOR_REUSABLE}
        terminal = {"run_id": native_identity["run_id"], "job_id": job, "check_run_id": job,
                    "source_sha": native_identity["caller_sha"], "controller_sha": native_identity["reusable_sha"],
                    "run_attempt": 1, "conclusion": "success", "completed_at": 100}
        bank = {"path": bank_path, "device": 1, "inode": 2, "state_file_device": 1,
                "state_file_inode": 3, "state_file_sha256": "a" * 64}
        bootstrap = {"path": "/previous/bootstrap.json", "sha256": bootstrap_sha,
                     "device": 1, "inode": 4}
        loaded = SimpleNamespace(sha256=bootstrap["sha256"], file_stamp=(1, 4), value={"ledger_path": bank["path"]})
        qualified = {"schema": 57}
        historical_descriptor = qualified | {"successor": {
            "run_id": native_identity["run_id"], "source_sha": native_identity["caller_sha"],
            "reusable_sha": native_identity["reusable_sha"],
        }}
        operations = {
            "fence-create": "fence:test", "fence-remove": "fence:test", "engine-start": "engine:test",
            "engine-stop": "engine:test", "instance-destroy": "instance:project:vm",
        }
        effects = {name: {"operation": name, "target": target, "state": "verified"}
                   for name, target in operations.items()}
        effects["fence-create"]["fence"] = {"host_ifindex": 31}
        effects["engine-start"]["engine_exit"] = {"manifest_sha256": "b" * 64, "exit_code": 0, "signal": None,
                                                  "stdout_state": "complete", "stderr_state": "complete"}
        capture = "c" * 64
        record = {"state": "closed", "closed_at": 102, "identity": native_identity, "native_terminal": terminal,
                  "owned_instance": {"project": "project", "name": "vm", "uuid": original["instance_uuid"]}, "effects": effects,
                  "policy_sha256": "d" * 64, "cell_sha256": "e" * 64, "capture_receipt_sha256": capture,
                  "upload_verification": {"state": "verified"}, "upload_transport": {"state": "verified"},
                  "uploaded_evidence": {"id": 4001, "name": "quality-result", "digest_sha256": "f" * 64,
                                        "size_in_bytes": 2048, "capture_receipt_sha256": capture,
                                        "execution_success": True}}
        retirement = {"original_bootstrap": bootstrap, "original_bank": bank,
                      "entries": {}, "closed_record_sha256": ledger.digest(record)}
        owner = SimpleNamespace(
            incus={"project": "project", "network": "bridge", "pool": "pool", "instance": "vm"},
            creator_targets={"certificate-create": "certificate:previous"},
            engine_descriptor_bytes=ledger.canonical({
                "environment": {"QUALITY_INPUT_PROFILE": profile, "QUALITY_INPUT_SCENARIO": scenario,
                                "QUALITY_INPUT_TARGET": "ubuntu-24.04"},
                "engine": {"storage_root": "/previous/storage", "runroot": "/previous/run"},
                "output_path": "/previous/output", "context_path": "/previous/context",
            }),
        )
        selector = f"{profile}.{scenario}.ubuntu-24.04"
        registry = policy_registry.Registry("/previous/registry", "0" * 64, {
            selector: SimpleNamespace(identity=SimpleNamespace(
                repository="ltn-it/ansible-collection-supplementary", repository_id=1103407173)),
        })
        policy = {"retention_seconds": 0, ledger.G06_NO_WAIT_MARKER: True}
        observed = record

        class FixtureLedger(ledger.Ledger):
            def __init__(self, path, *, clock):
                self.path = Path(path)
                self.clock = clock

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def lease_ids(self):
                return (lease,)

            def read(self, identifier):
                if identifier != lease:
                    raise AssertionError(identifier)
                return deepcopy(observed)

            def read_policy(self, digest):
                if digest != record["policy_sha256"]:
                    raise AssertionError(digest)
                return policy

            def _now(self):
                return int(self.clock())

        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        config = mock.Mock(signing_public_key=public_key)
        admin = mock.Mock()
        admin.pool_volumes.return_value = []
        cleanup = mock.Mock()
        cleanup.closed_absence_snapshot.side_effect = lambda: {
            kind: cleanup.readback(kind) for kind in ("project", "bridge", "profile")
        }
        cleanup.certificates_absent.return_value = True
        state_file = SimpleNamespace(sha256=bank["state_file_sha256"])
        if successful_acceptance:
            proof_reason = pins.C60_ACCEPTANCE_SUCCESS_REASON
            terminal_pin, proof_pin, graph_pin = ("C60_ACCEPTANCE_SUCCESS_TERMINAL", "C60_ACCEPTANCE_SUCCESS_PROOF",
                                                  "C60_ACCEPTANCE_SUCCESS_GRAPH")
            previous = {"previous_closed_acceptance_observer_sha256": pins.C60_ACCEPTANCE_FINAL_OBSERVER_PROOF}
            upload_error = "continuation-c60-successful-acceptance-upload"
        else:
            proof_reason = pins.C60_HEAVY_SUCCESS_REASON
            terminal_pin, proof_pin, graph_pin = ("C60_HEAVY_SUCCESS_TERMINAL", "C60_HEAVY_SUCCESS_PROOF",
                                                  "C60_HEAVY_SUCCESS_GRAPH")
            previous = {"previous_closed_heartbeat_sha256": pins.C60_HEARTBEAT_PROOF}
            upload_error = "continuation-c60-successful-heavy-upload"
        outside = (
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(ledger, "_observe_historical_bank", return_value=nullcontext()),
            mock.patch.object(pins, terminal_pin, ledger.digest(terminal)),
            mock.patch.object(run_factory, "load_bootstrap", return_value=loaded),
            mock.patch.object(run_factory, "_continuation_receipt", return_value=(historical_descriptor, qualified)),
            mock.patch.object(run_factory, "_retired_original_entries",
                              return_value=(None, config, {"invocation": {"selector": selector}})),
            mock.patch.object(policy_registry, "load_registry", return_value=registry),
            mock.patch.object(run_factory.preparation, "_config", return_value=(config, None, None)),
            mock.patch.object(run_factory.installation, "_file", return_value=(state_file, b"", (1, 3))),
            mock.patch.object(run_factory.cell_contract, "owned_cell_for_cleanup", return_value=owner),
            mock.patch.object(incus_admin, "RootIncusAdmin", return_value=admin),
            mock.patch.object(incus_mutation, "RootIncusCleanup", return_value=cleanup),
            mock.patch.object(network_fence, "_bound_policy"),
            mock.patch.object(network_fence, "_removed_observed", return_value={"host_ifindex": 31}),
            mock.patch.object(run_factory, "_twelfth_host_fence"),
            mock.patch.object(cleanup_storage, "_absent"),
            mock.patch.object(engine_executor, "_slice_inactive"),
        )
        with ExitStack() as stack:
            for patch in outside:
                stack.enter_context(patch)
            if final_observer_failed:
                # The bank format and file transactions are real. This fixture
                # supplies a completed resource journal without recreating the VM.
                stack.enter_context(mock.patch.object(ledger.Ledger, "_validate_state"))
                self._acceptance_observer_original_ledger(
                    bank_path, lease, record, policy, retirement, native_identity, qualified, cleanup)
                return
            stack.enter_context(mock.patch.object(ledger, "Ledger", FixtureLedger))
            # Use the product signer and verifier. Only the key-file read is supplied by the fixture.
            with mock.patch.object(signed_context.RootSigner, "_load", return_value=private_key):
                signer = signed_context.RootSigner("/previous/key.pem", public_key)
                envelope = signer.issue_final_receipt(registry, selector, FixtureLedger(bank["path"], clock=lambda: 120),
                                                      lease)
            signing, _ = envelope["signature"].rsplit(".", 1)
            wrong_signature = Ed25519PrivateKey.generate().sign(signing.encode("ascii"))
            wrong_key = envelope | {"signature": signing + "." + signed_context._base(wrong_signature)}
            altered = envelope | {"receipt": envelope["receipt"] | {"target": "other"}}
            for fault, error in (
                ("valid", None), ("altered-receipt", "final-receipt-payload"),
                ("wrong-key", "final-receipt-signature"), ("record-drift", "continuation-closed-vm-record"),
                ("upload-verification", upload_error),
                ("upload-transport", upload_error),
                ("incus-presence", "continuation-twenty-second-incus-absence"),
            ):
                with self.subTest(fault=fault):
                    observed = deepcopy(record)
                    retired = retirement
                    if fault == "record-drift":
                        observed["cell_sha256"] = "0" * 64
                    if fault.startswith("upload-"):
                        observed[fault.replace("-", "_")]["state"] = "intent"
                        retired = retirement | {"closed_record_sha256": ledger.digest(observed)}
                    cleanup.readback.return_value = {
                        "state": "present" if fault == "incus-presence" else "absent_observed",
                    }
                    proof = {
                        "schema": 1, "state": proof_reason, "native": {"run": native_identity},
                        "previous_qualification_sha256": pins.FIFTY_SEVENTH_QUALIFICATION,
                        **previous,
                        "retirement": retired, "catalogues": {}, "lease_id": lease, "host_ifindex": 31,
                        "native_terminal_sha256": ledger.digest(terminal),
                        "final_receipt": {"wrong-key": wrong_key, "altered-receipt": altered}.get(fault, envelope),
                    }
                    expected = nullcontext() if error is None else self.assertRaisesRegex(Denied, error)
                    with (mock.patch.object(pins, proof_pin, ledger.digest(proof)),
                          mock.patch.object(pins, graph_pin, ledger.digest(proof["native"])), expected):
                        bound = run_factory._revalidate_closed_vm(
                            retired, qualified, "/successor/ledger", _descriptor()["successor"],
                            native_cleanup=True, latest_closed=proof, successful=not successful_acceptance,
                            successful_acceptance=successful_acceptance)
                        self.assertEqual(bound.retained_host_gate.canonical_record, ledger.canonical(record))
                        self.assertEqual(cleanup.readback.call_count, 6)

    def _acceptance_observer_original_ledger(self, bank, lease, record, policy, retirement, identity,
                                             qualification, cleanup):
        pins = operating_cells
        artifact = {key: record["uploaded_evidence"][key] for key in ("id", "name", "digest_sha256", "size_in_bytes")}
        proof = {
            "schema": 1, "state": pins.C60_ACCEPTANCE_FINAL_OBSERVER_REASON, "native": {"run": identity},
            "previous_qualification_sha256": pins.FIFTY_SEVENTH_QUALIFICATION,
            "previous_acceptance_sealed_intake_sha256": pins.C60_ACCEPTANCE_SEALED_PROOF,
            "retirement": retirement, "catalogues": {}, "lease_id": lease, "host_ifindex": 31,
            "native_terminal_sha256": ledger.digest(record["native_terminal"]),
            "uploaded_artifact": artifact, "instance_uuid": record["owned_instance"]["uuid"],
        }
        with ledger.Ledger(bank) as store, store._transaction() as state:
            state["leases"][lease] = record
            state["policies"][record["policy_sha256"]] = policy
        with ledger.Ledger(bank) as store:
            self.assertEqual(store.read(lease), record)
        bank_bytes = (Path(bank) / "state.json").read_bytes()
        cleanup.readback.return_value = {"state": "absent_observed"}
        for label, changed in (
            ("same closed ledger", {}),
            ("artifact substitution", {"uploaded_artifact": artifact | {"id": artifact["id"] + 1}}),
            ("instance substitution", {"instance_uuid": "00000000-0000-0000-0000-000000000000"}),
        ):
            candidate = proof | changed
            result = (self.assertRaisesRegex(Denied, "continuation-c60-acceptance-final-observer-binding")
                      if changed else nullcontext())
            with (self.subTest(label=label), result,
                  mock.patch.object(pins, "C60_ACCEPTANCE_FINAL_OBSERVER_PROOF", ledger.digest(candidate)),
                  mock.patch.object(pins, "C60_ACCEPTANCE_FINAL_OBSERVER_GRAPH", ledger.digest(proof["native"]))):
                bound = run_factory._revalidate_closed_vm(
                    retirement, qualification, "/successor/ledger", _descriptor()["successor"],
                    native_cleanup=True, latest_closed=candidate, final_observer_failed=True)
                self.assertEqual(bound.retained_host_gate.canonical_record, ledger.canonical(record))
                self.assertEqual(cleanup.readback.call_count, 6)
        self.assertEqual((Path(bank) / "state.json").read_bytes(), bank_bytes)

    def test_descriptor_binds_successful_heavy_to_the_next_original_push(self):
        pins = operating_cells
        descriptor = _descriptor()
        descriptor["reason"] = pins.C60_HEAVY_SUCCESS_REASON
        for field, sha256 in (
            ("failed_delivery", pins.C60_PRELEASE_PROOF), ("pre_intake", pins.C60_PRE_INTAKE_PROOF),
            ("closed_vm", pins.C60_CLOSED_PROOF), ("closed_renewal", pins.C60_RENEWED_PROOF),
            ("unsealed_intake", pins.C60_UNSEALED_PROOF), ("closed_heartbeat", pins.C60_HEARTBEAT_PROOF),
            ("successful_heavy", pins.C60_HEAVY_SUCCESS_PROOF),
        ):
            descriptor[field] = {"path": f"/previous/{field}.json", "sha256": sha256}
        workflow = pins.C60_HEAVY_SUCCESS_WORKFLOW
        reusable = pins.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        run = pins.C60_HEAVY_SUCCESS_RUN + 1
        successor = descriptor["successor"]
        successor.update(run_id=run, first_parent=pins.C60_HEAVY_SUCCESS_MAIN, source_workflow_sha256=workflow)
        commit = {"sha": SUCCESSOR, "parents": [{"sha": successor["first_parent"]}]}
        pins.validate_continuation_descriptor(descriptor, workflow, reusable)
        pins.validate_continuation_commit(commit, descriptor, SUCCESSOR, run, reusable)
        missing = {field: value for field, value in descriptor.items() if field != "successful_heavy"}
        wrong_proof = descriptor | {"successful_heavy": descriptor["successful_heavy"] | {"sha256": "0" * 64}}
        wrong_successors = (
            {"run_id": run - 1}, {"run_attempt": 2}, {"first_parent": pins.C60_HEARTBEAT_MAIN},
            {"source_workflow_sha256": pins.C60_HEARTBEAT_WORKFLOW},
        )
        for value in (missing, wrong_proof, *(descriptor | {"successor": successor | change}
                                              for change in wrong_successors)):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(value, workflow, reusable)

        retry = descriptor | {
            "reason": pins.C60_ACCEPTANCE_CLOSED_REASON,
            "closed_acceptance": {"path": "/previous/closed-acceptance.json",
                                  "sha256": pins.C60_ACCEPTANCE_CLOSED_PROOF},
            "successor": successor | {
                "run_id": pins.C60_ACCEPTANCE_CLOSED_RUN + 1,
                "first_parent": pins.C60_ACCEPTANCE_CLOSED_MAIN,
                "source_workflow_sha256": pins.C60_ACCEPTANCE_RETRY_WORKFLOW,
            },
        }
        pins.validate_continuation_descriptor(retry, pins.C60_ACCEPTANCE_RETRY_WORKFLOW, reusable)
        for value in (
            {key: rule for key, rule in retry.items() if key != "successful_heavy"},
            retry | {"successor": retry["successor"] | {"run_id": pins.C60_ACCEPTANCE_CLOSED_RUN}},
            retry | {"successor": retry["successor"] | {"first_parent": pins.C60_HEAVY_SUCCESS_MAIN}},
            retry | {"successor": retry["successor"] | {"source_workflow_sha256": workflow}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(value, pins.C60_ACCEPTANCE_RETRY_WORKFLOW, reusable)

        renewal = retry | {
            "reason": pins.C60_ACCEPTANCE_RENEWAL_REASON,
            "closed_acceptance_renewal": {"path": "/previous/closed-acceptance-renewal.json",
                                          "sha256": pins.C60_ACCEPTANCE_RENEWAL_PROOF},
            "successor": retry["successor"] | {
                "run_id": pins.C60_ACCEPTANCE_RENEWAL_RUN + 1,
                "first_parent": pins.C60_ACCEPTANCE_RENEWAL_MAIN,
                "source_workflow_sha256": pins.C60_ACCEPTANCE_RENEWAL_WORKFLOW,
            },
        }
        pins.validate_continuation_descriptor(renewal, pins.C60_ACCEPTANCE_RENEWAL_WORKFLOW, reusable)
        for value in (
            {key: rule for key, rule in renewal.items() if key != "closed_acceptance"},
            renewal | {"closed_acceptance_renewal": renewal["closed_acceptance"]},
            renewal | {"successor": renewal["successor"] | {"run_id": pins.C60_ACCEPTANCE_RENEWAL_RUN}},
            renewal | {"successor": renewal["successor"] | {"first_parent": pins.C60_ACCEPTANCE_CLOSED_MAIN}},
            renewal | {"successor": renewal["successor"] | {"source_workflow_sha256": pins.C60_ACCEPTANCE_RETRY_WORKFLOW}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(value, pins.C60_ACCEPTANCE_RENEWAL_WORKFLOW, reusable)

        pre_engine = renewal | {
            "reason": pins.C60_ACCEPTANCE_PRE_ENGINE_REASON,
            "closed_acceptance_pre_engine": {"path": "/previous/closed-acceptance-pre-engine.json",
                                             "sha256": pins.C60_ACCEPTANCE_PRE_ENGINE_PROOF},
            "successor": renewal["successor"] | {
                "run_id": pins.C60_ACCEPTANCE_PRE_ENGINE_RUN + 1,
                "first_parent": pins.C60_ACCEPTANCE_PRE_ENGINE_MAIN,
                "source_workflow_sha256": pins.C60_ACCEPTANCE_PRE_ENGINE_WORKFLOW,
            },
        }
        workflow = pins.C60_ACCEPTANCE_PRE_ENGINE_WORKFLOW
        pins.validate_continuation_descriptor(pre_engine, workflow, reusable)
        for value in (
            {key: rule for key, rule in pre_engine.items() if key != "closed_acceptance_renewal"},
            pre_engine | {"closed_acceptance_pre_engine": renewal["closed_acceptance_renewal"]},
            pre_engine | {"successor": pre_engine["successor"] | {"run_id": pins.C60_ACCEPTANCE_PRE_ENGINE_RUN}},
            pre_engine | {"successor": pre_engine["successor"] | {"first_parent": pins.C60_ACCEPTANCE_RENEWAL_MAIN}},
            pre_engine | {"successor": pre_engine["successor"] | {"run_attempt": 2}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(value, workflow, reusable)

        capture = pre_engine | {
            "reason": pins.C60_ACCEPTANCE_CAPTURE_REASON,
            "closed_acceptance_capture": {"path": "/previous/closed-acceptance-capture.json",
                                          "sha256": pins.C60_ACCEPTANCE_CAPTURE_PROOF},
            "successor": pre_engine["successor"] | {
                "run_id": pins.C60_ACCEPTANCE_CAPTURE_RUN + 1,
                "first_parent": pins.C60_ACCEPTANCE_CAPTURE_MAIN,
                "source_workflow_sha256": pins.C60_ACCEPTANCE_CAPTURE_WORKFLOW,
            },
        }
        workflow = pins.C60_ACCEPTANCE_CAPTURE_WORKFLOW
        pins.validate_continuation_descriptor(capture, workflow, reusable)
        for value in (
            {key: rule for key, rule in capture.items() if key != "closed_acceptance_pre_engine"},
            capture | {"closed_acceptance_capture": pre_engine["closed_acceptance_pre_engine"]},
            capture | {"successor": capture["successor"] | {"run_id": pins.C60_ACCEPTANCE_CAPTURE_RUN}},
            capture | {"successor": capture["successor"] | {"first_parent": pins.C60_ACCEPTANCE_PRE_ENGINE_MAIN}},
            capture | {"successor": capture["successor"] | {"run_attempt": 2}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(value, workflow, reusable)

        unsealed = capture | {
            "reason": pins.C60_UNSEALED_REASON,
            "acceptance_unsealed_intake": {"path": "/previous/acceptance-unsealed-intake.json",
                                          "sha256": pins.C60_ACCEPTANCE_UNSEALED_PROOF},
            "successor": capture["successor"] | {
                "run_id": pins.C60_ACCEPTANCE_UNSEALED_RUN + 1,
                "first_parent": pins.C60_ACCEPTANCE_UNSEALED_MAIN,
                "source_workflow_sha256": pins.C60_ACCEPTANCE_UNSEALED_WORKFLOW,
            },
        }
        workflow = pins.C60_ACCEPTANCE_UNSEALED_WORKFLOW
        pins.validate_continuation_descriptor(unsealed, workflow, reusable)
        pins.validate_continuation_commit(
            {"sha": SUCCESSOR, "parents": [{"sha": pins.C60_ACCEPTANCE_UNSEALED_MAIN}]},
            unsealed, SUCCESSOR, unsealed["successor"]["run_id"], reusable)
        for value in (
            {key: rule for key, rule in unsealed.items() if key != "closed_acceptance_capture"},
            unsealed | {"acceptance_unsealed_intake": unsealed["unsealed_intake"]},
            unsealed | {"successor": unsealed["successor"] | {"run_id": pins.C60_ACCEPTANCE_UNSEALED_RUN}},
            unsealed | {"successor": unsealed["successor"] | {"first_parent": pins.C60_ACCEPTANCE_CAPTURE_MAIN}},
            unsealed | {"successor": unsealed["successor"] | {"run_attempt": 2}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(value, workflow, reusable)

        failed_upload = unsealed | {
            "reason": pins.C60_ACCEPTANCE_UPLOAD_REASON,
            "closed_acceptance_upload": {"path": "/previous/closed-acceptance-upload.json",
                                         "sha256": pins.C60_ACCEPTANCE_UPLOAD_PROOF},
            "successor": unsealed["successor"] | {
                "run_id": pins.C60_ACCEPTANCE_UPLOAD_RUN + 1,
                "first_parent": pins.C60_ACCEPTANCE_UPLOAD_MAIN,
                "source_workflow_sha256": pins.C60_ACCEPTANCE_UPLOAD_WORKFLOW,
            },
        }
        workflow = pins.C60_ACCEPTANCE_UPLOAD_WORKFLOW
        pins.validate_continuation_descriptor(failed_upload, workflow, reusable)
        pins.validate_continuation_commit(
            {"sha": SUCCESSOR, "parents": [{"sha": pins.C60_ACCEPTANCE_UPLOAD_MAIN}]},
            failed_upload, SUCCESSOR, failed_upload["successor"]["run_id"], reusable)
        for value in (
            {key: rule for key, rule in failed_upload.items() if key != "acceptance_unsealed_intake"},
            failed_upload | {"closed_acceptance_upload": unsealed["closed_acceptance_capture"]},
            failed_upload | {"successor": failed_upload["successor"] | {"run_id": pins.C60_ACCEPTANCE_UPLOAD_RUN}},
            failed_upload | {"successor": failed_upload["successor"] | {"first_parent": pins.C60_ACCEPTANCE_UNSEALED_MAIN}},
            failed_upload | {"successor": failed_upload["successor"] | {"run_attempt": 2}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(value, workflow, reusable)

        sealed = failed_upload | {
            "reason": pins.C60_ACCEPTANCE_SEALED_REASON,
            "acceptance_sealed_intake": {"path": "/previous/acceptance-sealed-intake.json",
                                         "sha256": pins.C60_ACCEPTANCE_SEALED_PROOF},
            "successor": failed_upload["successor"] | {
                "run_id": pins.C60_ACCEPTANCE_SEALED_RUN + 1,
                "first_parent": pins.C60_ACCEPTANCE_SEALED_MAIN,
                "source_workflow_sha256": pins.C60_ACCEPTANCE_SEALED_WORKFLOW,
            },
        }
        workflow = pins.C60_ACCEPTANCE_SEALED_WORKFLOW
        pins.validate_continuation_descriptor(sealed, workflow, reusable)
        pins.validate_continuation_commit(
            {"sha": SUCCESSOR, "parents": [{"sha": pins.C60_ACCEPTANCE_SEALED_MAIN}]},
            sealed, SUCCESSOR, sealed["successor"]["run_id"], reusable)
        for value in (
            {key: rule for key, rule in sealed.items() if key != "closed_acceptance_upload"},
            sealed | {"acceptance_sealed_intake": sealed["acceptance_unsealed_intake"]},
            sealed | {"successor": sealed["successor"] | {"run_id": pins.C60_ACCEPTANCE_SEALED_RUN}},
            sealed | {"successor": sealed["successor"] | {"first_parent": pins.C60_ACCEPTANCE_UPLOAD_MAIN}},
            sealed | {"successor": sealed["successor"] | {"run_attempt": 2}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(value, workflow, reusable)

        observer_failed = sealed | {
            "reason": pins.C60_ACCEPTANCE_FINAL_OBSERVER_REASON,
            "closed_acceptance_observer": {"path": "/previous/closed-acceptance-observer.json",
                                           "sha256": pins.C60_ACCEPTANCE_FINAL_OBSERVER_PROOF},
            "successor": sealed["successor"] | {
                "run_id": pins.C60_ACCEPTANCE_FINAL_OBSERVER_RUN + 1,
                "first_parent": pins.C60_ACCEPTANCE_FINAL_OBSERVER_MAIN,
                "source_workflow_sha256": pins.C60_ACCEPTANCE_FINAL_OBSERVER_WORKFLOW,
            },
        }
        workflow = pins.C60_ACCEPTANCE_FINAL_OBSERVER_WORKFLOW
        pins.validate_continuation_descriptor(observer_failed, workflow, reusable)
        pins.validate_continuation_commit(
            {"sha": SUCCESSOR, "parents": [{"sha": pins.C60_ACCEPTANCE_FINAL_OBSERVER_MAIN}]},
            observer_failed, SUCCESSOR, observer_failed["successor"]["run_id"], reusable)
        for value in (
            {key: rule for key, rule in observer_failed.items() if key != "acceptance_sealed_intake"},
            observer_failed | {"closed_acceptance_observer": sealed["closed_acceptance_upload"]},
            observer_failed | {"successor": observer_failed["successor"] | {
                "run_id": pins.C60_ACCEPTANCE_FINAL_OBSERVER_RUN}},
            observer_failed | {"successor": observer_failed["successor"] | {
                "first_parent": pins.C60_ACCEPTANCE_SEALED_MAIN}},
            observer_failed | {"successor": observer_failed["successor"] | {"run_attempt": 2}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(value, workflow, reusable)

        operating_workflow, operating_reusable = "a" * 64, "b" * 40
        fresh = observer_failed["successor"] | {
            "run_id": pins.C60_ACCEPTANCE_SUCCESS_RUN + 1,
            "first_parent": pins.C60_ACCEPTANCE_SUCCESS_MAIN,
            "source_workflow_sha256": operating_workflow,
            "reusable_sha": operating_reusable,
        }
        operating = observer_failed | {
            "reason": pins.C60_ACCEPTANCE_SUCCESS_REASON,
            "successful_acceptance": {"path": "/previous/successful-acceptance.json",
                                      "sha256": pins.C60_ACCEPTANCE_SUCCESS_PROOF},
            "successor": fresh,
        }
        with (
            mock.patch.object(pins, "C60_OPERATING_SUCCESSOR_WORKFLOW", None),
            mock.patch.object(pins, "C60_OPERATING_SUCCESSOR_REUSABLE", None),
            self.assertRaisesRegex(Denied, "continuation-c60-operating-successor-unpublished"),
        ):
            pins.validate_continuation_descriptor(operating, operating_workflow, operating_reusable)
        with (
            mock.patch.object(pins, "C60_OPERATING_SUCCESSOR_WORKFLOW", operating_workflow),
            mock.patch.object(pins, "C60_OPERATING_SUCCESSOR_REUSABLE", operating_reusable),
        ):
            pins.validate_continuation_descriptor(operating, operating_workflow, operating_reusable)
            commit = {"sha": SUCCESSOR, "parents": [{"sha": pins.C60_ACCEPTANCE_SUCCESS_MAIN}]}
            pins.validate_continuation_commit(commit, operating, SUCCESSOR, fresh["run_id"], operating_reusable)
            pins.validate_continuation_descriptor(observer_failed, workflow, reusable)
            for value in (
                {key: rule for key, rule in operating.items() if key != "closed_acceptance_observer"},
                operating | {"successful_acceptance": operating["closed_acceptance_observer"]},
                operating | {"successor": fresh | {"reusable_sha": reusable}},
                operating | {"successor": fresh | {"source_workflow_sha256": workflow}},
                operating | {"successor": fresh | {"run_id": pins.C60_ACCEPTANCE_SUCCESS_RUN}},
                operating | {"successor": fresh | {"source_sha": pins.C60_ACCEPTANCE_SUCCESS_MAIN}},
                operating | {"successor": fresh | {"first_parent": pins.C60_ACCEPTANCE_FINAL_OBSERVER_MAIN}},
                operating | {"successor": fresh | {"run_attempt": 2}},
            ):
                with self.assertRaises(Denied):
                    pins.validate_continuation_descriptor(value, operating_workflow, operating_reusable)
            with self.assertRaisesRegex(Denied, "continuation-first-parent"):
                pins.validate_continuation_commit(
                    commit | {"parents": [{"sha": pins.C60_ACCEPTANCE_FINAL_OBSERVER_MAIN}]},
                    operating, SUCCESSOR, fresh["run_id"], operating_reusable)

            recovery_workflow, recovery_reusable = "c" * 64, "d" * 40
            recovery = fresh | {
                "run_id": pins.C60_OPERATING_SKIPPED_RUN + 1,
                "first_parent": pins.C60_OPERATING_SKIPPED_MAIN,
                "source_workflow_sha256": recovery_workflow,
                "reusable_sha": recovery_reusable,
            }
            skipped = operating | {
                "reason": pins.C60_OPERATING_SKIPPED_REASON,
                "operating_skipped": {"path": "/previous/operating-skipped.json",
                                      "sha256": pins.C60_OPERATING_SKIPPED_PROOF},
                "successor": recovery,
            }
            with (
                mock.patch.object(pins, "C60_OPERATING_RECOVERY_WORKFLOW", recovery_workflow),
                mock.patch.object(pins, "C60_OPERATING_RECOVERY_REUSABLE", recovery_reusable),
            ):
                pins.validate_continuation_descriptor(operating, operating_workflow, operating_reusable)
                pins.validate_continuation_descriptor(skipped, recovery_workflow, recovery_reusable)
                recovery_commit = commit | {"parents": [{"sha": pins.C60_OPERATING_SKIPPED_MAIN}]}
                pins.validate_continuation_commit(recovery_commit, skipped, SUCCESSOR, recovery["run_id"],
                                                  recovery_reusable)
                for value in (
                    {key: rule for key, rule in skipped.items() if key != "successful_acceptance"},
                    skipped | {"operating_skipped": operating["successful_acceptance"]},
                    skipped | {"successor": fresh},
                    skipped | {"successor": recovery | {"run_id": pins.C60_OPERATING_SKIPPED_RUN}},
                    skipped | {"successor": recovery | {"source_sha": pins.C60_OPERATING_SKIPPED_MAIN}},
                    skipped | {"successor": recovery | {"run_attempt": 2}},
                ):
                    with self.assertRaises(Denied):
                        pins.validate_continuation_descriptor(value, recovery_workflow, recovery_reusable)

                budget_workflow, budget_reusable = "e" * 64, "f" * 40
                budget_successor = recovery | {
                    "run_id": pins.C60_OPERATING_PRELEASE_RUN + 1,
                    "first_parent": pins.C60_OPERATING_PRELEASE_MAIN,
                    "source_workflow_sha256": budget_workflow,
                    "reusable_sha": budget_reusable,
                }
                budget = skipped | {
                    "reason": pins.C60_OPERATING_PRELEASE_REASON,
                    "operating_prelease": {"path": "/previous/operating-prelease.json",
                                           "sha256": pins.C60_OPERATING_PRELEASE_PROOF},
                    "successor": budget_successor,
                }
                with (mock.patch.object(pins, "C60_OPERATING_BUDGET_WORKFLOW", budget_workflow),
                      mock.patch.object(pins, "C60_OPERATING_BUDGET_REUSABLE", budget_reusable)):
                    pins.validate_continuation_descriptor(skipped, recovery_workflow, recovery_reusable)
                    pins.validate_continuation_descriptor(budget, budget_workflow, budget_reusable)
                    for invalid in (
                        {key: item for key, item in budget.items() if key != "operating_skipped"},
                        budget | {"successor": budget_successor | {"first_parent": pins.C60_OPERATING_SKIPPED_MAIN}},
                        budget | {"successor": budget_successor | {"run_id": pins.C60_OPERATING_PRELEASE_RUN}},
                    ):
                        with self.assertRaises(Denied):
                            pins.validate_continuation_descriptor(invalid, budget_workflow, budget_reusable)
                with self.assertRaisesRegex(Denied, "continuation-first-parent"):
                    pins.validate_continuation_commit(commit, skipped, SUCCESSOR, recovery["run_id"],
                                                      recovery_reusable)

    def test_acceptance_upload_proof_binds_the_original_graph_and_private_archive(self):
        pins = operating_cells
        path = Path(__file__).with_name("fixtures") / "g06-c60-closed-acceptance-upload.json"
        proof = json.loads(path.read_bytes())
        self.assertIs(pins.validate_c60_closed_vm(proof, after_upload_delivery=True), proof)
        with self.assertRaises(Denied):
            pins.validate_c60_closed_vm(proof, after_capture_delivery=True)
        with self.assertRaises(Denied):
            pins.validate_c60_closed_vm(
                proof | {"previous_acceptance_unsealed_intake_sha256": "0" * 64}, after_upload_delivery=True)
        self._assert_acceptance_native_graph(proof, pins.C60_ACCEPTANCE_UPLOAD_CHECKS,
            pins.c60_acceptance_upload_native_projection, run_factory._continuation_c60_acceptance_upload_native)

    def test_acceptance_renewal_proof_preserves_its_closed_predecessor_and_original_graph(self):
        pins = operating_cells
        path = Path(__file__).with_name("fixtures") / "g06-c60-closed-acceptance-renewal.json"
        proof = json.loads(path.read_bytes())
        self.assertIs(pins.validate_c60_closed_vm(proof, after_closed_acceptance=True), proof)
        with self.assertRaises(Denied):
            pins.validate_c60_closed_vm(proof, after_heavy_success=True)
        with self.assertRaises(Denied):
            pins.validate_c60_closed_vm(proof | {"previous_closed_acceptance_sha256": "0" * 64},
                                        after_closed_acceptance=True)
        self._assert_acceptance_native_graph(proof, pins.C60_ACCEPTANCE_RENEWAL_CHECKS,
            pins.c60_acceptance_renewal_native_projection, run_factory._continuation_c60_acceptance_renewal_native)

    def test_acceptance_pre_engine_rejects_malformed_or_original_volume_scope(self):
        admin = mock.Mock(spec=incus_admin.RootIncusAdmin)
        for volumes in ([], [{"project": "another-project"}]):
            with self.subTest(volumes=volumes):
                admin.pool_volumes.return_value = volumes
                run_factory._require_pre_engine_volume_absence(admin, "original-project")
        for entry in ({}, {"project": None}, {"project": 3}, {"project": "original-project"}):
            with self.subTest(entry=entry):
                admin.pool_volumes.return_value = [{"project": "another-project"}, entry]
                with self.assertRaisesRegex(Denied, "continuation-c60-acceptance-pre-engine-volumes"):
                    run_factory._require_pre_engine_volume_absence(admin, "original-project")

    def test_acceptance_pre_engine_proof_binds_the_original_graph_and_private_archive(self):
        pins = operating_cells
        path = Path(__file__).with_name("fixtures") / "g06-c60-closed-acceptance-pre-engine.json"
        proof = json.loads(path.read_bytes())
        self.assertIs(pins.validate_c60_closed_acceptance_pre_engine(proof), proof)
        with self.assertRaises(Denied):
            pins.validate_c60_closed_vm(proof, after_closed_acceptance=True)
        with self.assertRaises(Denied):
            pins.validate_c60_closed_acceptance_pre_engine(
                proof | {"private_archive": proof["private_archive"] | {"sha256": "0" * 64}})
        self._assert_acceptance_native_graph(proof, pins.C60_ACCEPTANCE_PRE_ENGINE_CHECKS,
            pins.c60_acceptance_pre_engine_native_projection, run_factory._continuation_c60_acceptance_pre_engine_native)

    def test_acceptance_capture_proof_binds_the_original_graph_and_private_archive(self):
        pins = operating_cells
        path = Path(__file__).with_name("fixtures") / "g06-c60-closed-acceptance-capture-delivery.json"
        proof = json.loads(path.read_bytes())
        self.assertIs(pins.validate_c60_closed_vm(proof, after_capture_delivery=True), proof)
        with self.assertRaises(Denied):
            pins.validate_c60_closed_vm(proof, after_closed_acceptance=True)
        with self.assertRaises(Denied):
            pins.validate_c60_closed_vm(proof | {"previous_closed_acceptance_pre_engine_sha256": "0" * 64},
                                        after_capture_delivery=True)
        self._assert_acceptance_native_graph(proof, pins.C60_ACCEPTANCE_CAPTURE_CHECKS,
            pins.c60_acceptance_capture_native_projection, run_factory._continuation_c60_acceptance_capture_native)

    def test_acceptance_unsealed_intake_proof_binds_the_native_pair_and_exact_prefix(self):
        pins = operating_cells
        path = Path(__file__).with_name("fixtures") / "g06-c60-acceptance-unsealed-intake.json"
        proof = json.loads(path.read_bytes())
        self.assertIs(pins.validate_c60_acceptance_unsealed_intake(proof), proof)
        for changed in (
            {"previous_closed_acceptance_capture_sha256": pins.C60_ACCEPTANCE_PRE_ENGINE_PROOF},
            {"intake_prefix": proof["intake_prefix"] | {"inode": proof["intake_prefix"]["inode"] + 1}},
            {"previous_bank": proof["previous_bank"] | {"state_file_sha256": "0" * 64}},
        ):
            with self.assertRaises(Denied):
                pins.validate_c60_acceptance_unsealed_intake(proof | changed)
        self._assert_acceptance_native_graph(proof, pins.C60_ACCEPTANCE_UNSEALED_CHECKS,
            pins.c60_acceptance_unsealed_native_projection, run_factory._continuation_c60_acceptance_unsealed_native)

    def test_acceptance_sealed_intake_proof_binds_both_red_checks_and_only_the_intake(self):
        pins = operating_cells
        fixtures = Path(__file__).with_name("fixtures")
        proof = json.loads((fixtures / "g06-c60-acceptance-sealed-intake.json").read_bytes())
        previous = json.loads((fixtures / "g06-c60-closed-acceptance-upload.json").read_bytes())
        self.assertIs(pins.validate_c60_acceptance_sealed_intake(proof), proof)
        sealed = proof["sealed_intake"]
        catalogues = previous["catalogues"]
        self.assertEqual(proof["catalogues"], catalogues | {
            "native_intake_catalogue": catalogues["native_intake_catalogue"] | {
                sealed["name"]: sealed["inventory_sha256"],
            },
        })
        for changed in (
            {"previous_closed_acceptance_upload_sha256": pins.C60_ACCEPTANCE_CAPTURE_PROOF},
            {"sealed_intake": sealed | {"seal_sha256": "0" * 64}},
            {"previous_bank": proof["previous_bank"] | {"state_file_sha256": "0" * 64}},
            {"catalogues": catalogues},
        ):
            with self.assertRaises(Denied):
                pins.validate_c60_acceptance_sealed_intake(proof | changed)
        self._assert_acceptance_native_graph(proof, pins.C60_ACCEPTANCE_SEALED_CHECKS,
            pins.c60_acceptance_sealed_native_projection, run_factory._continuation_c60_acceptance_sealed_native)

    def test_closed_acceptance_keeps_successful_execution_and_failed_final_original(self):
        pins = operating_cells
        fixtures = Path(__file__).with_name("fixtures")
        proof = json.loads((fixtures / "g06-c60-acceptance-final-observer.json").read_bytes())
        previous = json.loads((fixtures / "g06-c60-acceptance-sealed-intake.json").read_bytes())
        self.assertIs(pins.validate_c60_acceptance_final_observer(proof), proof)
        execution, final = pins.C60_ACCEPTANCE_FINAL_OBSERVER_CHECKS
        jobs = {row["id"]: row for row in proof["native"]["jobs"]}
        self.assertEqual((jobs[execution]["conclusion"], jobs[final]["conclusion"]), ("success", "failure"))
        self.assertNotIn("final_receipt", proof)
        entries = proof["retirement"]["entries"]
        for catalogue, name in (("native_intake_catalogue", "intake"),
                                ("native_run_configuration_catalogue", "configuration")):
            entry = entries[name]
            self.assertNotIn(entry["name"], previous["catalogues"][catalogue])
            self.assertEqual(proof["catalogues"][catalogue], previous["catalogues"][catalogue] | {
                entry["name"]: entry["inventory_sha256"],
            })
        for changed in (
            {"uploaded_artifact": proof["uploaded_artifact"] | {"id": 1}},
            {"instance_uuid": "00000000-0000-0000-0000-000000000000"},
            {"retirement": proof["retirement"] | {"closed_record_sha256": "0" * 64}},
            {"previous_acceptance_sealed_intake_sha256": pins.C60_ACCEPTANCE_UPLOAD_PROOF},
        ):
            with self.assertRaises(Denied):
                pins.validate_c60_acceptance_final_observer(proof | changed)
        self._assert_acceptance_native_graph(
            proof, pins.C60_ACCEPTANCE_FINAL_OBSERVER_CHECKS, pins.c60_acceptance_final_observer_native_projection,
            run_factory._continuation_c60_acceptance_final_observer_native)

    def test_signed_acceptance_proof_binds_native_graph_and_appends_exactly_two_seals(self):
        pins = operating_cells
        fixtures = Path(__file__).with_name("fixtures")
        proof_raw = (fixtures / "g06-c60-successful-acceptance.json").read_bytes()
        proof = json.loads(proof_raw)
        self.assertEqual(proof_raw, ledger.canonical(proof))
        self.assertIs(pins.validate_c60_successful_acceptance(proof), proof)
        final = proof["final_receipt"]
        receipt = final["receipt"]
        signed_context.verify_final_receipt(final, receipt, bytes.fromhex(receipt["signer_public_key_hex"]))
        self.assertEqual((receipt["profile"], receipt["scenario"], receipt["target"]),
                         ("application_acceptance", "keycloak-application-acceptance", "ubuntu-24.04"))
        self.assertEqual(receipt["artifact"]["id"], 16887902427)
        self._assert_acceptance_native_graph(
            proof, pins.C60_ACCEPTANCE_SUCCESS_CHECKS, pins.c60_successful_acceptance_native_projection,
            run_factory._continuation_c60_successful_acceptance_native)

        older = json.loads((fixtures / "g06-c60-acceptance-final-observer.json").read_bytes())
        self.assertEqual(ledger.digest(older), proof["previous_closed_acceptance_observer_sha256"])
        for catalogue, name in (("native_intake_catalogue", "intake"),
                                ("native_run_configuration_catalogue", "configuration")):
            entry = proof["retirement"]["entries"][name]
            self.assertNotIn(entry["name"], older["catalogues"][catalogue])
            self.assertEqual(proof["catalogues"][catalogue], older["catalogues"][catalogue] | {
                entry["name"]: entry["inventory_sha256"],
            })
        for changed in (
            {"previous_closed_acceptance_observer_sha256": pins.C60_ACCEPTANCE_SEALED_PROOF},
            {"catalogues": older["catalogues"]},
            {"final_receipt": final | {"receipt": receipt | {"profile": "heavy"}}},
            {"retirement": proof["retirement"] | {"closed_record_sha256": "0" * 64}},
        ):
            with self.assertRaisesRegex(Denied, "continuation-c60-successful-acceptance-evidence"):
                pins.validate_c60_successful_acceptance(proof | changed)

        reference = {"sha256": pins.C60_ACCEPTANCE_SUCCESS_PROOF, "path": "/previous/successful-acceptance.json"}
        stamp = (1, 2, 3)
        with mock.patch.object(run_factory.installation, "_file", return_value=(
            SimpleNamespace(sha256=reference["sha256"]), proof_raw, stamp,
        )) as read:
            self.assertEqual(run_factory._c60_closed_vm_receipt(
                {"successful_acceptance": reference}, "successful_acceptance"), (proof, stamp))
        read.assert_called_once_with(reference["path"], run_factory.MAX_POLICY, private=True, keep=True)

    def test_skipped_operating_original_preserves_its_empty_bank_and_native_checks(self):
        pins = operating_cells
        path = Path(__file__).with_name("fixtures") / "g06-c60-operating-skipped.json"
        raw = path.read_bytes()
        proof = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(proof))
        self.assertIs(pins.validate_c60_operating_skipped(proof), proof)
        self._assert_acceptance_native_graph(
            proof, pins.C60_OPERATING_SKIPPED_CHECKS, pins.c60_operating_skipped_native_projection,
            run_factory._continuation_c60_operating_skipped_native, reusable=pins.C60_OPERATING_SUCCESSOR_REUSABLE,
        )
        reference = {"path": "/previous/operating-skipped.json", "sha256": pins.C60_OPERATING_SKIPPED_PROOF}
        stamp = (1, 2, 3)
        with mock.patch.object(run_factory.installation, "_file", return_value=(
            SimpleNamespace(sha256=reference["sha256"]), raw, stamp,
        )):
            self.assertEqual(run_factory._c60_operating_skipped_receipt({"operating_skipped": reference}), (proof, stamp))
        for change in (
            {"previous_successful_acceptance_sha256": "0" * 64},
            {"previous_bank": proof["previous_bank"] | {"state_file_sha256": "0" * 64}},
            {"native": proof["native"] | {"jobs": proof["native"]["jobs"][:-1]}},
        ):
            with self.assertRaisesRegex(Denied, "continuation-c60-operating-skipped-evidence"):
                pins.validate_c60_operating_skipped(proof | change)

    def _assert_acceptance_native_graph(self, proof, check_ids, projection, fetch, *, reusable=None, check_drift=False):
        graph = proof["native"]
        if reusable is None:
            reusable = operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        run = graph["run"] | {
            "repository": {"id": 1103407173, "full_name": "ltn-it/ansible-collection-supplementary",
                           "private": False, "owner": {"id": 54334171}},
            "referenced_workflows": [{"path": "ltn-it/modulix-validation/.github/workflows/"
                                      "collection-quality-profile-isolated.yml@" + reusable, "sha": reusable}],
        }
        inventory = {"total_count": len(graph["jobs"]), "jobs": graph["jobs"]}
        jobs = {row["id"]: row for row in graph["jobs"]}
        checks = [jobs[job_id] | {"app": {"id": 15368, "slug": "github-actions"}}
                  for job_id in check_ids]
        self.assertEqual(projection(run, inventory, checks), graph)
        if check_drift:
            changed_result = "failure" if jobs[check_ids[1]]["conclusion"] == "success" else "success"
            for change in ({"conclusion": changed_result}, {"runner_id": 79}):
                altered = [row | change if row["id"] == check_ids[1] else row for row in inventory["jobs"]]
                with self.assertRaises(Denied):
                    projection(run, inventory | {"jobs": altered}, [row | change if row["id"] == check_ids[1]
                                                                   else row for row in checks])
            with self.assertRaises(Denied):
                projection(run, {"jobs": graph["jobs"][:-1], "total_count": len(graph["jobs"]) - 1}, checks)
        prefix = f"/actions/runs/{run['id']}"
        get = mock.Mock(side_effect=[run, inventory, *checks, inventory])
        self.assertEqual(fetch(get), graph)
        self.assertEqual(get.call_args_list, [
            mock.call(prefix), mock.call(prefix + "/attempts/1/jobs?per_page=100&page=1"),
            *(mock.call(f"/check-runs/{job}") for job in check_ids),
            mock.call(prefix + "/attempts/1/jobs?per_page=100&page=1"),
        ])

    def test_operating_observer_uses_original_terminal_graph(self):
        pins = operating_cells
        raw = (Path(__file__).with_name("fixtures") / "g06-c60-operating-observer-native.json").read_bytes()
        graph = json.loads(raw)
        self.assertEqual(ledger.digest(graph), pins.C60_OPERATING_OBSERVER_GRAPH)
        self.assertEqual(graph["run"]["id"], 50489308097)
        self._assert_acceptance_native_graph(
            {"native": graph}, pins.C60_OPERATING_OBSERVER_CHECKS, pins.c60_operating_observer_native_projection,
            run_factory._continuation_c60_operating_observer_native, reusable=pins.C60_OPERATING_CLOSED_SUCCESSOR_REUSABLE,
            check_drift=True,
        )

    def test_operating_budget_followup_preserves_failed_checks_and_unsealed_configuration(self):
        pins = operating_cells
        path = Path(__file__).with_name("fixtures") / "g06-c60-operating-prelease-budget.json"
        raw = path.read_bytes()
        proof = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(proof))
        self.assertIs(pins.validate_c60_operating_prelease(proof), proof)
        self._assert_acceptance_native_graph(
            proof, pins.C60_OPERATING_PRELEASE_CHECKS, pins.c60_operating_prelease_native_projection,
            run_factory._continuation_c60_operating_prelease_native, reusable=pins.C60_OPERATING_RECOVERY_REUSABLE,
        )
        budget = proof["configuration_budget"]
        created = budget["created_at"]
        self.assertLess(budget["deadline"] - created, budget["required_engine_seconds"])
        self.assertEqual(min(created + 900, budget["job_started_at"] + pins.OPERATING_JOB_TIMEOUT_SECONDS) - created, 900)
        reference = {"path": "/previous/operating-prelease.json", "sha256": pins.C60_OPERATING_PRELEASE_PROOF}
        stamp = (1, 2, 3)
        with mock.patch.object(run_factory.installation, "_file", return_value=(
            SimpleNamespace(sha256=reference["sha256"]), raw, stamp,
        )):
            self.assertEqual(run_factory._c60_operating_prelease_receipt({"operating_prelease": reference}), (proof, stamp))
        entries = deepcopy(proof["entries"])
        entries["configuration"]["members"].append("sealed-inventory.json")
        with self.assertRaisesRegex(Denied, "continuation-c60-operating-prelease-evidence"):
            pins.validate_c60_operating_prelease(proof | {"entries": entries})

    def test_preseal_successor_requires_the_complete_terminal_graph_and_prefix(self):
        pins = operating_cells
        raw = (Path(__file__).with_name("fixtures") / "g06-c60-operating-preseal.json").read_bytes()
        proof = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(proof))
        self.assertIs(pins.validate_c60_operating_preseal(proof), proof)
        self._assert_acceptance_native_graph(
            proof, pins.C60_OPERATING_PRESEAL_CHECKS,
            pins.c60_operating_preseal_native_projection,
            run_factory._continuation_c60_operating_preseal_native,
            reusable=pins.C60_OPERATING_OBSERVER_SUCCESSOR_REUSABLE, check_drift=True,
        )
        reference = {"path": "/previous/operating-preseal.json", "sha256": pins.C60_OPERATING_PRESEAL_PROOF}
        stamp = (1, 2, 3)
        with mock.patch.object(run_factory.installation, "_file", return_value=(
                SimpleNamespace(sha256=reference["sha256"]), raw, stamp)):
            self.assertEqual(run_factory._c60_unsealed_intake_receipt(
                {"operating_preseal": reference}, "operating_preseal"), (proof, stamp))
        for change in (
            {"previous_operating_observer_sha256": pins.C60_OPERATING_CLOSED_PROOF},
            {"intake_prefix": {}},
            {"previous_bank": {}},
            {"native": {}},
        ):
            with self.assertRaises(Denied):
                pins.validate_c60_operating_preseal(proof | change)

    def test_stopped_successor_binds_the_original_failed_job_and_successful_observer(self):
        pins = operating_cells
        raw = (Path(__file__).with_name("fixtures") / "g06-c60-operating-stop.json").read_bytes()
        proof = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(proof))
        self.assertIs(pins.validate_c60_operating_stop(proof), proof)
        self._assert_acceptance_native_graph(
            proof, pins.C60_OPERATING_STOP_CHECKS,
            pins.c60_operating_stop_native_projection,
            run_factory._continuation_c60_operating_stop_native,
            reusable=pins.C60_OPERATING_PRESEAL_SUCCESSOR_REUSABLE, check_drift=True,
        )
        reference = {"path": "/previous/operating-stop.json", "sha256": pins.C60_OPERATING_STOP_PROOF}
        stamp = (1, 2, 3)
        with mock.patch.object(run_factory.installation, "_file", return_value=(
                SimpleNamespace(sha256=reference["sha256"]), raw, stamp)):
            self.assertEqual(run_factory._c60_closed_vm_receipt(
                {"closed_operating_stop": reference}, "closed_operating_stop"), (proof, stamp))
        for change in (
            {"previous_operating_preseal_sha256": pins.C60_OPERATING_CLOSED_PROOF},
            {"retirement": {}},
            {"private_archive": {}},
            {"catalogues": {}},
            {"native": {}},
        ):
            with self.assertRaises(Denied):
                pins.validate_c60_operating_stop(proof | change)

    def test_broker_timeout_preserves_failed_execution_and_observer(self):
        pins = operating_cells
        files = Path(__file__).with_name("fixtures")
        raw = (files / "g06-c60-broker-cancel-timeout.json").read_bytes()
        proof = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(proof))
        self.assertIs(pins.validate_c60_broker_timeout(proof), proof)
        self.assertEqual(proof["retirement"]["original_bootstrap"]["sha256"], pins.C60_BROKER_TIMEOUT_BOOTSTRAP)
        previous = json.loads((files / "g06-c60-operating-result.json").read_bytes())
        self.assertEqual(proof["previous_operating_result_sha256"], ledger.digest(previous))
        for kind, role in (("native_intake_catalogue", "intake"), ("native_run_configuration_catalogue", "configuration")):
            entry = proof["retirement"]["entries"][role]
            self.assertNotIn(entry["name"], previous["catalogues"][kind])
            self.assertEqual(proof["catalogues"][kind], previous["catalogues"][kind] | {
                entry["name"]: entry["inventory_sha256"]})
        self.assertEqual(proof["native"], json.loads((files / "g06-broker-cancel-timeout-native.json").read_bytes()))
        self._assert_acceptance_native_graph(
            proof, pins.C60_BROKER_TIMEOUT_CHECKS,
            pins.c60_broker_timeout_native_projection, run_factory._continuation_c60_broker_timeout_native,
            reusable=pins.C60_OPERATING_RESULT_SUCCESSOR_REUSABLE, check_drift=True,
        )
        with self.assertRaises(Denied):
            pins.validate_c60_broker_timeout(proof | {"private_archive": previous["private_archive"]})

    def test_completed_broker_and_closed_expiry_share_only_the_original_intake(self):
        pins = operating_cells
        files = Path(__file__).with_name("fixtures")
        raw = (files / "g06-c60-closed-broker-and-expiry.json").read_bytes()
        proof = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(proof))
        self.assertIs(pins.validate_c60_broker_and_expiry(proof), proof)
        previous = json.loads((files / "g06-c60-broker-cancel-timeout.json").read_bytes())
        self.assertEqual(proof["previous_broker_timeout_sha256"], ledger.digest(previous))
        origin = proof["origin"]
        broker, expiry = (origin["entries"][case] for case in ("broker-cancel", "expiry-controller-loss"))
        self.assertEqual(broker["intake"], expiry["intake"])
        self.assertNotEqual(broker["configuration"], expiry["configuration"])
        intake = broker["intake"]
        self.assertEqual(origin["catalogues"]["native_intake_catalogue"],
                         previous["catalogues"]["native_intake_catalogue"] | {intake["name"]: intake["inventory_sha256"]})
        self.assertEqual(origin["catalogues"]["native_run_configuration_catalogue"],
                         previous["catalogues"]["native_run_configuration_catalogue"] | {
                             case["configuration"]["name"]: case["configuration"]["inventory_sha256"]
                             for case in (broker, expiry)})
        self._assert_acceptance_native_graph(
            proof, pins.C60_BROKER_AND_EXPIRY_CHECKS,
            pins.c60_broker_and_expiry_native_projection, run_factory._continuation_c60_broker_and_expiry_native,
            reusable=pins.C60_BROKER_TIMEOUT_SUCCESSOR_REUSABLE, check_drift=True,
        )
        with self.assertRaises(Denied):
            pins.validate_c60_broker_and_expiry(proof | {"origin": origin | {"cases": {"broker-cancel": {}}}})

    def test_completed_broker_and_expiry_revalidates_both_closed_leases(self):
        from incus_lease_issuer import finalization

        pins = operating_cells
        proof = json.loads((Path(__file__).with_name("fixtures") / "g06-c60-closed-broker-and-expiry.json").read_bytes())
        origin = proof["origin"]
        bank, ref = origin["original_bank"], origin["original_bootstrap"]
        broker_case, expiry_case = "broker-cancel", "expiry-controller-loss"
        broker, expiry = (origin["cases"][case] for case in (broker_case, expiry_case))
        broker_job, _, expiry_job, _, _ = pins.C60_BROKER_AND_EXPIRY_CHECKS
        run, source = pins.C60_BROKER_AND_EXPIRY_RUN, pins.C60_BROKER_AND_EXPIRY_MAIN
        reusable = pins.C60_BROKER_TIMEOUT_SUCCESSOR_REUSABLE
        previous = {"schema": 57}
        descriptor = previous | {"successor": {"run_id": run, "source_sha": source, "reusable_sha": reusable}}
        origin["previous_descriptor_sha256"] = ledger.digest(descriptor)
        old = SimpleNamespace(sha256=ref["sha256"], file_stamp=(ref["device"], ref["inode"]),
                              value={"ledger_path": bank["path"]})
        baseline = {"baseline_sha256": "d" * 64, "policy_sha256": "e" * 64, "nft_table_handle": 111}
        deadline = 100
        records, owners, ifindexes = {}, {}, {}
        cases = ((broker_case, broker, broker_job, 21, "success"), (expiry_case, expiry, expiry_job, 22, "failure"))
        for case, pinned, job, ifindex, conclusion in cases:
            lease = pinned["lease"]
            target = "fence:" + lease
            auth = {"token_id_sha256": "c" * 64}
            operations = ("fence-create", "fence-renew", "fence-disable", "fence-remove")
            effects = {name: {"operation": name, "target": target, "state": "verified", "at": time}
                       for time, name in enumerate(operations)}
            effects["fence-create"].update(host_api=baseline, fence={"host_ifindex": ifindex})
            effects["fence-renew"].update(target=target + ":" + auth["token_id_sha256"], host_api_authorization={
                "baseline_sha256": baseline["baseline_sha256"], "host_ifindex": ifindex, "issued_boot_ns": 1,
                "allow_expires_at": deadline, "authorization_sha256": ledger.digest(auth)})
            effects["fence-disable"]["host_api_withdrawal"] = {"baseline_sha256": baseline["baseline_sha256"]}
            record = {"state": "closed", "native_terminal": {"run_id": run, "job_id": job, "check_run_id": job,
                          "source_sha": source, "controller_sha": reusable, "run_attempt": 1, "conclusion": conclusion},
                      "effects": effects, "authorizations": [auth], "policy_sha256": "f" * 64,
                      "identity": {"run_id": run, "caller_sha": source, "reusable_sha": reusable}}
            if case == expiry_case:
                record["partial_preparation_custody"] = {"pre_vm_retirement": {"archive_sha256": expiry["archive_sha256"]}}
            else:
                record.update(owned_instance={"uuid": "broker-instance"}, custody={"instance_uuid": "broker-instance"},
                              cancel_reason="cancelled")
            pinned["record_sha256"] = ledger.digest(record)
            records[lease], ifindexes[case] = record, ifindex
            owners[case] = SimpleNamespace(case=case, incus={"project": case, "network": "bridge", "pool": "pool"},
                creator_targets={"certificate-create": "certificate:original"}, engine_descriptor_bytes=ledger.canonical({
                    "engine": {"storage_root": "/broker/storage", "runroot": "/broker/run"},
                    "context_path": "/broker/context", "output_path": "/broker/output"}))

        old_store, new_store = mock.Mock(), mock.Mock()
        old_store.path = Path(bank["path"])
        old_store.lease_ids.return_value = tuple(records)
        old_store.read.side_effect = records.__getitem__
        old_store.read_policy.return_value = {"retention_seconds": 0, ledger.G06_NO_WAIT_MARKER: True}
        new_store.lease_ids.return_value = new_store.host_api_claimants.return_value = ()
        config, registry, admin, cleanup = mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock()
        registry.select.return_value.ledger_path = bank["path"]
        admin.pool_volumes.return_value = []
        state = SimpleNamespace(sha256=bank["state_file_sha256"])
        state_stamp = (bank["state_file_device"], bank["state_file_inode"])
        archive = Path("/broker/private/archive")
        manifest = {"lease_id": broker["lease"], "kind": "custody-failure"}
        successor = _descriptor()["successor"]
        new_bank = "/new/ledger"

        def retired(boot, entries, caller, controller, run_id, job, *, revalidating, intake_job_id):
            self.assertEqual((boot, caller, controller, run_id, revalidating, intake_job_id),
                             (old, source, reusable, run, True, broker_job))
            case = {broker_job: broker_case, expiry_job: expiry_case}[job]
            self.assertEqual(entries, origin["entries"][case])
            return entries, config, {"invocation": {"selector": pins.selector(case)}}

        with ExitStack() as stack:
            for patch in (
                mock.patch.object(run_factory, "load_bootstrap", return_value=old),
                mock.patch.object(run_factory, "_continuation_receipt", return_value=(descriptor, previous, {}, None)),
                mock.patch.object(run_factory, "_retired_original_entries", side_effect=retired),
                mock.patch.object(policy_registry, "load_registry", return_value=registry),
                mock.patch.object(run_factory.preparation, "_config", return_value=(config, None, None)),
                mock.patch.object(ledger, "_observe_historical_bank", return_value=nullcontext()),
                mock.patch.object(ledger, "Ledger", side_effect=lambda path, **_:
                                  nullcontext(old_store if path == bank["path"] else new_store)),
                mock.patch.object(run_factory.installation, "_open_directory", return_value=42),
                mock.patch.object(run_factory.os, "close"),
                mock.patch.object(run_factory.cell_contract, "partial_preparation_owner", return_value=owners[expiry_case]),
                mock.patch.object(run_factory.cell_contract, "owned_cell_for_cleanup", return_value=owners[broker_case]),
                mock.patch.object(startup_retirement, "published_pre_engine_failure"),
                mock.patch.object(finalization.RootFinalizer, "_pre_vm_archive",
                                  return_value=(expiry["archive_path"], expiry["archive_sha256"])),
                mock.patch.object(startup_retirement, "_post_engine_archive_path", return_value=archive),
                mock.patch.object(startup_retirement, "_post_engine_evidence_quota", return_value=nullcontext()),
                mock.patch.object(incus_admin, "RootIncusAdmin", return_value=admin),
                mock.patch.object(incus_mutation, "RootIncusCleanup", return_value=cleanup),
                mock.patch.object(network_fence, "_bound_policy"),
                mock.patch.object(network_fence, "_removed_observed", side_effect=lambda _, owner, record:
                                  {"host_ifindex": ifindexes[owner.case]}),
                mock.patch.object(cleanup_storage, "_absent"),
                mock.patch.object(engine_executor, "_slice_inactive"),
                mock.patch.object(host_api_fence, "_bound", return_value=SimpleNamespace(sha256=baseline["policy_sha256"])),
                mock.patch.object(host_api_fence, "_baseline", return_value=baseline),
                mock.patch.object(host_api_fence, "_host", side_effect=lambda _: nullcontext()),
            ):
                stack.enter_context(patch)
            for fault, error in (
                (None, None), ("bank-alias", "c60-broker-and-expiry-bank-alias"),
                ("bank-drift", "c60-broker-and-expiry-drift"), ("expiry-archive", "c60-broker-and-expiry-expiry-archive"),
                ("broker-archive", "test-broker-archive"), ("broker-presence", "c60-broker-and-expiry-broker-absence"),
                ("expiry-presence", "c60-acceptance-pre-engine-volumes"),
                ("expiry-gate", "twelfth-host-fence-withdrawn"), ("broker-gate", "twelfth-host-fence-withdrawn"),
            ):
                with self.subTest(fault=fault):
                    inode = bank["inode"] + (fault != "bank-alias")
                    after = state if fault != "bank-drift" else SimpleNamespace(sha256="0" * 64)
                    cleanup.closed_absence_snapshot.return_value = {
                        name: {"state": "present" if fault == "broker-presence" else "absent_observed"}
                        for name in ("project", "bridge", "profile")}
                    admin.pool_volumes.return_value = [{"project": expiry_case}] if fault == "expiry-presence" else []
                    marks = [deadline + (fault == "expiry-gate")] * 2 + [deadline + (fault == "broker-gate")] * 2
                    expected = nullcontext() if error is None else self.assertRaisesRegex(Denied, error)
                    with (
                        mock.patch.object(run_factory.os, "fstat", return_value=SimpleNamespace(
                            st_dev=bank["device"], st_ino=inode)),
                        mock.patch.object(run_factory.installation, "_file", side_effect=[
                            (state, b"", state_stamp), (None, ledger.canonical(manifest), ()), (after, b"", state_stamp)]),
                        mock.patch.object(startup_retirement, "readback_confirmed", return_value=fault != "expiry-archive") as expiry_check,
                        mock.patch.object(startup_retirement, "_verify_post_engine_archive",
                                          side_effect=Denied("test-broker-archive") if fault == "broker-archive" else None) as broker_check,
                        mock.patch.object(run_factory, "_closed_preparation_absence") as expiry_absence,
                        mock.patch.object(host_api_fence, "_readback", side_effect=[(111, 3, 0, mark) for mark in marks]),
                        expected,
                    ):
                        cleanup.closed_absence_snapshot.reset_mock()
                        bound = run_factory._revalidate_closed_broker_and_expiry(origin, previous, new_bank, successor)
                        self.assertEqual(bound.retained_host_gate.lease_id, expiry["lease"])
                        self.assertEqual(bound.retained_host_gate.host_ifindex, ifindexes[expiry_case])
                        self.assertEqual(bound.retained_host_gate.canonical_record, ledger.canonical(records[expiry["lease"]]))
                        self.assertEqual(expiry_absence.call_count, 2)
                        self.assertEqual(cleanup.closed_absence_snapshot.call_count, 2)
                        expiry_check.assert_called_once()
                        broker_check.assert_called_once_with(archive, manifest, broker["archive_sha256"])

    def test_expiry_retained_gate_is_passed_through_broker_and_older_history(self):
        class ReachedOlderHistory(Exception):
            pass

        raw = _descriptor()["successor"]
        bank = "/new/ledger"
        boot = SimpleNamespace(value={"ledger_path": bank})
        previous = {"schema": 56}
        receipt = {"previous_qualification": previous}
        descriptor = {"schema": 57, "successor": raw, "closed_broker_and_expiry": {}, "closed_broker_timeout": {}}
        bound = run_factory._BoundSuccessor(ledger.canonical(raw), mock.sentinel.expiry_gate)
        newest, older = {"origin": mock.sentinel.shared_origin}, {"retirement": mock.sentinel.retirement}
        with (
            mock.patch.object(run_factory, "_revalidate_fifty_seventh_prelease"),
            mock.patch.object(run_factory, "_c60_closed_vm_receipt", side_effect=[(newest, None), (older, None)]),
            mock.patch.object(run_factory, "_revalidate_closed_broker_and_expiry", return_value=bound) as both,
            mock.patch.object(run_factory, "_revalidate_closed_vm", return_value=bound) as broker,
            mock.patch.object(run_factory, "_fifty_seventh_retired_catalogues"),
            mock.patch.object(run_factory, "_revalidate_fifty_sixth_prelease", side_effect=ReachedOlderHistory) as sixth,
            self.assertRaises(ReachedOlderHistory),
        ):
            run_factory._continuation_origin_observations(boot, (descriptor, receipt, {}, None))
        both.assert_called_once_with(newest["origin"], receipt, bank, raw)
        broker.assert_called_once_with(older["retirement"], receipt, bank, bound, native_cleanup=True, latest_closed=older)
        sixth.assert_called_once_with(previous, bank, raw, current_successor=bound)

    def test_failed_result_binds_successful_execution_and_original_stop(self):
        pins = operating_cells
        raw = (Path(__file__).with_name("fixtures") / "g06-c60-operating-result.json").read_bytes()
        proof = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(proof))
        self.assertIs(pins.validate_c60_operating_result(proof), proof)
        self.assertEqual(proof["retirement"]["original_bootstrap"]["sha256"], pins.C60_OPERATING_RESULT_BOOTSTRAP)
        stop = json.loads((Path(__file__).with_name("fixtures") / "g06-c60-operating-stop.json").read_bytes())
        self.assertEqual(ledger.digest(stop), proof["previous_operating_stop_sha256"])
        for kind, role in (("native_intake_catalogue", "intake"), ("native_run_configuration_catalogue", "configuration")):
            entry = proof["retirement"]["entries"][role]
            self.assertNotIn(entry["name"], stop["catalogues"][kind])
            self.assertEqual(proof["catalogues"][kind], stop["catalogues"][kind] | {
                entry["name"]: entry["inventory_sha256"]})
        self._assert_acceptance_native_graph(
            proof, pins.C60_OPERATING_RESULT_CHECKS,
            pins.c60_operating_result_native_projection,
            run_factory._continuation_c60_operating_result_native,
            reusable=pins.C60_OPERATING_STOP_SUCCESSOR_REUSABLE, check_drift=True,
        )
        reference = {"path": "/previous/operating-result.json", "sha256": pins.C60_OPERATING_RESULT_PROOF}
        stamp = (1, 2, 3)
        with mock.patch.object(run_factory.installation, "_file", return_value=(
                SimpleNamespace(sha256=reference["sha256"]), raw, stamp)):
            self.assertEqual(run_factory._c60_closed_vm_receipt(
                {"closed_operating_result": reference}, "closed_operating_result"), (proof, stamp))
        for change in (
            {"previous_operating_stop_sha256": pins.C60_OPERATING_PRESEAL_PROOF},
            {"state": pins.C60_OPERATING_STOP_REASON},
            {"native_terminal_sha256": stop["native_terminal_sha256"]},
            {"lease_id": stop["lease_id"]},
            {"retirement": {}},
            {"private_archive": {}},
            {"catalogues": {}},
            {"native": {}},
        ):
            with self.assertRaises(Denied):
                pins.validate_c60_operating_result(proof | change)

    def test_operating_unsealed_intake_binds_the_failed_run_and_exact_prefix(self):
        pins = operating_cells
        path = Path(__file__).with_name("fixtures") / "g06-c60-operating-unsealed-intake.json"
        raw = path.read_bytes()
        proof = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(proof))
        self.assertEqual(ledger.digest(proof), pins.C60_OPERATING_UNSEALED_PROOF)
        self.assertIs(pins.validate_c60_operating_unsealed_intake(proof), proof)
        self._assert_acceptance_native_graph(
            proof, pins.C60_OPERATING_UNSEALED_CHECKS,
            pins.c60_operating_unsealed_native_projection,
            run_factory._continuation_c60_operating_unsealed_native,
            reusable=pins.C60_OPERATING_UNSEALED_REUSABLE,
        )
        reference = {"path": "/previous/operating-unsealed-intake.json",
                     "sha256": pins.C60_OPERATING_UNSEALED_PROOF}
        stamp = (1, 2, 3)
        with mock.patch.object(run_factory.installation, "_file", return_value=(
                SimpleNamespace(sha256=reference["sha256"]), raw, stamp)):
            self.assertEqual(run_factory._c60_unsealed_intake_receipt(
                {"operating_unsealed_intake": reference}, "operating_unsealed_intake"), (proof, stamp))
        for change in (
            {"previous_operating_prelease_sha256": "0" * 64},
            {"previous_bank": proof["previous_bank"] | {"state_file_inode": 1}},
            {"intake_prefix": proof["intake_prefix"] | {"inventory_sha256": "0" * 64}},
            {"native": proof["native"] | {"jobs": proof["native"]["jobs"][:-1]}},
        ):
            with self.subTest(change=next(iter(change))), self.assertRaisesRegex(
                    Denied, "continuation-c60-operating-unsealed-evidence"):
                pins.validate_c60_operating_unsealed_intake(proof | change)

    def test_operating_unsealed_successor_requires_the_exact_terminal_predecessor(self):
        pins = operating_cells
        references = {
            "failed_delivery": pins.C60_PRELEASE_PROOF,
            "pre_intake": pins.C60_PRE_INTAKE_PROOF,
            "closed_vm": pins.C60_CLOSED_PROOF,
            "closed_renewal": pins.C60_RENEWED_PROOF,
            "unsealed_intake": pins.C60_UNSEALED_PROOF,
            "closed_heartbeat": pins.C60_HEARTBEAT_PROOF,
            "successful_heavy": pins.C60_HEAVY_SUCCESS_PROOF,
            "closed_acceptance": pins.C60_ACCEPTANCE_CLOSED_PROOF,
            "closed_acceptance_renewal": pins.C60_ACCEPTANCE_RENEWAL_PROOF,
            "closed_acceptance_pre_engine": pins.C60_ACCEPTANCE_PRE_ENGINE_PROOF,
            "closed_acceptance_capture": pins.C60_ACCEPTANCE_CAPTURE_PROOF,
            "acceptance_unsealed_intake": pins.C60_ACCEPTANCE_UNSEALED_PROOF,
            "closed_acceptance_upload": pins.C60_ACCEPTANCE_UPLOAD_PROOF,
            "acceptance_sealed_intake": pins.C60_ACCEPTANCE_SEALED_PROOF,
            "closed_acceptance_observer": pins.C60_ACCEPTANCE_FINAL_OBSERVER_PROOF,
            "successful_acceptance": pins.C60_ACCEPTANCE_SUCCESS_PROOF,
            "operating_skipped": pins.C60_OPERATING_SKIPPED_PROOF,
            "operating_prelease": pins.C60_OPERATING_PRELEASE_PROOF,
            "operating_unsealed_intake": pins.C60_OPERATING_UNSEALED_PROOF,
        }
        successor = {
            "source_sha": "2" * 40,
            "run_id": pins.C60_OPERATING_UNSEALED_RUN + 1,
            "run_attempt": 1,
            "first_parent": pins.C60_OPERATING_UNSEALED_MAIN,
            "source_workflow_sha256": pins.C60_OPERATING_UNSEALED_SUCCESSOR_WORKFLOW,
            "reusable_sha": pins.C60_OPERATING_UNSEALED_SUCCESSOR_REUSABLE,
        }
        descriptor = {
            "schema": 57,
            "reason": pins.C60_OPERATING_UNSEALED_REASON,
            "qualification": {"path": "/previous/qualification.json",
                              "sha256": pins.FIFTY_SEVENTH_QUALIFICATION},
            **{name: {"path": f"/previous/{name}.json", "sha256": digest}
               for name, digest in references.items()},
            "successor": successor,
        }
        self.assertIs(pins.validate_continuation_descriptor(
            descriptor, pins.C60_OPERATING_UNSEALED_SUCCESSOR_WORKFLOW,
            pins.C60_OPERATING_UNSEALED_SUCCESSOR_REUSABLE), descriptor)
        commit = {"sha": successor["source_sha"],
                  "parents": [{"sha": pins.C60_OPERATING_UNSEALED_MAIN}]}
        pins.validate_continuation_commit(
            commit, descriptor, successor["source_sha"], successor["run_id"],
            pins.C60_OPERATING_UNSEALED_SUCCESSOR_REUSABLE)
        for invalid in (
            {key: value for key, value in descriptor.items() if key != "operating_prelease"},
            descriptor | {"operating_unsealed_intake": descriptor["operating_prelease"]},
            descriptor | {"successor": successor | {"first_parent": pins.C60_OPERATING_PRELEASE_MAIN}},
            descriptor | {"successor": successor | {"run_id": pins.C60_OPERATING_UNSEALED_RUN}},
            descriptor | {"successor": successor | {"run_attempt": 2}},
            descriptor | {"successor": successor | {
                "source_workflow_sha256": pins.C60_OPERATING_UNSEALED_WORKFLOW,
                "reusable_sha": pins.C60_OPERATING_UNSEALED_REUSABLE,
            }},
            descriptor | {"successor": successor | {"source_workflow_sha256": "0" * 64}},
            descriptor | {"successor": successor | {"reusable_sha": "0" * 40}},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(Denied):
                pins.validate_continuation_descriptor(
                    invalid, pins.C60_OPERATING_UNSEALED_SUCCESSOR_WORKFLOW,
                    pins.C60_OPERATING_UNSEALED_SUCCESSOR_REUSABLE)

        workflow = "7" * 64
        reusable = "8" * 40
        next_successor = successor | {
            "first_parent": pins.C60_OPERATING_CLOSED_MAIN,
            "run_id": pins.C60_OPERATING_CLOSED_RUN + 1,
            "source_workflow_sha256": workflow,
            "reusable_sha": reusable,
        }
        closed = descriptor | {
            "reason": pins.C60_OPERATING_CLOSED_REASON,
            "successor": next_successor,
            "closed_operating_failure": {"path": "/previous/closed-operating-failure.json",
                                         "sha256": pins.C60_OPERATING_CLOSED_PROOF},
        }
        with (
            mock.patch.object(pins, "C60_OPERATING_CLOSED_SUCCESSOR_WORKFLOW", workflow),
            mock.patch.object(pins, "C60_OPERATING_CLOSED_SUCCESSOR_REUSABLE", reusable),
        ):
            commit = {"sha": next_successor["source_sha"], "parents": [{"sha": pins.C60_OPERATING_CLOSED_MAIN}]}
            pins.validate_continuation_commit(
                commit, closed, next_successor["source_sha"], next_successor["run_id"], reusable)
            for invalid in (
                {key: value for key, value in closed.items() if key != "operating_unsealed_intake"},
                closed | {"closed_operating_failure": descriptor["operating_unsealed_intake"]},
                closed | {"successor": next_successor | {"run_id": pins.C60_OPERATING_CLOSED_RUN}},
                closed | {"successor": next_successor | {"first_parent": pins.C60_OPERATING_UNSEALED_MAIN}},
                closed | {"successor": next_successor | {"run_attempt": 2}},
            ):
                with self.assertRaises(Denied):
                    pins.validate_continuation_descriptor(invalid, workflow, reusable)

        workflow = pins.C60_OPERATING_OBSERVER_SUCCESSOR_WORKFLOW
        reusable = pins.C60_OPERATING_OBSERVER_SUCCESSOR_REUSABLE
        current = next_successor | {"first_parent": pins.C60_OPERATING_HOSTED_REFUSAL_MAIN,
            "run_id": pins.C60_OPERATING_HOSTED_REFUSAL_RUN + 1,
            "source_workflow_sha256": workflow, "reusable_sha": reusable}
        observer = closed | {"reason": pins.C60_OPERATING_OBSERVER_REASON, "successor": current,
            "closed_operating_observer": {"path": "/previous/closed-operating-observer.json",
                                          "sha256": pins.C60_OPERATING_OBSERVER_PROOF}}
        pins.validate_continuation_descriptor(observer, workflow, reusable)
        commit = {"sha": current["source_sha"], "parents": [{"sha": pins.C60_OPERATING_HOSTED_REFUSAL_MAIN}]}
        pins.validate_continuation_commit(commit, observer, current["source_sha"], current["run_id"], reusable)
        with self.assertRaises(Denied):
            pins.validate_continuation_commit(commit | {"parents": [{"sha": pins.C60_OPERATING_OBSERVER_MAIN}]},
                observer, current["source_sha"], current["run_id"], reusable)
        for invalid in (
            observer | {"successor": current | {"run_id": pins.C60_OPERATING_HOSTED_REFUSAL_RUN}},
            observer | {"successor": current | {"first_parent": pins.C60_OPERATING_OBSERVER_MAIN}},
            observer | {"successor": current | {"reusable_sha": pins.C60_OPERATING_CLOSED_SUCCESSOR_REUSABLE}},
            {key: value for key, value in observer.items() if key != "closed_operating_failure"},
            observer | {"closed_operating_observer": closed["closed_operating_failure"]},
            observer | {"successor": current | {"run_id": pins.C60_OPERATING_OBSERVER_RUN}},
            observer | {"successor": current | {"first_parent": pins.C60_OPERATING_CLOSED_MAIN}},
            observer | {"successor": current | {"run_attempt": 2}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(invalid, workflow, reusable)

        workflow = pins.C60_OPERATING_PRESEAL_SUCCESSOR_WORKFLOW
        reusable = pins.C60_OPERATING_PRESEAL_SUCCESSOR_REUSABLE
        selected = current | {"first_parent": pins.C60_OPERATING_PRESEAL_MAIN,
            "run_id": pins.C60_OPERATING_PRESEAL_RUN + 1,
            "source_workflow_sha256": workflow, "reusable_sha": reusable}
        pending = observer | {"reason": pins.C60_OPERATING_UNSEALED_REASON,
            "successor": selected, "operating_preseal": {"path": "/previous/operating-preseal.json",
                                                         "sha256": pins.C60_OPERATING_PRESEAL_PROOF}}
        pins.validate_continuation_descriptor(pending, workflow, reusable)
        commit = {"sha": selected["source_sha"], "parents": [{"sha": pins.C60_OPERATING_PRESEAL_MAIN}]}
        pins.validate_continuation_commit(commit, pending, selected["source_sha"], selected["run_id"], reusable)
        for invalid in (
            pending | {"successor": selected | {"run_id": pins.C60_OPERATING_PRESEAL_RUN}},
            pending | {"successor": selected | {"first_parent": pins.C60_OPERATING_HOSTED_REFUSAL_MAIN}},
            pending | {"successor": selected | {"reusable_sha": pins.C60_OPERATING_OBSERVER_SUCCESSOR_REUSABLE}},
            pending | {"successor": selected | {"run_attempt": 2}},
            pending | {"operating_preseal": observer["closed_operating_observer"]},
            {key: value for key, value in pending.items() if key != "closed_operating_observer"},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(invalid, workflow, reusable)

        workflow = pins.C60_OPERATING_STOP_SUCCESSOR_WORKFLOW
        reusable = pins.C60_OPERATING_STOP_SUCCESSOR_REUSABLE
        selected = current | {"first_parent": pins.C60_OPERATING_STOP_MAIN,
            "run_id": pins.C60_OPERATING_STOP_RUN + 1,
            "source_workflow_sha256": workflow, "reusable_sha": reusable}
        stopped = pending | {"reason": pins.C60_OPERATING_STOP_REASON,
            "successor": selected, "closed_operating_stop": {"path": "/previous/operating-stop.json",
                                                         "sha256": pins.C60_OPERATING_STOP_PROOF}}
        pins.validate_continuation_descriptor(stopped, workflow, reusable)
        commit = {"sha": selected["source_sha"], "parents": [{"sha": pins.C60_OPERATING_STOP_MAIN}]}
        pins.validate_continuation_commit(commit, stopped, selected["source_sha"], selected["run_id"], reusable)
        for invalid in (
            stopped | {"successor": selected | {"run_id": pins.C60_OPERATING_STOP_RUN}},
            stopped | {"successor": selected | {"first_parent": pins.C60_OPERATING_PRESEAL_MAIN}},
            stopped | {"successor": selected | {"reusable_sha": pins.C60_OPERATING_PRESEAL_SUCCESSOR_REUSABLE}},
            stopped | {"successor": selected | {"run_attempt": 2}},
            stopped | {"closed_operating_stop": pending["operating_preseal"]},
            {key: value for key, value in stopped.items() if key != "operating_preseal"},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(invalid, workflow, reusable)

        result = stopped | {
            "reason": pins.C60_OPERATING_RESULT_REASON,
            "closed_operating_result": {"path": "/previous/operating-result.json",
                                        "sha256": pins.C60_OPERATING_RESULT_PROOF},
        }
        with (mock.patch.object(pins, "C60_OPERATING_RESULT_SUCCESSOR_REUSABLE", None),
              self.assertRaisesRegex(Denied, "continuation-c60-operating-result-unpublished")):
            pins.validate_continuation_descriptor(result, workflow, reusable)
        workflow = pins.C60_OPERATING_RESULT_SUCCESSOR_WORKFLOW
        reusable = pins.C60_OPERATING_RESULT_SUCCESSOR_REUSABLE
        selected = current | {"first_parent": pins.C60_OPERATING_RESULT_MAIN,
            "run_id": pins.C60_OPERATING_RESULT_RUN + 1,
            "source_workflow_sha256": workflow, "reusable_sha": reusable}
        result["successor"] = selected
        pins.validate_continuation_descriptor(result, workflow, reusable)
        commit = {"sha": selected["source_sha"], "parents": [{"sha": pins.C60_OPERATING_RESULT_MAIN}]}
        pins.validate_continuation_commit(commit, result, selected["source_sha"], selected["run_id"], reusable)
        for invalid in (
            result | {"successor": selected | {"run_id": pins.C60_OPERATING_RESULT_RUN}},
            result | {"successor": selected | {"first_parent": pins.C60_OPERATING_STOP_MAIN}},
            result | {"successor": selected | {"reusable_sha": pins.C60_OPERATING_STOP_SUCCESSOR_REUSABLE}},
            result | {"successor": selected | {"source_workflow_sha256": pins.C60_OPERATING_STOP_SUCCESSOR_WORKFLOW}},
            result | {"successor": selected | {"run_attempt": 2}},
            result | {"closed_operating_result": stopped["closed_operating_stop"]},
            {key: value for key, value in result.items() if key != "closed_operating_stop"},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(invalid, workflow, reusable)

        workflow = pins.C60_BROKER_TIMEOUT_SUCCESSOR_WORKFLOW
        reusable = pins.C60_BROKER_TIMEOUT_SUCCESSOR_REUSABLE
        selected = current | {"first_parent": pins.C60_BROKER_TIMEOUT_MAIN,
            "run_id": pins.C60_BROKER_TIMEOUT_RUN + 1,
            "source_workflow_sha256": workflow, "reusable_sha": reusable}
        broker = result | {"reason": pins.C60_BROKER_TIMEOUT_REASON, "successor": selected,
            "closed_broker_timeout": {"path": "/previous/broker-cancel-timeout.json",
                                     "sha256": pins.C60_BROKER_TIMEOUT_PROOF}}
        pins.validate_continuation_descriptor(broker, workflow, reusable)
        for invalid in (
            broker | {"closed_broker_timeout": result["closed_operating_result"]},
            broker | {"successor": selected | {"first_parent": pins.C60_OPERATING_RESULT_MAIN}},
            broker | {"successor": selected | {"reusable_sha": pins.C60_OPERATING_RESULT_SUCCESSOR_REUSABLE}},
            broker | {"successor": selected | {"source_workflow_sha256": pins.C60_OPERATING_RESULT_SUCCESSOR_WORKFLOW}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(invalid, workflow, reusable)

        workflow = pins.C60_BROKER_AND_EXPIRY_SUCCESSOR_WORKFLOW
        original_reusable = reusable
        reusable = pins.C60_BROKER_AND_EXPIRY_SUCCESSOR_REUSABLE
        successor = selected | {"first_parent": pins.C60_BROKER_AND_EXPIRY_MAIN,
                                "run_id": pins.C60_BROKER_AND_EXPIRY_RUN + 1,
                                "source_workflow_sha256": workflow, "reusable_sha": reusable}
        remaining = broker | {
            "reason": pins.C60_BROKER_AND_EXPIRY_REASON,
            "successor": successor,
            "closed_broker_and_expiry": {"path": "/previous/broker-and-expiry.json",
                                        "sha256": pins.C60_BROKER_AND_EXPIRY_PROOF},
        }
        pins.validate_continuation_descriptor(remaining, workflow, reusable)
        pins.validate_continuation_commit(
            {"sha": successor["source_sha"], "parents": [{"sha": pins.C60_BROKER_AND_EXPIRY_MAIN}]},
            remaining, successor["source_sha"], successor["run_id"], reusable)
        with self.assertRaises(Denied):
            pins.validate_continuation_descriptor(remaining | {"successor": successor | {"reusable_sha": original_reusable}},
                                                 workflow, original_reusable)
        for invalid in (
            remaining | {"closed_broker_and_expiry": broker["closed_broker_timeout"]},
            remaining | {"successor": successor | {"first_parent": pins.C60_BROKER_TIMEOUT_MAIN}},
            remaining | {"successor": successor | {"run_id": pins.C60_BROKER_AND_EXPIRY_RUN}},
            remaining | {"successor": successor | {"run_attempt": 2}},
        ):
            with self.assertRaises(Denied):
                pins.validate_continuation_descriptor(invalid, workflow, reusable)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0 and Path("/run/proof").is_dir(),
                         "isolated Root filesystem required")
    def test_operating_budget_followup_rejects_a_byte_identical_replacement_of_the_bank_state(self):
        path = Path(__file__).with_name("fixtures") / "g06-c60-operating-prelease-budget.json"
        proof = json.loads(path.read_bytes())
        original_job = proof["native"]["run"]
        with tempfile.TemporaryDirectory(dir="/run/proof") as directory:
            bank = Path(directory, "previous")
            successor = Path(directory, "successor")
            bank.mkdir(mode=0o700)
            successor.mkdir(mode=0o700)
            ledger.Ledger.initialize(str(bank))
            bank_stamp = bank.stat()
            state_path = bank / "state.json"
            original_bytes = state_path.read_bytes()
            original_state = state_path.stat()
            state_proof, _, _ = run_factory.installation._file(str(state_path), run_factory.MAX_POLICY, private=True)
            previous = proof | {"previous_qualification": {"schema": 57}, "previous_bank": {
                "path": str(bank), "device": bank_stamp.st_dev, "inode": bank_stamp.st_ino,
                "state_file_device": original_state.st_dev, "state_file_inode": original_state.st_ino,
                "state_file_sha256": state_proof.sha256,
            }}
            reference = proof["previous_bootstrap"]
            bootstrap = SimpleNamespace(path=reference["path"], sha256=reference["sha256"],
                                        value={"ledger_path": str(bank)},
                                        file_stamp=(reference["device"], reference["inode"]))
            qualified = {"schema": 57, "successor": {"run_id": original_job["id"], "source_sha": original_job["head_sha"]}}
            arguments = (previous, str(successor), 57, original_job["id"], original_job["head_sha"],
                         "continuation-c60-operating-prelease")
            with (mock.patch.object(run_factory, "load_bootstrap", return_value=bootstrap),
                  mock.patch.object(run_factory, "_continuation_receipt",
                                    return_value=(qualified, previous["previous_qualification"]))):
                run_factory._revalidate_prelease_origin(*arguments, require_state_identity=True)
                replacement = bank / "replacement.json"
                replacement.write_bytes(original_bytes)
                replacement.chmod(0o600)
                replacement.replace(state_path)
                self.assertEqual(state_path.read_bytes(), original_bytes)
                self.assertNotEqual(state_path.stat().st_ino, original_state.st_ino)
                with self.assertRaisesRegex(Denied, "continuation-c60-operating-prelease-original-state-file-identity"):
                    run_factory._revalidate_prelease_origin(*arguments, require_state_identity=True)

    def test_closed_acceptance_proof_binds_the_original_failed_native_jobs_and_archive(self):
        pins = operating_cells
        path = Path(__file__).with_name("fixtures") / "g06-c60-closed-acceptance.json"
        proof = json.loads(path.read_bytes())
        self.assertIs(pins.validate_c60_closed_vm(proof, after_heavy_success=True), proof)
        graph = proof["native"]
        reusable = pins.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        run = graph["run"] | {
            "repository": {"id": 1103407173, "full_name": "ltn-it/ansible-collection-supplementary",
                           "private": False, "owner": {"id": 54334171}},
            "referenced_workflows": [{"path": "ltn-it/modulix-validation/.github/workflows/"
                                      "collection-quality-profile-isolated.yml@" + reusable, "sha": reusable}],
        }
        inventory = {"total_count": len(graph["jobs"]), "jobs": graph["jobs"]}
        jobs = {row["id"]: row for row in graph["jobs"]}
        checks = [jobs[job_id] | {"app": {"id": 15368, "slug": "github-actions"}}
                  for job_id in pins.C60_ACCEPTANCE_CLOSED_CHECKS]
        self.assertEqual(pins.c60_closed_acceptance_native_projection(run, inventory, checks), graph)
        with self.assertRaises(Denied):
            pins.validate_c60_closed_vm(proof | {"previous_successful_heavy_sha256": "0" * 64},
                                        after_heavy_success=True)
        with self.assertRaises(Denied):
            pins.validate_c60_closed_vm(proof | {"private_archive": proof["private_archive"] | {
                "manifest_sha256": "0" * 64}}, after_heavy_success=True)
        with self.assertRaises(Denied):
            pins.c60_closed_acceptance_native_projection(run, inventory, [checks[0], checks[1] | {
                "conclusion": "success",
            }])

    def test_native_history_checks_success_on_runner01_and_rereads_the_inventory(self):
        pins = operating_cells
        historical = json.loads((Path(__file__).with_name("fixtures") / "g06-c60-closed-heartbeat.json").read_bytes())
        graph = historical["native"]
        graph["run"].update(id=pins.C60_HEAVY_SUCCESS_RUN, head_sha=pins.C60_HEAVY_SUCCESS_MAIN,
                            conclusion="success")
        for row in graph["jobs"]:
            row.update(run_id=graph["run"]["id"], head_sha=graph["run"]["head_sha"])
            if row["id"] in pins.C60_HEARTBEAT_CHECKS:
                index = pins.C60_HEARTBEAT_CHECKS.index(row["id"])
                row.update(id=pins.C60_HEAVY_SUCCESS_CHECKS[index], conclusion="success",
                           runner_id=78, runner_group_id=8)
        graph["jobs"].sort(key=lambda row: row["id"])
        reusable = pins.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        run = graph["run"] | {
            "repository": {"id": 1103407173, "full_name": "ltn-it/ansible-collection-supplementary",
                           "private": False, "owner": {"id": 54334171}},
            "referenced_workflows": [{"path": "ltn-it/modulix-validation/.github/workflows/"
                                      "collection-quality-profile-isolated.yml@" + reusable, "sha": reusable}],
        }
        inventory = {"total_count": len(graph["jobs"]), "jobs": graph["jobs"]}
        check_ids = pins.C60_HEAVY_SUCCESS_CHECKS
        checks = [next(row for row in graph["jobs"] if row["id"] == job)
                  | {"app": {"id": 15368, "slug": "github-actions"}} for job in check_ids]
        prefix = f"/actions/runs/{run['id']}"
        inventory_path = prefix + "/attempts/1/jobs?per_page=100&page=1"
        responses = {prefix: run, inventory_path: inventory,
                     **{f"/check-runs/{row['id']}": row for row in checks}}
        with mock.patch.object(pins, "C60_HEAVY_SUCCESS_GRAPH", ledger.digest(graph)):
            get = mock.Mock(side_effect=responses.__getitem__)
            self.assertEqual(run_factory._continuation_c60_successful_heavy_native(get), graph)
            self.assertEqual(get.call_args_list, [
                mock.call(prefix), mock.call(inventory_path),
                *(mock.call(f"/check-runs/{job}") for job in check_ids), mock.call(inventory_path),
            ])
            changed_inventory = inventory | {"total_count": 23}
            with self.assertRaisesRegex(Denied, "continuation-ninth-native-inventory-drift"):
                run_factory._continuation_c60_successful_heavy_native(
                    mock.Mock(side_effect=[run, inventory, *checks, changed_inventory]))
            with self.assertRaisesRegex(Denied, "continuation-ninth-native-check"):
                pins.c60_successful_heavy_native_projection(run, inventory, [checks[0], checks[1] | {
                    "conclusion": "failure",
                }])
        rejected_jobs = deepcopy(graph["jobs"])
        final = next(row for row in rejected_jobs if row["id"] == check_ids[1])
        final.update(runner_id=12, runner_group_id=4)
        rejected = graph | {"jobs": rejected_jobs}
        with (mock.patch.object(pins, "C60_HEAVY_SUCCESS_GRAPH", ledger.digest(rejected)),
              self.assertRaisesRegex(Denied, "continuation-c60-successful-heavy-native")):
            pins.c60_successful_heavy_native_projection(run, inventory | {"jobs": rejected_jobs}, checks)


class Schema57QualificationTests(unittest.TestCase):
    def test_followup_binds_current_parent_and_rejects_reuse(self):
        descriptor = _descriptor()
        followup = operating_cells.C60_PRELEASE_WORKFLOW
        previous = operating_cells.C60_PRELEASE_MAIN
        reusable = operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        descriptor.update(
            reason=operating_cells.C60_PRELEASE_REASON,
            failed_delivery={"path": "/private/c60-prelease.json",
                             "sha256": operating_cells.C60_PRELEASE_PROOF},
        )
        descriptor["successor"].update(
            first_parent=previous, source_workflow_sha256=followup,
            run_id=operating_cells.C60_PRELEASE_RUN + 1,
        )
        commit = {"sha": SUCCESSOR, "parents": [{"sha": previous}]}
        run = descriptor["successor"]["run_id"]
        operating_cells.validate_continuation_descriptor(descriptor, followup, reusable)
        operating_cells.validate_continuation_commit(commit, descriptor, SUCCESSOR, run, reusable)
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            operating_cells.validate_continuation_commit(
                {"sha": SUCCESSOR, "parents": [{"sha": operating_cells.FIFTY_SEVENTH_DELIVERY_MAIN}]},
                descriptor, SUCCESSOR, run, reusable,
            )
        for change in (
            {"run_id": operating_cells.C60_PRELEASE_RUN},
            {"run_attempt": 2},
            {"first_parent": operating_cells.FIFTY_SEVENTH_DELIVERY_MAIN},
            {"source_workflow_sha256": operating_cells.FIFTY_SEVENTH_SUCCESSOR_WORKFLOW},
        ):
            with self.subTest(change=change), self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    descriptor | {"successor": descriptor["successor"] | change}, followup, reusable,
                )
        with self.assertRaises(Denied):
            operating_cells.validate_continuation_descriptor(
                {key: value for key, value in descriptor.items() if key != "failed_delivery"},
                followup, reusable,
            )

    def test_followup_verifies_original_terminal_record_and_both_catalogues(self):
        fixtures = Path(__file__).with_name("fixtures")
        raw = (fixtures / "g06-c60-terminal-prelease-evidence.json").read_bytes()
        failed = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(failed))
        operating_cells.validate_c60_prelease_delivery(failed)
        historical = deepcopy(failed["retirement"]["catalogues"])
        for kind, name in (
            ("native_intake_catalogue", "04fbfed45efcd7608c1655acc1e3c5afa432be30ad2945046c14eb7b5a190429"),
            ("native_run_configuration_catalogue", "bbf8b5a00c4da95e83de9f621a1326329e5767f3330ccacc5ed34e44e37bc437"),
            ("native_intake_catalogue", failed["retirement"]["entries"]["intake"]["name"]),
            ("native_run_configuration_catalogue", failed["retirement"]["entries"]["configuration"]["name"]),
        ):
            historical[kind].pop(name)
        descriptor = _descriptor() | {
            "failed_delivery": {"path": "/private/c60-prelease.json",
                                "sha256": operating_cells.C60_PRELEASE_PROOF},
        }
        with mock.patch.object(run_factory.installation, "_file", return_value=(
            SimpleNamespace(sha256=operating_cells.C60_PRELEASE_PROOF), raw, (),
        )):
            self.assertEqual(run_factory._fifty_seventh_retired_catalogues(descriptor, {"catalogues": historical}),
                             failed["retirement"]["catalogues"])
        for tamper in (
            lambda value: value["native"]["run"].update(conclusion="success"),
            lambda value: value["retirement"]["original_bank"].update(state_file_sha256="0" * 64),
            lambda value: value["retirement"]["entries"].pop("configuration"),
        ):
            changed = deepcopy(failed)
            tamper(changed)
            with self.assertRaisesRegex(Denied, "continuation-c60-terminal-evidence"):
                operating_cells.validate_c60_prelease_delivery(changed)

    def test_before_intake_recovery_requires_all_prior_proofs_and_the_actual_parent(self):
        descriptor = _descriptor() | {
            "reason": operating_cells.C60_PRE_INTAKE_REASON,
            "failed_delivery": {"path": "/private/c60-prelease.json", "sha256": operating_cells.C60_PRELEASE_PROOF},
            "pre_intake": {"path": "/private/c60-pre-intake.json", "sha256": operating_cells.C60_PRE_INTAKE_PROOF},
        }
        workflow = operating_cells.C60_PRE_INTAKE_WORKFLOW
        parent = operating_cells.C60_PRE_INTAKE_MAIN
        reusable = operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        run = operating_cells.C60_PRE_INTAKE_RUN + 1
        descriptor["successor"].update(first_parent=parent, source_workflow_sha256=workflow, run_id=run)
        operating_cells.validate_continuation_descriptor(descriptor, workflow, reusable)
        operating_cells.validate_continuation_commit(
            {"sha": SUCCESSOR, "parents": [{"sha": parent}]}, descriptor, SUCCESSOR, run, reusable,
        )
        for field in ("pre_intake", "failed_delivery"):
            with self.subTest(field=field), self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    {key: value for key, value in descriptor.items() if key != field}, workflow, reusable,
                )
        for drift in ({"run_id": run - 1}, {"run_attempt": 2}, {"first_parent": operating_cells.C60_PRELEASE_MAIN}):
            with self.subTest(drift=drift), self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    descriptor | {"successor": descriptor["successor"] | drift}, workflow, reusable,
                )

    def test_before_intake_origin_rechecks_the_empty_bank_without_claiming_an_intake(self):
        fixture = Path(__file__).with_name("fixtures") / "g06-c60-before-intake-terminal.json"
        raw = fixture.read_bytes()
        actual = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(actual))
        operating_cells.validate_c60_before_intake(actual)
        proof = SimpleNamespace(sha256=operating_cells.C60_PRE_INTAKE_PROOF)
        descriptor = _descriptor() | {
            "failed_delivery": {"path": "/private/c60-prelease.json", "sha256": operating_cells.C60_PRELEASE_PROOF},
            "pre_intake": {"path": "/private/c60-pre-intake.json", "sha256": operating_cells.C60_PRE_INTAKE_PROOF},
        }
        with mock.patch.object(run_factory.installation, "_file", return_value=(proof, raw, (1, 2))):
            self.assertEqual(run_factory._c60_before_intake_receipt(descriptor), (actual, (1, 2)))
        with self.assertRaisesRegex(Denied, "before-intake-evidence"):
            operating_cells.validate_c60_before_intake(actual | {"previous_bank": actual["previous_bank"] | {"inode": 1}})

        class EarlierHistory(Exception):
            pass

        qualification = {"previous_qualification": {"schema": 56}}
        sealed = {"retirement": {"entries": {"intake": {"name": "existing-sealed-intake"}}}}
        bank = "/new/ledger"
        with (
            mock.patch.object(run_factory, "_revalidate_fifty_seventh_prelease"),
            mock.patch.object(run_factory, "_failed_delivery_receipt", return_value=(sealed, None, None)),
            mock.patch.object(run_factory, "_revalidate_sealed_prelease") as previous_seal,
            mock.patch.object(run_factory, "_c60_before_intake_receipt", return_value=(actual, ())),
            mock.patch.object(run_factory, "_revalidate_prelease_origin") as before_intake,
            mock.patch.object(run_factory, "_fifty_seventh_retired_catalogues", return_value={}),
            mock.patch.object(run_factory, "_revalidate_fifty_sixth_prelease", side_effect=EarlierHistory),
            self.assertRaises(EarlierHistory),
        ):
            run_factory._continuation_origin_observations(
                SimpleNamespace(value={"ledger_path": bank}), (descriptor, qualification, {}, None),
            )
        previous_seal.assert_called_once()
        before_intake.assert_called_once_with(
            {"previous_bootstrap": actual["previous_bootstrap"], "previous_bank": actual["previous_bank"],
             "previous_qualification": qualification}, bank, 57, operating_cells.C60_PRE_INTAKE_RUN,
            operating_cells.C60_PRE_INTAKE_MAIN, "continuation-c60-before-intake",
        )

    def test_closed_vm_followup_preserves_original_seals_and_passes_latest_fence(self):
        fixtures = Path(__file__).with_name("fixtures")
        raw = (fixtures / "g06-c60-closed-vm-terminal.json").read_bytes()
        closed = json.loads(raw)
        earlier = json.loads((fixtures / "g06-c60-terminal-prelease-evidence.json").read_bytes())
        before_intake = json.loads((fixtures / "g06-c60-before-intake-terminal.json").read_bytes())
        self.assertEqual(raw, ledger.canonical(operating_cells.validate_c60_closed_vm(closed)))
        descriptor = _descriptor() | {
            "reason": operating_cells.C60_CLOSED_REASON,
            "failed_delivery": {"path": "/private/c60-prelease.json", "sha256": operating_cells.C60_PRELEASE_PROOF},
            "pre_intake": {"path": "/private/c60-pre-intake.json", "sha256": operating_cells.C60_PRE_INTAKE_PROOF},
            "closed_vm": {"path": "/private/c60-closed.json", "sha256": operating_cells.C60_CLOSED_PROOF},
        }
        workflow = operating_cells.C60_CLOSED_WORKFLOW
        parent = operating_cells.C60_CLOSED_MAIN
        reusable = operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        run = operating_cells.C60_CLOSED_RUN + 1
        successor = descriptor["successor"]
        successor.update(first_parent=parent, source_workflow_sha256=workflow, run_id=run)
        operating_cells.validate_continuation_descriptor(descriptor, workflow, reusable)
        operating_cells.validate_continuation_commit(
            {"sha": SUCCESSOR, "parents": [{"sha": parent}]}, descriptor, SUCCESSOR, run, reusable,
        )
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            operating_cells.validate_continuation_commit(
                {"sha": SUCCESSOR, "parents": [{"sha": operating_cells.C60_PRE_INTAKE_MAIN}]},
                descriptor, SUCCESSOR, run, reusable,
            )
        for field in ("closed_vm", "pre_intake", "failed_delivery"):
            with self.subTest(field=field), self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    {key: value for key, value in descriptor.items() if key != field}, workflow, reusable,
                )
        with self.assertRaisesRegex(Denied, "continuation-c60-closed-vm-evidence"):
            operating_cells.validate_c60_closed_vm(closed | {"host_ifindex": closed["host_ifindex"] + 1})

        historical = deepcopy(earlier["retirement"]["catalogues"])
        for kind, role, name in (
            ("native_intake_catalogue", "intake", "04fbfed45efcd7608c1655acc1e3c5afa432be30ad2945046c14eb7b5a190429"),
            ("native_run_configuration_catalogue", "configuration", "bbf8b5a00c4da95e83de9f621a1326329e5767f3330ccacc5ed34e44e37bc437"),
        ):
            historical[kind].pop(name)
            historical[kind].pop(earlier["retirement"]["entries"][role]["name"])
        previous = {"schema": 56}
        qualification = {"catalogues": historical, "previous_qualification": previous}
        bank = "/new/ledger"
        bound = run_factory._BoundSuccessor(ledger.canonical(successor), mock.sentinel.live_fence)

        class EarlierHistory(Exception):
            pass

        with (
            mock.patch.object(run_factory, "_revalidate_fifty_seventh_prelease"),
            mock.patch.object(run_factory, "_failed_delivery_receipt", return_value=(earlier, None, None)),
            mock.patch.object(run_factory, "_revalidate_sealed_prelease"),
            mock.patch.object(run_factory, "_c60_before_intake_receipt", return_value=(before_intake, ())),
            mock.patch.object(run_factory, "_revalidate_prelease_origin"),
            mock.patch.object(run_factory, "_c60_closed_vm_receipt", return_value=(closed, ())),
            mock.patch.object(run_factory, "_revalidate_closed_vm", return_value=bound) as retire,
            mock.patch.object(run_factory, "_revalidate_fifty_sixth_prelease", side_effect=EarlierHistory) as older,
        ):
            self.assertEqual(run_factory._fifty_seventh_retired_catalogues(descriptor, qualification), closed["catalogues"])
            with self.assertRaises(EarlierHistory):
                run_factory._continuation_origin_observations(
                    SimpleNamespace(value={"ledger_path": bank}), (descriptor, qualification, {}, None),
                )
        retire.assert_called_once_with(closed["retirement"], qualification, bank, successor,
                                      native_cleanup=True, latest_closed=closed)
        older.assert_called_once_with(previous, bank, successor, current_successor=bound)

    def test_renewed_closed_vm_preserves_both_originals_and_binds_the_new_parent(self):
        fixtures = Path(__file__).with_name("fixtures")
        old = json.loads((fixtures / "g06-c60-closed-vm-terminal.json").read_bytes())
        renewed = json.loads((fixtures / "g06-c60-renewed-closed-heavy.json").read_bytes())
        self.assertEqual(operating_cells.validate_c60_closed_vm(renewed, renewed=True), renewed)
        for value in (old, renewed | {"previous_closed_vm_sha256": "0" * 64}):
            with self.assertRaises(Denied):
                operating_cells.validate_c60_closed_vm(value, renewed=True)
        for kind, role in (("native_intake_catalogue", "intake"), ("native_run_configuration_catalogue", "configuration")):
            entry = renewed["retirement"]["entries"][role]
            self.assertEqual(renewed["catalogues"][kind], old["catalogues"][kind] | {entry["name"]: entry["inventory_sha256"]})

        workflow = operating_cells.C60_RENEWED_WORKFLOW
        reusable = operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        successor = {"run_id": operating_cells.C60_RENEWED_RUN + 1, "run_attempt": 1,
                     "first_parent": operating_cells.C60_RENEWED_MAIN, "source_sha": "1" * 40,
                     "source_workflow_sha256": workflow, "reusable_sha": reusable}
        references = {field: {"path": f"/private/{field}.json", "sha256": digest} for field, digest in (
            ("qualification", operating_cells.FIFTY_SEVENTH_QUALIFICATION),
            ("failed_delivery", operating_cells.C60_PRELEASE_PROOF),
            ("pre_intake", operating_cells.C60_PRE_INTAKE_PROOF),
            ("closed_vm", operating_cells.C60_CLOSED_PROOF),
            ("closed_renewal", operating_cells.C60_RENEWED_PROOF),
        )}
        descriptor = {"schema": 57, "reason": operating_cells.C60_CLOSED_REASON, "successor": successor} | references
        operating_cells.validate_continuation_descriptor(descriptor, workflow, reusable)
        for field in ("closed_vm", "closed_renewal"):
            with self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    {key: value for key, value in descriptor.items() if key != field}, workflow, reusable)
        with self.assertRaises(Denied):
            operating_cells.validate_continuation_descriptor(descriptor | {
                "successor": successor | {"first_parent": operating_cells.C60_CLOSED_MAIN}}, workflow, reusable)

        recovered_workflow = operating_cells.C60_TINY_FAILURE_WORKFLOW
        recovered_parent = operating_cells.C60_TINY_FAILURE_MAIN
        recovered_run = operating_cells.C60_TINY_FAILURE_RUN + 1
        recovered = dict(successor, first_parent=recovered_parent, run_id=recovered_run,
                         source_workflow_sha256=recovered_workflow)
        resumed = descriptor | {"successor": recovered}
        operating_cells.validate_continuation_descriptor(resumed, recovered_workflow, reusable)
        commit = {"sha": recovered["source_sha"], "parents": [{"sha": recovered_parent}]}
        operating_cells.validate_continuation_commit(commit, resumed, recovered["source_sha"], recovered_run, reusable)
        for drift in ({"first_parent": successor["first_parent"]}, {"run_id": recovered_run - 1},
                      {"run_attempt": 2}, {"source_workflow_sha256": workflow}):
            with self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    descriptor | {"successor": recovered | drift}, recovered_workflow, reusable)
        with self.assertRaises(Denied):
            operating_cells.validate_continuation_commit(
                commit | {"parents": [{"sha": successor["first_parent"]}]}, resumed,
                recovered["source_sha"], recovered_run, reusable)

    def test_tiny_failure_native_reader_proves_the_exact_skipped_heavy(self):
        fixture = Path(__file__).with_name("fixtures") / "g06-c60-tiny-capacity-terminal.json"
        original = json.loads(fixture.read_bytes())
        prefix = f"/actions/runs/{operating_cells.C60_TINY_FAILURE_RUN}"
        jobs_path = prefix + "/attempts/1/jobs?per_page=100&page=1"
        routes = {prefix: original["run"], jobs_path: original["inventory"]}
        routes.update({f"/check-runs/{row['id']}": row for row in original["checks"]})
        get = mock.Mock(side_effect=routes.__getitem__)
        self.assertEqual(run_factory._continuation_c60_tiny_failure_native(get),
                         operating_cells.C60_TINY_FAILURE_GRAPH)
        self.assertEqual(get.call_args_list.count(mock.call(jobs_path)), 2)

        for field, altered in (
            (prefix, original["run"] | {"head_sha": SUCCESSOR}),
            (prefix, original["run"] | {"status": "in_progress", "conclusion": None}),
            (jobs_path, original["inventory"] | {"jobs": [
                row | {"runner_id": 78, "runner_group_id": 8}
                if row["id"] == operating_cells.C60_TINY_FAILURE_CHECKS[-1] else row
                for row in original["inventory"]["jobs"]]}),
            (f"/check-runs/{original['checks'][-1]['id']}", original["checks"][-1] | {"conclusion": "failure"}),
        ):
            with self.subTest(field=field), self.assertRaises(Denied):
                run_factory._continuation_c60_tiny_failure_native((routes | {field: altered}).__getitem__)

    def test_unsealed_intake_successor_requires_the_original_failed_job_and_bound_prefix(self):
        fixtures = Path(__file__).with_name("fixtures")
        graph = json.loads((fixtures / "g06-c60-unsealed-intake-native.json").read_bytes())
        proof = {"schema": 1, "state": operating_cells.C60_UNSEALED_REASON, "native": graph,
                 "previous_qualification_sha256": operating_cells.FIFTY_SEVENTH_QUALIFICATION,
                 "previous_closed_renewal_sha256": operating_cells.C60_RENEWED_PROOF,
                 "previous_bootstrap": {"path": "/private/bootstrap.json", "sha256": "a" * 64},
                 "previous_bank": {"path": "/private/bank", "state_file_sha256": "b" * 64},
                 "intake_prefix": {"name": "c" * 64, "intent_sha256": "d" * 64}}
        changed = proof | {"intake_prefix": proof["intake_prefix"] | {"intent_sha256": "0" * 64}}
        with mock.patch.object(operating_cells, "C60_UNSEALED_PROOF", ledger.digest(proof)):
            self.assertEqual(operating_cells.validate_c60_unsealed_intake(proof), proof)
            with self.assertRaises(Denied):
                operating_cells.validate_c60_unsealed_intake(changed)

        workflow = operating_cells.C60_UNSEALED_WORKFLOW
        reusable = operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        reference_digests = {
            "qualification": operating_cells.FIFTY_SEVENTH_QUALIFICATION,
            "failed_delivery": operating_cells.C60_PRELEASE_PROOF,
            "pre_intake": operating_cells.C60_PRE_INTAKE_PROOF,
            "closed_vm": operating_cells.C60_CLOSED_PROOF,
            "closed_renewal": operating_cells.C60_RENEWED_PROOF,
            "unsealed_intake": operating_cells.C60_UNSEALED_PROOF,
        }
        descriptor = {"schema": 57, "reason": operating_cells.C60_UNSEALED_REASON,
                      **{field: {"path": f"/private/{field}.json", "sha256": digest}
                         for field, digest in reference_digests.items()}}
        successor = {"run_id": operating_cells.C60_UNSEALED_RUN + 1, "run_attempt": 1,
                     "first_parent": operating_cells.C60_UNSEALED_MAIN, "source_sha": SUCCESSOR,
                     "source_workflow_sha256": workflow, "reusable_sha": reusable}
        descriptor["successor"] = successor
        operating_cells.validate_continuation_descriptor(descriptor, workflow, reusable)
        commit = {"sha": SUCCESSOR, "parents": [{"sha": successor["first_parent"]}]}
        operating_cells.validate_continuation_commit(commit, descriptor, SUCCESSOR, successor["run_id"], reusable)
        for field in ("unsealed_intake", "closed_renewal"):
            with self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    {key: value for key, value in descriptor.items() if key != field}, workflow, reusable)
        for drift in ({"first_parent": operating_cells.C60_TINY_FAILURE_MAIN},
                      {"run_id": operating_cells.C60_UNSEALED_RUN}, {"run_attempt": 2}):
            with self.subTest(drift=drift), self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    descriptor | {"successor": successor | drift}, workflow, reusable)

        run = graph["run"] | {"repository": {"id": 1103407173, "full_name": run_factory.SOURCE,
                "private": False, "owner": {"id": 54334171}},
            "referenced_workflows": [{"path": "ltn-it/modulix-validation/.github/workflows/"
                "collection-quality-profile-isolated.yml@" + reusable, "sha": reusable}]}
        inventory = {"total_count": len(graph["jobs"]), "jobs": graph["jobs"]}
        checks = [row | {"app": {"id": 15368, "slug": "github-actions"}} for row in graph["jobs"]
                  if row["id"] in operating_cells.C60_UNSEALED_CHECKS]
        self.assertEqual(operating_cells.c60_unsealed_native_projection(run, inventory, checks), graph)
        checks[-1] = checks[-1] | {"conclusion": "success"}
        with self.assertRaises(Denied):
            operating_cells.c60_unsealed_native_projection(run, inventory, checks)

    def test_closed_heartbeat_requires_the_bound_original_and_the_exact_next_push(self):
        fixtures = Path(__file__).with_name("fixtures")
        proof = json.loads((fixtures / "g06-c60-closed-heartbeat.json").read_bytes())
        self.assertEqual(operating_cells.validate_c60_closed_vm(proof, after_unsealed=True), proof)
        for value in (
            proof | {"previous_unsealed_intake_sha256": "0" * 64},
            proof | {"private_archive": proof["private_archive"] | {"manifest_sha256": "1" * 64}},
        ):
            with self.assertRaises(Denied):
                operating_cells.validate_c60_closed_vm(value, after_unsealed=True)
        with self.assertRaises(Denied):
            operating_cells.validate_c60_closed_vm(proof, renewed=True)

        workflow = operating_cells.C60_HEARTBEAT_WORKFLOW
        reusable = operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        successor = {"run_id": operating_cells.C60_HEARTBEAT_RUN + 1, "run_attempt": 1,
                     "first_parent": operating_cells.C60_HEARTBEAT_MAIN, "source_sha": SUCCESSOR,
                     "source_workflow_sha256": workflow, "reusable_sha": reusable}
        references = {field: {"path": f"/private/{field}.json", "sha256": digest} for field, digest in (
            ("qualification", operating_cells.FIFTY_SEVENTH_QUALIFICATION),
            ("failed_delivery", operating_cells.C60_PRELEASE_PROOF),
            ("pre_intake", operating_cells.C60_PRE_INTAKE_PROOF),
            ("closed_vm", operating_cells.C60_CLOSED_PROOF),
            ("closed_renewal", operating_cells.C60_RENEWED_PROOF),
            ("unsealed_intake", operating_cells.C60_UNSEALED_PROOF),
            ("closed_heartbeat", operating_cells.C60_HEARTBEAT_PROOF),
        )}
        descriptor = {"schema": 57, "reason": operating_cells.C60_CLOSED_REASON, "successor": successor} | references
        commit = {"sha": SUCCESSOR, "parents": [{"sha": successor["first_parent"]}]}
        operating_cells.validate_continuation_commit(commit, descriptor, SUCCESSOR, successor["run_id"], reusable)
        for field in ("unsealed_intake", "closed_heartbeat"):
            with self.subTest(field=field), self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    {key: value for key, value in descriptor.items() if key != field}, workflow, reusable)
        for drift in ({"first_parent": operating_cells.C60_UNSEALED_MAIN},
                      {"run_id": operating_cells.C60_HEARTBEAT_RUN}, {"run_attempt": 2}):
            with self.subTest(drift=drift), self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    descriptor | {"successor": successor | drift}, workflow, reusable)

    def test_closed_vm_revalidator_accepts_only_the_bound_bank_terminal_archive_and_gate(self):
        fixtures = Path(__file__).with_name("fixtures")
        closed = json.loads((fixtures / "g06-c60-closed-vm-terminal.json").read_bytes())
        operating_cells.validate_c60_closed_vm(closed)
        self._closed_failure(closed, operating=False)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0 and Path("/run/proof").is_dir(),
                         "requires private Root Linux proof directory")
    def test_closed_operating_failure_rejects_changed_archive_member_or_terminal(self):
        pins = operating_cells
        with tempfile.TemporaryDirectory(dir="/run/proof") as directory:
            closed = {
                "schema": 1, "state": pins.C60_OPERATING_CLOSED_REASON,
                "previous_operating_unsealed_intake_sha256": pins.C60_OPERATING_UNSEALED_PROOF,
                "native": {"run_id": pins.C60_OPERATING_CLOSED_RUN}, "catalogues": {},
                "retirement": {
                    "original_bootstrap": {"sha256": pins.C60_OPERATING_CLOSED_BOOTSTRAP,
                                           "path": "/previous/bootstrap.json", "device": 1, "inode": 2},
                    "original_bank": {"path": "/previous/ledger", "device": 1, "inode": 3,
                                      "state_file_device": 1, "state_file_inode": 4, "state_file_sha256": "a" * 64},
                    "entries": {},
                },
                "private_archive": {"path": directory}, "lease_id": "f" * 32,
                "instance_uuid": "fixture-vm", "host_ifindex": 42,
            }
            with mock.patch.object(pins, "C60_OPERATING_CLOSED_GRAPH", ledger.digest(closed["native"])):
                self._closed_failure(closed, operating=True)

            with tempfile.TemporaryDirectory(dir="/run/proof") as separate:
                observer = deepcopy(closed)
                del observer["previous_operating_unsealed_intake_sha256"]
                observer.update(state=pins.C60_OPERATING_OBSERVER_REASON,
                                previous_operating_closed_failure_sha256=pins.C60_OPERATING_CLOSED_PROOF,
                                native={"run_id": pins.C60_OPERATING_OBSERVER_RUN},
                                private_archive={"path": separate})
                observer["retirement"]["original_bootstrap"]["sha256"] = pins.C60_OPERATING_OBSERVER_BOOTSTRAP
                with mock.patch.object(pins, "C60_OPERATING_OBSERVER_GRAPH", ledger.digest(observer["native"])):
                    self._closed_failure(observer, operating=True)

            with tempfile.TemporaryDirectory(dir="/run/proof") as separate:
                result = deepcopy(closed)
                del result["previous_operating_unsealed_intake_sha256"]
                result.update(state=pins.C60_OPERATING_RESULT_REASON,
                              previous_operating_stop_sha256=pins.C60_OPERATING_STOP_PROOF,
                              native={"run_id": pins.C60_OPERATING_RESULT_RUN},
                              private_archive={"path": separate})
                result["retirement"]["original_bootstrap"]["sha256"] = pins.C60_OPERATING_RESULT_BOOTSTRAP
                with mock.patch.object(pins, "C60_OPERATING_RESULT_GRAPH", ledger.digest(result["native"])):
                    self._closed_failure(result, operating=True)

    def _closed_failure(self, closed, *, operating):
        retirement = closed["retirement"]
        bank = retirement["original_bank"]
        ref = retirement["original_bootstrap"]
        lease = closed["lease_id"]
        archive = Path(closed["private_archive"]["path"])
        source = operating_cells.C60_CLOSED_MAIN
        run = operating_cells.C60_CLOSED_RUN
        job = operating_cells.C60_CLOSED_CHECKS[0]
        reusable = operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        selector = "heavy/keycloak-heavy/ubuntu-24.04"
        observer = "previous_operating_closed_failure_sha256" in closed
        failed_result = "previous_operating_stop_sha256" in closed
        if failed_result:
            source = operating_cells.C60_OPERATING_RESULT_MAIN
            run = operating_cells.C60_OPERATING_RESULT_RUN
            job = operating_cells.C60_OPERATING_RESULT_CHECKS[0]
            reusable = operating_cells.C60_OPERATING_STOP_SUCCESSOR_REUSABLE
            selector = operating_cells.selector("failure")
        elif observer:
            source = operating_cells.C60_OPERATING_OBSERVER_MAIN
            run = operating_cells.C60_OPERATING_OBSERVER_RUN
            job = operating_cells.C60_OPERATING_OBSERVER_CHECKS[0]
            reusable = operating_cells.C60_OPERATING_CLOSED_SUCCESSOR_REUSABLE
            selector = operating_cells.selector("failure")
        elif operating:
            source = operating_cells.C60_OPERATING_CLOSED_MAIN
            run = operating_cells.C60_OPERATING_CLOSED_RUN
            job = operating_cells.C60_OPERATING_CLOSED_CHECKS[0]
            reusable = operating_cells.C60_OPERATING_UNSEALED_SUCCESSOR_REUSABLE
            selector = operating_cells.selector("failure")
        ifindex = closed["host_ifindex"]
        previous = {"schema": 57}
        descriptor = previous | {"successor": {"source_sha": source, "run_id": run, "reusable_sha": reusable}}
        old = SimpleNamespace(sha256=ref["sha256"], file_stamp=(ref["device"], ref["inode"]),
                              value={"ledger_path": bank["path"]})
        terminal = {"run_id": run, "job_id": job, "check_run_id": job, "source_sha": source,
                    "controller_sha": reusable, "run_attempt": 1, "conclusion": "failure"}
        if observer or failed_result:
            terminal["conclusion"] = "success"
        authorization = {"token_id_sha256": "a" * 64}
        baseline = {"baseline_sha256": "b" * 64, "policy_sha256": "c" * 64, "nft_table_handle": 111}
        deadline = 100
        target = "fence:" + lease
        effects = {operation: {"operation": operation, "target": target, "state": "verified", "at": time}
                   for time, operation in enumerate(("fence-create", "fence-renew", "fence-disable", "fence-remove"))}
        effects["fence-create"].update(host_api=baseline, fence={"host_ifindex": ifindex})
        effects["fence-renew"].update(target=target + ":" + authorization["token_id_sha256"], host_api_authorization={
            "baseline_sha256": baseline["baseline_sha256"], "host_ifindex": ifindex, "issued_boot_ns": 1,
            "allow_expires_at": deadline, "authorization_sha256": ledger.digest(authorization),
        })
        effects["fence-disable"]["host_api_withdrawal"] = {"baseline_sha256": baseline["baseline_sha256"]}
        record = {"state": "closed", "native_terminal": terminal, "owned_instance": {"uuid": "fixture-vm"},
                  "custody": {"instance_uuid": "fixture-vm"}, "policy_sha256": "d" * 64, "effects": effects,
                  "authorizations": [authorization], "identity": {"run_id": run, "caller_sha": source,
                                                                    "reusable_sha": reusable}}
        closed["native_terminal_sha256"] = ledger.digest(terminal)
        new_bank = "/new/ledger"
        old_store = mock.Mock(path=Path(bank["path"]))
        old_store.lease_ids.return_value = (lease,)
        old_store.read_policy.return_value = {"retention_seconds": 0, ledger.G06_NO_WAIT_MARKER: True}
        new_store = mock.Mock()
        new_store.lease_ids.return_value = new_store.host_api_claimants.return_value = ()
        config = mock.Mock()
        owner = SimpleNamespace(incus={"project": "project", "network": "bridge", "pool": "pool", "instance": "vm"},
                                creator_targets={"certificate-create": "certificate:old"},
                                engine_descriptor_bytes=ledger.canonical({"engine": {
                                    "storage_root": "/old/storage", "runroot": "/old/run"},
                                    "output_path": "/old/output", "context_path": "/old/context"}))
        admin = mock.Mock()
        admin.pool_volumes.return_value = []
        cleanup = mock.Mock()
        cleanup.closed_absence_snapshot.side_effect = lambda: {
            kind: cleanup.readback(kind) for kind in ("project", "bridge", "profile")
        }
        cleanup.readback.return_value = {"state": "absent_observed"}
        cleanup.certificates_absent.return_value = True

        cases = (
            (None, None), ("bank", "continuation-twenty-second-bank"),
            ("terminal", "continuation-twenty-third-native-cleanup"),
            ("archive", "continuation-closed-vm-archive-binding"),
            ("gate", "continuation-twelfth-host-fence-withdrawn"),
        )
        if operating:
            content = b"exit 23\n"
            member = archive / "stdout.log"
            manifest = {"schema": 1, "lease_id": lease, "kind": "custody-failure",
                        "members": {member.name: {"size": len(content), "sha256": hashlib.sha256(content).hexdigest()}}}
            for path, data in ((member, content), (archive / "manifest.json", ledger.canonical(manifest))):
                path.write_bytes(data)
                path.chmod(0o600)
            closed["private_archive"]["sha256"] = ledger.digest(manifest)
            retirement["closed_record_sha256"] = ledger.digest(record)
            fixed_proof = ledger.digest(closed)
            cases = ((None, None), ("terminal", "continuation-closed-vm-record"),
                     ("member", "post-engine-archive-member-drift"))
        original_file = run_factory.installation._file
        for fault, error in cases:
            with self.subTest(fault=fault):
                observed = deepcopy(record)
                if fault == "terminal":
                    observed["native_terminal"]["controller_sha"] = "0" * 40
                if operating:
                    observed_retirement, observed_closed = retirement, closed
                    if fault == "member":
                        member.write_bytes(b"exit 24\n")
                else:
                    # The older Heavy fixture exercises the inner terminal guard with a rebound record.
                    observed_retirement = retirement | {"closed_record_sha256": ledger.digest(observed)}
                    observed_closed = closed | {"retirement": observed_retirement}
                old_store.read.return_value = observed
                file_proof = SimpleNamespace(sha256="0" * 64 if fault == "bank" else bank["state_file_sha256"])
                stamp = (bank["state_file_device"], bank["state_file_inode"])
                if not operating:
                    manifest = {"lease_id": lease if fault != "archive" else "0" * 32, "kind": "custody-failure"}

                def read_file(path, _limit, **_kwargs):
                    if path == str(old_store.path / "state.json"):
                        return file_proof, b"", stamp
                    self.assertEqual(path, str(archive / "manifest.json"))
                    if operating:
                        return original_file(path, _limit, **_kwargs)
                    return mock.sentinel.archive_file, ledger.canonical(manifest), (1, 2)

                expected_exception = nullcontext() if error is None else self.assertRaisesRegex(Denied, error)
                verify_archive = mock.Mock(wraps=startup_retirement._verify_post_engine_archive if operating else None)
                patched = (
                    mock.patch.object(run_factory, "load_bootstrap", return_value=old),
                    mock.patch.object(run_factory, "_continuation_receipt", return_value=(descriptor, previous)),
                    mock.patch.object(run_factory, "_retired_original_entries", return_value=(None, config, {
                        "invocation": {"selector": selector}})),
                    mock.patch.object(run_factory.policy_registry, "load_registry"),
                    mock.patch.object(run_factory.preparation, "_config", return_value=(config, None, None)),
                    mock.patch.object(run_factory.installation, "_file", side_effect=read_file),
                    mock.patch.object(ledger, "_observe_historical_bank", return_value=nullcontext()),
                    mock.patch.object(ledger.Ledger, "_cleanup_complete"),
                    mock.patch.object(ledger.Ledger, "_owned_instance_deleted"),
                    mock.patch.object(ledger, "Ledger", side_effect=lambda path, **kwargs:
                                      nullcontext(old_store if path == bank["path"] else new_store)),
                    mock.patch.object(run_factory.cell_contract, "owned_cell_for_cleanup", return_value=owner),
                    mock.patch.object(startup_retirement, "_post_engine_archive_path", return_value=archive),
                    mock.patch.object(startup_retirement, "_post_engine_evidence_quota", return_value=nullcontext()),
                    mock.patch.object(startup_retirement, "_verify_post_engine_archive", verify_archive),
                    mock.patch.object(incus_admin, "RootIncusAdmin", return_value=admin),
                    mock.patch.object(incus_mutation, "RootIncusCleanup", return_value=cleanup),
                    mock.patch.object(network_fence, "_bound_policy"),
                    mock.patch.object(network_fence, "_removed_observed", return_value={"host_ifindex": ifindex}),
                    mock.patch.object(host_api_fence, "_bound", return_value=SimpleNamespace(sha256=baseline["policy_sha256"])),
                    mock.patch.object(host_api_fence, "_baseline", return_value=baseline),
                    mock.patch.object(host_api_fence, "_host", return_value=nullcontext()),
                    mock.patch.object(host_api_fence, "_readback", return_value=(111, 3, 0, deadline + (fault == "gate"))),
                    mock.patch.object(cleanup_storage, "_absent"),
                    mock.patch.object(engine_executor, "_slice_inactive"),
                )
                with ExitStack() as stack:
                    if operating:
                        pin = ("C60_OPERATING_RESULT_PROOF" if failed_result else
                               "C60_OPERATING_OBSERVER_PROOF" if observer else "C60_OPERATING_CLOSED_PROOF")
                        stack.enter_context(mock.patch.object(operating_cells, pin, fixed_proof))
                    else:
                        stack.enter_context(mock.patch.object(operating_cells, "C60_CLOSED_PROOF", ledger.digest(observed_closed)))
                        stack.enter_context(mock.patch.object(operating_cells, "C60_CLOSED_TERMINAL", ledger.digest(terminal)))
                    for patch in patched:
                        stack.enter_context(patch)
                    stack.enter_context(expected_exception)
                    successor = run_factory._revalidate_closed_vm(
                        observed_retirement, previous, new_bank, _descriptor()["successor"],
                        native_cleanup=True, latest_closed=observed_closed)
                    self.assertEqual(successor.retained_host_gate.canonical_record, ledger.canonical(record))
                    digest = closed["private_archive"]["sha256"] if operating else operating_cells.C60_CLOSED_ARCHIVE
                    verify_archive.assert_called_once_with(archive, manifest, digest)

    def test_closed_pre_engine_revalidator_binds_archive_bank_and_live_absence(self):
        pins = operating_cells
        closed = json.loads((Path(__file__).with_name("fixtures") /
                             "g06-c60-closed-acceptance-pre-engine.json").read_bytes())
        pins.validate_c60_closed_acceptance_pre_engine(closed)
        retirement = closed["retirement"]
        bank, ref = retirement["original_bank"], retirement["original_bootstrap"]
        lease, ifindex = closed["lease_id"], closed["host_ifindex"]
        run, source = pins.C60_ACCEPTANCE_PRE_ENGINE_RUN, pins.C60_ACCEPTANCE_PRE_ENGINE_MAIN
        job, reusable = pins.C60_ACCEPTANCE_PRE_ENGINE_CHECKS[0], pins.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        previous = {"schema": 57}
        descriptor = previous | {"successor": {"run_id": run, "source_sha": source, "reusable_sha": reusable}}
        old = SimpleNamespace(sha256=ref["sha256"], file_stamp=(ref["device"], ref["inode"]),
                              value={"ledger_path": bank["path"]})
        terminal = {"schema": 1, "repository": run_factory.SOURCE, "repository_id": 1103407173,
                    "run_id": run, "job_id": job, "check_run_id": job, "source_sha": source,
                    "controller_sha": reusable, "run_attempt": 1, "conclusion": "failure",
                    "completed_at": retirement["closed_at"] - 2, "observed_at": retirement["closed_at"] - 1,
                    "native_sha256": "a" * 64, "cell_sha256": "b" * 64}
        authorization = {"token_id_sha256": "c" * 64}
        baseline = {"baseline_sha256": "d" * 64, "policy_sha256": "e" * 64, "nft_table_handle": 111}
        deadline = terminal["completed_at"] - 1
        target = "fence:" + lease
        operations = ("context-publish", "engine-prepare", "slice-create", "fence-create", "fence-renew",
                      "fence-disable", "certificate-revoke", "fence-remove")
        effects = {name: {"operation": name, "target": target, "state": "verified", "at": when}
                   for when, name in enumerate(operations)}
        effects["fence-create"].update(host_api=baseline, fence={"host_ifindex": ifindex})
        effects["fence-renew"].update(target=target + ":" + authorization["token_id_sha256"],
            host_api_authorization={"baseline_sha256": baseline["baseline_sha256"], "host_ifindex": ifindex,
            "issued_boot_ns": 1, "allow_expires_at": deadline, "authorization_sha256": ledger.digest(authorization)})
        effects["fence-disable"]["host_api_withdrawal"] = {"baseline_sha256": baseline["baseline_sha256"]}
        archive = closed["private_archive"]
        readback = {"archive_sha256": archive["sha256"]}
        record = {"state": "closed", "closed_at": retirement["closed_at"], "native_terminal": terminal,
                  "effects": effects, "authorizations": [authorization], "policy_sha256": "f" * 64,
                  "cell_sha256": terminal["cell_sha256"], "partial_preparation_custody": {"pre_vm_retirement": readback},
                  "identity": {"run_id": run, "job_id": job, "check_run_id": job,
                               "caller_sha": source, "reusable_sha": reusable}}
        observed = closed | {"native_terminal_sha256": ledger.digest(terminal),
                             "retirement": retirement | {"closed_record_sha256": ledger.digest(record)}}
        old_store, new_store = mock.Mock(), mock.Mock()
        old_store.lease_ids.return_value = (lease,)
        old_store.read.return_value = record
        old_store.read_policy.return_value = {"retention_seconds": 0, ledger.G06_NO_WAIT_MARKER: True}
        new_store.lease_ids.return_value = new_store.host_api_claimants.return_value = ()
        registry, config, admin, cleanup = mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock()
        registry.select.return_value.ledger_path = bank["path"]
        owner = SimpleNamespace(incus={"project": "test-original", "network": "bridge", "pool": "pool"},
                                creator_targets={"certificate-create": "certificate:test"},
                                engine_descriptor_path="/original/engine.json",
                                engine_descriptor_bytes=ledger.canonical({"engine": {
                                    "storage_root": "/original/storage", "runroot": "/original/run"},
                                    "context_path": "/original/context", "output_path": "/original/output"}))
        cleanup.certificates_absent.return_value = True
        cleanup.certificate_inventory.return_value = SimpleNamespace(fingerprints=(), scope_sha256="scope",
                                                                     original_fingerprint="fingerprint")
        new_bank = "/new/ledger"
        selector = "application_acceptance/keycloak-application-acceptance/ubuntu-24.04"
        successor = _descriptor()["successor"]
        with ExitStack() as stack:
            for patch in (
                mock.patch.object(pins, "C60_ACCEPTANCE_PRE_ENGINE_PROOF", ledger.digest(observed)),
                mock.patch.object(pins, "C60_ACCEPTANCE_PRE_ENGINE_TERMINAL", ledger.digest(terminal)),
                mock.patch.object(run_factory.time, "time", return_value=retirement["closed_at"] + 1),
                mock.patch.object(run_factory, "load_bootstrap", return_value=old),
                mock.patch.object(run_factory, "_continuation_receipt", return_value=(descriptor, previous, {}, None)),
                mock.patch.object(run_factory, "_retired_original_entries",
                                  return_value=(retirement["entries"], config, {"invocation": {"selector": selector}})),
                mock.patch.object(policy_registry, "load_registry", return_value=registry),
                mock.patch.object(run_factory.preparation, "_config", return_value=(config, None, None)),
                mock.patch.object(ledger, "_observe_historical_bank", return_value=nullcontext()),
                mock.patch.object(ledger, "Ledger", side_effect=lambda path, **_:
                                  nullcontext(old_store if path == bank["path"] else new_store)),
                mock.patch.object(run_factory.installation, "_open_directory", return_value=42),
                mock.patch.object(run_factory.os, "close"),
                mock.patch.object(run_factory.cell_contract, "partial_preparation_owner", return_value=owner),
                mock.patch.object(startup_retirement, "private_archive_locator",
                                  return_value=(archive["path"], archive["sha256"])),
                mock.patch.object(startup_retirement, "archived_original"),
                mock.patch.object(incus_admin, "RootIncusAdmin", return_value=admin),
                mock.patch.object(incus_mutation, "RootPartialPreparationCleanup", return_value=cleanup),
                mock.patch.object(network_fence, "_bound_policy"),
                mock.patch.object(network_fence, "_removed_observed", return_value={"host_ifindex": ifindex}),
                mock.patch.object(cleanup_storage, "_absent"),
                mock.patch.object(engine_executor, "_slice_inactive"),
                mock.patch.object(host_api_fence, "_bound", return_value=SimpleNamespace(sha256=baseline["policy_sha256"])),
                mock.patch.object(host_api_fence, "_baseline", return_value=baseline),
                mock.patch.object(host_api_fence, "_host", return_value=nullcontext()),
            ):
                stack.enter_context(patch)
            for fault, error in (
                (None, None), ("bank-alias", "continuation-c60-acceptance-pre-engine-bank-alias"),
                ("bank-drift", "continuation-c60-acceptance-pre-engine-bank"),
                ("archive", "continuation-c60-acceptance-pre-engine-archive"),
                ("incus-presence", "continuation-fifth-native-resource-returned"),
                ("volume-presence", "continuation-c60-acceptance-pre-engine-volumes"),
                ("gate-drift", "continuation-twelfth-host-fence-withdrawn"),
            ):
                with self.subTest(fault=fault):
                    stamp = (bank["state_file_device"], bank["state_file_inode"])
                    state = SimpleNamespace(sha256="0" * 64 if fault == "bank-drift" else bank["state_file_sha256"])
                    inode = bank["inode"] + (fault != "bank-alias")
                    cleanup.readback.return_value = {
                        "state": "required_fields_match" if fault == "incus-presence" else "absent_observed"}
                    admin.pool_volumes.return_value = [{"project": owner.incus["project"]}] if fault == "volume-presence" else []
                    expected = nullcontext() if error is None else self.assertRaisesRegex(Denied, error)
                    with (
                        mock.patch.object(run_factory.os, "fstat", return_value=SimpleNamespace(
                            st_dev=bank["device"], st_ino=inode)),
                        mock.patch.object(run_factory.installation, "_file", return_value=(state, b"", stamp)),
                        mock.patch.object(startup_retirement, "readback_confirmed", return_value=fault != "archive") as check,
                        mock.patch.object(host_api_fence, "_readback",
                                          return_value=(111, 3, 0, deadline + (fault == "gate-drift"))),
                        expected,
                    ):
                        bound = run_factory._revalidate_closed_acceptance_pre_engine(observed, previous, new_bank, successor)
                        self.assertEqual(bound.retained_host_gate.canonical_record, ledger.canonical(record))
                        self.assertEqual(bound.retained_host_gate.source_identity, (run, source, reusable))
                        check.assert_called_once_with(archive["path"], lease, record, readback)

    def test_pre_engine_retained_gate_is_passed_through_older_origins(self):
        class ReachedOlderHistory(Exception):
            pass

        raw = _descriptor()["successor"]
        bank = "/new/ledger"
        boot = SimpleNamespace(value={"ledger_path": bank})
        previous = {"schema": 56}
        receipt = {"previous_qualification": previous}
        descriptor = {"schema": 57, "successor": raw, "closed_acceptance_pre_engine": {},
                      "closed_acceptance_renewal": {}, "closed_acceptance": {}}
        bound = run_factory._BoundSuccessor(ledger.canonical(raw), mock.sentinel.latest_gate)
        retired = {"retirement": {"original_bank": mock.sentinel.historical_bank}}
        for before in ({}, {"closed_acceptance_capture": {}}):
            with (
                self.subTest(before=before),
                mock.patch.object(run_factory, "_revalidate_fifty_seventh_prelease"),
                mock.patch.object(run_factory, "_c60_closed_vm_receipt", return_value=(retired, None)),
                mock.patch.object(run_factory, "_revalidate_closed_acceptance_pre_engine", return_value=bound) as pre_engine,
                mock.patch.object(run_factory, "_revalidate_closed_vm", return_value=bound) as by_vm,
                mock.patch.object(run_factory, "_fifty_seventh_retired_catalogues"),
                mock.patch.object(run_factory, "_revalidate_fifty_sixth_prelease", side_effect=ReachedOlderHistory) as sixth,
            ):
                with self.assertRaises(ReachedOlderHistory):
                    run_factory._continuation_origin_observations(boot, (descriptor | before, receipt, {}, None))
                pre_engine.assert_called_once_with(retired, receipt, bank, bound if before else raw)
                expected = [mock.call(retired["retirement"], receipt, bank, bound,
                    native_cleanup=True, latest_closed=retired)] * 2
                if before:
                    expected.insert(0, mock.call(retired["retirement"], receipt, bank, raw,
                        native_cleanup=True, latest_closed=retired))
                self.assertEqual(by_vm.call_args_list, expected)
                sixth.assert_called_once_with(previous, bank, raw, current_successor=bound)

    def _validate(self, value, native, previous):
        identities = {"runtime_lease_count": 0}
        with (
            mock.patch.object(operating_cells, "FIFTY_SEVENTH_QUALIFICATION",
                              ledger.digest(value)),
            mock.patch.object(operating_cells, "FIFTY_SEVENTH_GRAPH",
                              ledger.digest(native)),
            mock.patch.object(operating_cells, "_validate_fifty_sixth_qualification",
                              return_value=identities) as prior,
        ):
            result = operating_cells.validate_continuation_qualification(value)
        prior.assert_called_once_with(previous)
        return result

    def test_exact_published_pins_and_descriptor_parent(self):
        self.assertEqual(operating_cells.FIFTY_SEVENTH_MAIN,
                         "ac897084ac4c77f22b9683dcef1d18e65b03329a")
        self.assertEqual(operating_cells.FIFTY_SEVENTH_RUN, 48268208996)
        self.assertEqual(operating_cells.FIFTY_SEVENTH_CHECKS,
                         (148185324978, 148198364740))
        self.assertEqual(operating_cells.FIFTY_SEVENTH_GRAPH,
                         "7476c5dd4cac8b41f5e56489e5447beefd60c45637554c3066f658c25b49425d")
        self.assertEqual(operating_cells.FIFTY_SEVENTH_QUALIFICATION,
                         "cadec0a52a4873c8250e6ddf2a6db558941775fe141f58ee9474cf9ca7d3d11d")
        self.assertEqual(operating_cells.FIFTY_SEVENTH_DELIVERY_MAIN,
                         "957c18fe82f37da28f5426613fc418c52045ad6d")
        self.assertEqual(operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
                         "4d3747b86d39469aa10dd614014ede3ea1b3d33d")
        self.assertEqual(operating_cells.FIFTY_SEVENTH_SUCCESSOR_WORKFLOW,
                         "1c189aebc672e0dd6f5a38766aeb0ff0065d68482712f2c8301668deaf8eb568")
        descriptor = _descriptor()
        self.assertIs(operating_cells.validate_continuation_descriptor(
            descriptor, operating_cells.FIFTY_SEVENTH_SUCCESSOR_WORKFLOW,
            operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE), descriptor)
        operating_cells.validate_continuation_commit(
            {"sha": SUCCESSOR,
             "parents": [{"sha": operating_cells.FIFTY_SEVENTH_DELIVERY_MAIN}]},
            descriptor, SUCCESSOR, operating_cells.FIFTY_SEVENTH_RUN + 1,
            operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE)

    def test_descriptor_rejects_stale_parent_workflow_and_replay(self):
        for field, value, reason in (
            ("first_parent", operating_cells.FIFTY_SEVENTH_MAIN,
             "continuation-fifty-seventh-successor"),
            ("source_workflow_sha256", "3" * 64,
             "continuation-fifty-seventh-successor"),
            ("run_id", operating_cells.FIFTY_SEVENTH_RUN,
             "continuation-fifty-seventh-replay"),
        ):
            changed = deepcopy(_descriptor())
            changed["successor"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(Denied, reason):
                operating_cells.validate_continuation_descriptor(
                    changed, changed["successor"]["source_workflow_sha256"],
                    changed["successor"]["reusable_sha"])

    def test_schema56_descriptor_cannot_replay_schema57_evidence(self):
        changed = deepcopy(_descriptor())
        changed["schema"] = 56
        with self.assertRaisesRegex(Denied,
                                   "continuation-fifty-sixth-qualification"):
            operating_cells.validate_continuation_descriptor(
                changed, changed["successor"]["source_workflow_sha256"],
                changed["successor"]["reusable_sha"])

    def test_qualification_extends_only_the_intake_catalogue(self):
        value, native, previous = _qualification()
        self.assertEqual(self._validate(value, native, previous),
                         {"runtime_lease_count": 0})
        for mutation in ("missing", "extra-intake", "extra-config",
                         "wrong-intake-digest"):
            changed = deepcopy(value)
            if mutation == "missing":
                changed["catalogues"]["native_intake_catalogue"].pop(INTAKE_NAME)
            elif mutation == "extra-intake":
                changed["catalogues"]["native_intake_catalogue"]["9" * 64] = "a" * 64
            elif mutation == "extra-config":
                changed["catalogues"]["native_run_configuration_catalogue"]["b" * 64] = "c" * 64
            else:
                changed["catalogues"]["native_intake_catalogue"][INTAKE_NAME] = "d" * 64
            with self.subTest(mutation=mutation), self.assertRaisesRegex(
                    Denied, "continuation-fifty-seventh-catalogue-extension"):
                self._validate(changed, native, previous)

    def test_qualification_rejects_previous_schema_and_locator_drift(self):
        value, native, previous = _qualification()
        changed = deepcopy(value)
        changed["previous_qualification"]["schema"] = 55
        with self.assertRaisesRegex(Denied,
                                   "continuation-fifty-seventh-previous-schema"):
            self._validate(changed, native, changed["previous_qualification"])
        changed = deepcopy(value)
        changed["previous_bank"]["path"] = "/private/other/ledger"
        with self.assertRaisesRegex(Denied,
                                   "continuation-fifty-seventh-original-locators"):
            self._validate(changed, native, previous)

    def test_native_family_and_prelease_use_exact_c58_tuple(self):
        projected = object()
        with mock.patch.object(operating_cells, "_terminal_native_projection",
                               return_value=projected) as projection:
            self.assertIs(operating_cells.fifty_seventh_native_projection({}, {}, []),
                          projected)
        projection.assert_called_once_with(
            {}, {}, [], operating_cells.FIFTY_SEVENTH_REUSABLE,
            operating_cells.FIFTY_SEVENTH_GRAPH,
            operating_cells.FIFTY_SEVENTH_CHECKS,
            operating_cells.FIFTY_SEVENTH_MAIN)

        with mock.patch.object(
                run_factory, "_revalidate_sealed_intake_only_prelease") as validator:
            run_factory._revalidate_fifty_seventh_prelease(
                {"qualification": "c58"}, "/active-bank")
        validator.assert_called_once_with(
            {"qualification": "c58"}, "/active-bank", 56,
            operating_cells.FIFTY_SEVENTH_RUN,
            operating_cells.FIFTY_SEVENTH_MAIN,
            operating_cells.FIFTY_SEVENTH_REUSABLE,
            operating_cells.FIFTY_SEVENTH_CHECKS[0],
            "continuation-fifty-seventh")

    def test_current_catalogue_uses_schema57_direct_catalogues(self):
        retired = {"d" * 64: "e" * 64}
        qualified = (
            {"schema": 57},
            {"catalogues": {"native_run_configuration_catalogue": retired}},
            {},
            None,
        )
        current = object()
        with (
            mock.patch.object(run_factory, "_continuation_receipt",
                              return_value=qualified),
            mock.patch.object(run_factory, "_continuation_origin_absent"),
            mock.patch.object(run_factory.run_intake, "_directory_identity",
                              return_value=(41, 42)),
            mock.patch.object(run_factory.run_intake, "_entries",
                              return_value=set(retired)),
            mock.patch.object(run_factory.installation, "_open_directory",
                              return_value=current),
            mock.patch.object(run_factory, "_read_complete") as read_complete,
            mock.patch.object(run_factory.os, "close"),
        ):
            self.assertEqual(list(run_factory._current_configuration_catalogue(
                SimpleNamespace(value={}), object())), [])
        read_complete.assert_not_called()

    def test_c60_rechecks_only_the_bound_c59_history(self):
        descriptor = _descriptor()
        descriptor["successor"].update(
            run_id=48480656809,
            source_sha="863e6f7f830ee86cf1379a9cc7407443b6f89076",
            reusable_sha="4d3747b86d39469aa10dd614014ede3ea1b3d33d",
        )
        receipt, _, _ = _qualification()
        original = deepcopy(receipt["catalogues"])
        retired = run_factory._fifty_seventh_retired_catalogues(descriptor, receipt)
        for kind, name, digest in (
            ("native_intake_catalogue",
             "04fbfed45efcd7608c1655acc1e3c5afa432be30ad2945046c14eb7b5a190429",
             "37af950f3787c11db13ffa2b0aeab82b1d62b1c3a946125a1dd0269decdb18e2"),
            ("native_run_configuration_catalogue",
             "bbf8b5a00c4da95e83de9f621a1326329e5767f3330ccacc5ed34e44e37bc437",
             "f7bedad7173ae9aac407277f16ea76b3624ac7eb618ceeb80598ff9cd2967969"),
        ):
            with self.subTest(kind=kind):
                self.assertEqual(retired[kind], original[kind] | {name: digest})
                with (
                    mock.patch.object(run_factory.installation, "_open_directory", return_value=7),
                    mock.patch.object(run_factory.run_intake, "_directory_identity", return_value=(41, 42)),
                    mock.patch.object(run_factory.run_intake, "_entries", return_value=set(retired[kind])),
                    mock.patch.object(run_factory.os, "close"),
                    mock.patch.object(run_factory, "_fifth_retired_entry",
                                      side_effect=lambda path: retired[kind][path.name]) as read,
                ):
                    def observe_catalogue():
                        return run_factory._continuation_catalogue(
                            "/root-catalogue", {"directory_device": 41, "directory_inode": 42},
                            descriptor, "", {}, intake=kind == "native_intake_catalogue",
                            retired=retired[kind],
                        )

                    observe_catalogue()
                    self.assertIn(mock.call(Path("/root-catalogue") / name), read.call_args_list)
                    read.side_effect = lambda path: "0" * 64 if path.name == name else retired[kind][path.name]
                    with self.assertRaisesRegex(Denied, "continuation-fifth-retired-entry-drift"):
                        observe_catalogue()

        self.assertEqual(receipt["catalogues"], original)
        descriptor["successor"]["run_id"] += 1
        self.assertEqual(run_factory._fifty_seventh_retired_catalogues(descriptor, receipt), original)

    def test_origin_chain_checks_schema57_then_preserves_current_successor(self):
        catalogues = {
            "native_intake_catalogue": {},
            "native_run_configuration_catalogue": {},
        }
        receipt48 = {"schema": 48, "catalogues": catalogues}
        receipt50 = {"schema": 50, "retirement": {"catalogues": catalogues},
                     "previous_qualification": receipt48}
        receipt51 = {"schema": 51, "catalogues": catalogues,
                     "previous_qualification": receipt50}
        receipt52 = {"schema": 52, "retirement": {"catalogues": catalogues},
                     "previous_qualification": receipt51}
        receipt53 = {"schema": 53, "catalogues": catalogues,
                     "previous_qualification": receipt52}
        receipt54 = {"schema": 54, "retirement": {"catalogues": catalogues},
                     "previous_qualification": receipt53}
        receipt56 = {"schema": 56, "retirement": {"catalogues": catalogues},
                     "previous_qualification": receipt54}
        receipt57 = {"schema": 57, "catalogues": catalogues,
                     "previous_qualification": receipt56}
        successor = _descriptor()["successor"]
        current = run_factory._BoundSuccessor(ledger.canonical(successor), object())

        class EndOfRelevantChain(Exception):
            pass

        with (
            mock.patch.object(run_factory, "_revalidate_fifty_seventh_prelease") as c57,
            mock.patch.object(run_factory, "_revalidate_fifty_sixth_prelease",
                              return_value=current) as c56,
            mock.patch.object(run_factory, "_revalidate_fifty_fourth_prelease"),
            mock.patch.object(run_factory, "_revalidate_fifty_third_prelease"),
            mock.patch.object(run_factory, "_revalidate_fifty_second_prelease"),
            mock.patch.object(run_factory, "_revalidate_fifty_first_prelease"),
            mock.patch.object(run_factory, "_revalidate_fiftieth_prelease",
                              return_value=current) as c50,
            mock.patch.object(run_factory, "_revalidate_forty_eighth_prelease",
                              side_effect=EndOfRelevantChain) as c48,
            self.assertRaises(EndOfRelevantChain),
        ):
            run_factory._continuation_origin_observations(
                SimpleNamespace(value={"ledger_path": "/new/c59/ledger"}),
                ({"schema": 57, "successor": successor}, receipt57, {}, None))
        c57.assert_called_once_with(receipt57, "/new/c59/ledger")
        c56.assert_called_once_with(receipt56, "/new/c59/ledger", successor)
        c50.assert_called_once_with(
            receipt50, "/new/c59/ledger", successor, current_successor=current)
        c48.assert_called_once_with(
            receipt48, "/new/c59/ledger", successor, current_successor=current)

    def test_native_reader_uses_exact_c58_family(self):
        get = object()
        expected = object()
        with mock.patch.object(run_factory, "_terminal_family",
                               return_value=expected) as family:
            self.assertIs(run_factory._continuation_fifty_seventh_native(get),
                          expected)
        family.assert_called_once_with(
            get, operating_cells.FIFTY_SEVENTH_RUN,
            operating_cells.FIFTY_SEVENTH_CHECKS,
            operating_cells.fifty_seventh_native_projection)

    def test_schema57_observer_uses_current_lightweight_reader(self):
        who = SimpleNamespace(
            run_id=500, caller_sha="1" * 40, reusable_sha="3" * 40,
            job_id=502, check_run_id=503)
        origin = {
            "run_id": 500, "source_sha": "1" * 40,
            "reusable_sha": "3" * 40, "job_id": 500, "check_run_id": 501,
        }
        bootstrap = SimpleNamespace(value={
            "runtime": {"authentication_timeout_seconds": 90},
            "operating_continuation": {"schema": 57},
        })
        proof = SimpleNamespace(policy=object())
        configuration = SimpleNamespace(
            runtime_config_path="/private/configuration",
            runtime_config_sha256="f" * 64)
        observer = mock.Mock(return_value=(None, who, 60))
        native = mock.Mock()

        class PastObserverRouting(Exception):
            pass

        with (
            mock.patch.object(run_factory, "challenge_bootstrap",
                              return_value={"nonce": "4" * 64,
                                            "audience": "synthetic"}),
            mock.patch.object(runtime_rpc, "_authentication",
                              return_value={"nonce": "4" * 64, "token": "token",
                                            "api_token": "api-token"}),
            mock.patch.object(run_factory, "verify_bootstrap_native",
                              return_value=proof),
            mock.patch.object(run_factory, "find_existing_configuration",
                              return_value=configuration),
            mock.patch.object(run_factory, "require_bootstrap_observer_reader",
                              observer),
            mock.patch.object(run_factory, "require_bootstrap_native", native),
            mock.patch.object(run_factory, "read_configuration_origin",
                              return_value=origin),
            mock.patch.object(runtime_rpc, "_write"),
            mock.patch.object(runtime_rpc, "RuntimeRPC",
                              side_effect=PastObserverRouting),
            self.assertRaises(PastObserverRouting),
        ):
            runtime_rpc.BootstrapRuntimeRPC(
                "/private/bootstrap", "5" * 64)._observe(
                    object(), bootstrap, "heavy/keycloak-heavy/ubuntu-24.04",
                    "observe-profile")
        observer.assert_called_once()
        native.assert_not_called()

    def test_exact_read_only_evidence_binds_sealed_intake_and_empty_bank(self):
        evidence = json.loads((Path(__file__).parent / "fixtures"
            / "g06-c58-schema57-qualification-evidence.json").read_bytes())
        self.assertEqual(evidence["state"],
                         "C58_SCHEMA57_QUALIFICATION_OFFLINE_MATERIALIZED")
        self.assertEqual((evidence["github_writes"], evidence["host_writes"]),
                         (0, 0))
        self.assertEqual((evidence["bank"]["leases"], evidence["bank"]["tokens"]),
                         (0, 0))
        self.assertEqual(evidence["bank"]["challenges"], 2)
        self.assertEqual(evidence["catalogue_counts"],
                         {"configuration": 33, "intake": 44})
        self.assertEqual(evidence["sealed_intake"], {
            "catalogue_sha256": INTAKE_CATALOGUE,
            "device": 64517,
            "inode": 2231253,
            "intent_sha256": INTAKE_INTENT,
            "name": INTAKE_NAME,
            "seal_sha256": INTAKE_SEAL,
        })
        self.assertEqual(evidence["bank"]["state_sha256"], BANK_STATE)
        self.assertEqual(evidence["native_graph_sha256"],
                         operating_cells.FIFTY_SEVENTH_GRAPH)
        self.assertEqual(evidence["qualification_sha256"],
                         operating_cells.FIFTY_SEVENTH_QUALIFICATION)
        self.assertEqual(evidence["previous_qualification_sha256"],
                         operating_cells.FIFTY_SIXTH_QUALIFICATION)


if __name__ == "__main__":
    unittest.main()
