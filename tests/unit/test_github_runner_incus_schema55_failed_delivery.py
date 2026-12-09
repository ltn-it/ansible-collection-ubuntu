"""Schema-55 continuation for the exact closed C55 Heavy delivery failure."""

from contextlib import ExitStack, contextmanager, nullcontext
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock


FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))

from incus_lease_issuer import (host_api_fence, ledger, operating_cells, operating_custody,
                                run_factory, startup_retirement)
from incus_lease_issuer.identity import Denied, Identity


FIXTURE = (Path(__file__).resolve().parent / "fixtures" /
           "g06-c55-failed-delivery-before-capture-and-upload.json")
WORKFLOW = operating_cells.FIFTY_FIFTH_SUCCESSOR_WORKFLOW
REUSABLE = operating_cells.FIFTY_FIFTH_SUCCESSOR_REUSABLE
SUCCESSOR = "b" * 40


def _failed_delivery():
    value = {
        "schema": 1,
        "state": operating_cells.FIFTY_FIFTH_REASON,
        "previous_qualification_sha256": operating_cells.FIFTY_FOURTH_QUALIFICATION,
        "native_fifty_fifth": {
            "run": {
                "id": operating_cells.FIFTY_FIFTH_RUN,
                "head_sha": operating_cells.FIFTY_FIFTH_MAIN,
                "run_attempt": 1,
                "event": "push",
                "conclusion": "failure",
            },
            "jobs": ([{"id": job} for job in operating_cells.FIFTY_FIFTH_CHECKS]
                     + [{"id": 300000000000 + index} for index in range(22)]),
        },
        "origin": {
            "bootstrap": {
                "path": "/private/c55/bootstrap.json", "sha256": "1" * 64,
                "device": 51, "inode": 52,
            },
            "bank": {
                "path": "/private/c55/ledger", "device": 51, "inode": 53,
                "state_file_sha256": "2" * 64,
                "state_file_device": 51, "state_file_inode": 54, "generation": 85,
            },
            "entries": {
                "intake": {
                    "name": "3" * 64, "device": 51, "inode": 55,
                    "receipt_sha256": "4" * 64, "inventory_sha256": "5" * 64,
                },
                "configuration": {
                    "name": "6" * 64, "device": 51, "inode": 56,
                    "receipt_sha256": "7" * 64, "inventory_sha256": "8" * 64,
                },
            },
            "lease": {
                "id": operating_cells.FIFTY_FIFTH_LEASE,
                "state": "closed",
                "closed_record_sha256": operating_cells.FIFTY_FIFTH_CLOSED_RECORD,
                "cell_sha256": "a" * 64,
                "native_terminal_sha256": "b" * 64,
                "native_sha256": "c" * 64,
                "effect_count": 28,
                "cleanup_pair_count": 9,
                "engine_start": {
                    "capture_sha256": "d" * 64,
                    "exit_sha256": "e" * 64,
                    "evidence_sha256": "f" * 64,
                    "exit_code": 1,
                    "signal": None,
                },
                "upload_state": {
                    "custody_present": True,
                    "capture_receipt_sha256": None,
                    "upload_verification": None,
                    "uploaded_evidence": None,
                    "upload_transport": None,
                },
            },
        },
        "private_archive": {
            "kind": "custody-failure",
            "path": operating_cells.FIFTY_FIFTH_PRIVATE_ARCHIVE_PATH,
            "manifest_sha256": operating_cells.FIFTY_FIFTH_PRIVATE_ARCHIVE,
            "members": list(operating_cells.FIFTY_FIFTH_PRIVATE_ARCHIVE_MEMBERS),
        },
        "reconciliation": {
            "prior_record_sha256": operating_cells.FIFTY_FIFTH_RECONCILED_RECORD,
            "evidence_sha256": operating_cells.FIFTY_FIFTH_RECONCILIATION_EVIDENCE,
            "archive_path": operating_cells.FIFTY_FIFTH_RECONCILIATION_ARCHIVE_PATH,
            "archive_sha256": operating_cells.FIFTY_FIFTH_RECONCILIATION_ARCHIVE,
            "resource_absence_sha256": operating_cells.FIFTY_FIFTH_RESOURCE_ABSENCE,
            "verification_program_sha256": operating_cells.FIFTY_FIFTH_VERIFY_PROGRAM,
            "verification_receipt_sha256": operating_cells.FIFTY_FIFTH_VERIFY_RECEIPT,
        },
    }
    return value


def _descriptor(failed):
    return {
        "schema": 55,
        "reason": operating_cells.FIFTY_FIFTH_REASON,
        "qualification": {
            "path": "/private/c54-qualification.json",
            "sha256": operating_cells.FIFTY_FOURTH_QUALIFICATION,
        },
        "failed_delivery": {
            "path": "/private/c55-failed-delivery.json",
            "sha256": ledger.digest(failed),
        },
        "successor": {
            "source_sha": SUCCESSOR,
            "run_id": operating_cells.FIFTY_FIFTH_RUN + 1,
            "run_attempt": 1,
            "first_parent": operating_cells.FIFTY_FIFTH_MAIN,
            "source_workflow_sha256": WORKFLOW,
            "reusable_sha": REUSABLE,
        },
    }


@contextmanager
def _published(failed):
    with (
        mock.patch.object(operating_cells, "FIFTY_FIFTH_FAILED_DELIVERY",
                          ledger.digest(failed)),
        mock.patch.object(operating_cells, "FIFTY_FIFTH_GRAPH",
                          ledger.digest(failed["native_fifty_fifth"])),
        mock.patch.object(operating_cells, "FIFTY_FIFTH_CLOSED_RECORD",
                          failed["origin"]["lease"]["closed_record_sha256"]),
        mock.patch.object(operating_cells, "FIFTY_FIFTH_SUCCESSOR_WORKFLOW", WORKFLOW),
    ):
        yield


class Schema55DocumentTests(unittest.TestCase):
    def test_exact_known_native_tuple_and_published_final_pins(self):
        self.assertEqual(operating_cells.FIFTY_FIFTH_MAIN,
                         "007450474958cba2e2d1eb928ada6414d4e4fb6e")
        self.assertEqual(operating_cells.FIFTY_FIFTH_RUN, 48151299844)
        self.assertEqual(operating_cells.FIFTY_FIFTH_CHECKS,
                         (147784742089, 147803463614))
        self.assertEqual(operating_cells.FIFTY_FIFTH_GRAPH,
                         "0678041e72e9b3aa66a8238eae48c67cd20879c68f5711e99cf04646b94828bb")
        self.assertEqual(operating_cells.FIFTY_FIFTH_REUSABLE,
                         "4d3747b86d39469aa10dd614014ede3ea1b3d33d")
        self.assertEqual(operating_cells.FIFTY_FIFTH_CLOSED_RECORD,
                         "32a30cfbc089c04e398b85e4b1d19273a1b40f94e7ace91daf2436da6ea41fa8")
        self.assertEqual(operating_cells.FIFTY_FIFTH_PRIVATE_ARCHIVE,
                         "09f3a21d6656e559ee5c2a33d263b327c2359359408e2d812734926714014032")
        self.assertEqual(operating_cells.FIFTY_FIFTH_RECONCILIATION_ARCHIVE,
                         "6e157d6f50bd3b6b4a596fde675ec221183d9f5d0f3fcd8610b76c2791b04715")
        self.assertEqual(operating_cells.FIFTY_FIFTH_RESOURCE_ABSENCE,
                         "cdb70e9fa6903c2f1eebd12ce423fe13c4ca6c5436c0302923e26252f7011471")
        self.assertEqual(operating_cells.FIFTY_FIFTH_VERIFY_RECEIPT,
                         "3a4367bc8e079ced12cffbcf6e1afee78aee4f36957e6198a0e2c867b577a195")
        self.assertEqual(operating_cells.FIFTY_FIFTH_FAILED_DELIVERY,
                         "29c42f22c080a6fb28ddb8cddeb34e4a176db2170e31210df993069a311dea6c")
        self.assertEqual(operating_cells.FIFTY_FIFTH_SUCCESSOR_WORKFLOW,
                         "47ec84c88fa6fba902133a12cd233b6be5bc8804ec786720cdec9fb18834c25b")

    def test_canonical_failed_delivery_and_successor_are_accepted(self):
        raw = FIXTURE.read_bytes()
        failed = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(failed))
        self.assertEqual(ledger.digest(failed), operating_cells.FIFTY_FIFTH_FAILED_DELIVERY)
        self.assertIs(operating_cells.validate_fifty_fifth_failed_delivery(failed), failed)
        descriptor = _descriptor(failed)
        self.assertIs(operating_cells.validate_continuation_descriptor(
            descriptor, WORKFLOW, REUSABLE), descriptor)

    def test_noncanonical_closed_delivery_and_successor_fail_closed(self):
        failed = _failed_delivery()
        with self.assertRaisesRegex(Denied,
                                    "continuation-fifty-fifth-failed-delivery"):
            operating_cells.validate_fifty_fifth_failed_delivery(failed)
        with self.assertRaisesRegex(Denied,
                                    "continuation-fifty-fifth-delivery-binding"):
            operating_cells.validate_continuation_descriptor(
                _descriptor(failed), WORKFLOW, REUSABLE)

    def test_exact_closed_exit_one_failure_and_descriptor_are_accepted(self):
        failed = _failed_delivery()
        descriptor = _descriptor(failed)
        with _published(failed):
            self.assertIs(operating_cells.validate_fifty_fifth_failed_delivery(failed), failed)
            self.assertIs(operating_cells.validate_continuation_descriptor(
                descriptor, WORKFLOW, REUSABLE), descriptor)
            operating_cells.validate_continuation_commit(
                {"sha": SUCCESSOR,
                 "parents": [{"sha": operating_cells.FIFTY_FIFTH_MAIN}]},
                descriptor, SUCCESSOR, operating_cells.FIFTY_FIFTH_RUN + 1, REUSABLE)

    def test_altered_or_duplicate_evidence_is_rejected(self):
        failed = _failed_delivery()
        cases = []
        altered = deepcopy(failed)
        altered["origin"]["lease"]["engine_start"]["exit_code"] = 0
        cases.append(altered)
        duplicate_job = deepcopy(failed)
        duplicate_job["native_fifty_fifth"]["jobs"][-1]["id"] = (
            duplicate_job["native_fifty_fifth"]["jobs"][-2]["id"])
        cases.append(duplicate_job)
        duplicate_entry = deepcopy(failed)
        duplicate_entry["origin"]["entries"]["configuration"]["name"] = (
            duplicate_entry["origin"]["entries"]["intake"]["name"])
        cases.append(duplicate_entry)
        altered_reconciliation = deepcopy(failed)
        altered_reconciliation["reconciliation"]["archive_sha256"] = "0" * 64
        cases.append(altered_reconciliation)
        duplicate_archive_member = deepcopy(failed)
        duplicate_archive_member["private_archive"]["members"].append("original.json")
        cases.append(duplicate_archive_member)
        for candidate in cases:
            with self.subTest(candidate=candidate), _published(candidate), self.assertRaises(Denied):
                operating_cells.validate_fifty_fifth_failed_delivery(candidate)

    def test_schema55_uses_schema54_qualification_and_exact_delivery(self):
        failed = _failed_delivery()
        descriptor = _descriptor(failed)
        receipt = {"schema": 54}
        raw = ledger.canonical(receipt)
        bootstrap = {
            "operating_continuation": descriptor,
            "source_workflow_sha256": WORKFLOW,
            "source_identity": {"reusable_sha": REUSABLE},
        }
        with (
            _published(failed),
            mock.patch.object(run_factory.installation, "_file",
                              return_value=(SimpleNamespace(
                                  sha256=operating_cells.FIFTY_FOURTH_QUALIFICATION),
                                  raw, (51, 52))),
            mock.patch.object(run_factory.operating_cells,
                              "validate_continuation_qualification", return_value={}),
            mock.patch.object(run_factory, "_failed_delivery_receipt",
                              return_value=(failed, object(), object())) as reader,
        ):
            self.assertEqual(run_factory._continuation_receipt(bootstrap)[1], receipt)
        reader.assert_called_once_with(descriptor)


class Schema55RuntimeTests(unittest.TestCase):
    def test_native_family_uses_exact_c55_tuple(self):
        projected = object()
        with mock.patch.object(run_factory, "_terminal_family",
                               return_value=projected) as family:
            self.assertIs(run_factory._continuation_fifty_fifth_native(object()),
                          projected)
        family.assert_called_once_with(
            mock.ANY, operating_cells.FIFTY_FIFTH_RUN,
            operating_cells.FIFTY_FIFTH_CHECKS,
            operating_cells.fifty_fifth_native_projection)

    def test_catalogue_extends_schema54_once_and_rejects_duplicate(self):
        failed = _failed_delivery()
        receipt = {"retirement": {"catalogues": {
            "native_intake_catalogue": {"a" * 64: "b" * 64},
            "native_run_configuration_catalogue": {"c" * 64: "d" * 64},
        }}}
        with _published(failed):
            rows = run_factory._fifty_fifth_retired_catalogues(failed, receipt)
            self.assertEqual(rows["native_intake_catalogue"]
                             [failed["origin"]["entries"]["intake"]["name"]],
                             failed["origin"]["entries"]["intake"]["inventory_sha256"])
            self.assertEqual(rows["native_run_configuration_catalogue"]
                             [failed["origin"]["entries"]["configuration"]["name"]],
                             failed["origin"]["entries"]["configuration"]["inventory_sha256"])
            duplicate = deepcopy(receipt)
            duplicate["retirement"]["catalogues"]["native_intake_catalogue"][
                failed["origin"]["entries"]["intake"]["name"]] = "e" * 64
            with self.assertRaisesRegex(Denied, "continuation-fifty-fifth-entry-replay"):
                run_factory._fifty_fifth_retired_catalogues(failed, duplicate)

    def test_empty_successor_bank_is_checked_before_origin(self):
        failed = _failed_delivery()

        class StopAfterSuccessorBank(Exception):
            pass

        with (
            mock.patch.object(operating_cells, "validate_fifty_fifth_failed_delivery"),
            mock.patch.object(run_factory, "_require_fifty_fifth_successor_bank",
                              side_effect=StopAfterSuccessorBank) as empty,
            mock.patch.object(run_factory, "load_bootstrap") as load,
            self.assertRaises(StopAfterSuccessorBank),
        ):
            run_factory._revalidate_fifty_fifth_failed_delivery(
                failed, {"schema": 54}, "/private/c56/ledger",
                _descriptor(failed)["successor"])
        empty.assert_called_once_with(
            "/private/c56/ledger", failed["origin"]["bank"],
            _descriptor(failed)["successor"])
        load.assert_not_called()

    def test_successor_bank_accepts_empty_then_exact_prepared_records_for_later_reads(self):
        failed = _failed_delivery()
        successor = _descriptor(failed)["successor"]
        now = 1_800_000_000
        worker = ledger.Worker(uid=2101, runner_id=78, pid=12345, start_ticks=987654,
                               boot_id="12345678-1234-4234-8234-123456789abc")
        policy = {
            "custodian_ref": "synthetic-custodian-reference",
            "storage_ref": "synthetic-private-store-reference",
            "approval_ref": "synthetic-policy-reference-not-operating-acceptance",
            "retention_seconds": 3600,
            "max_lease_seconds": 1800,
        }
        with tempfile.TemporaryDirectory() as directory:
            bank = Path(directory).resolve() / "ledger"
            bank.mkdir(mode=0o700)
            ledger.Ledger.initialize(bank, owner_uid=os.getuid(), clock=lambda: now)
            actual_ledger = ledger.Ledger
            with (
                mock.patch.object(
                    run_factory.installation, "_open_directory",
                    side_effect=lambda path: os.open(
                        path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))),
                mock.patch.object(
                    run_factory.ledger, "Ledger",
                    side_effect=lambda path, clock=time.time: actual_ledger(
                        path, owner_uid=os.getuid(), clock=clock)),
            ):
                # The prepare boundary sees the new, still-empty C56 bank.
                run_factory._require_fifty_fifth_successor_bank(
                    str(bank), failed["origin"]["bank"], successor)
                with actual_ledger(bank, owner_uid=os.getuid(), clock=lambda: now) as store:
                    policy_sha = store.archive_policy(policy)
                    challenge = store.challenge(worker)
                    identity = Identity(
                        run_id=successor["run_id"], job_id=902, check_run_id=731,
                        runner_id=worker.runner_id, service_uid=worker.uid,
                        caller_sha=successor["source_sha"],
                        reusable_sha=successor["reusable_sha"], valid_until=now + 300,
                        token_id_sha256="d" * 64, audience=challenge["audience"])
                    store.prepare(challenge["nonce"], worker, identity,
                                  policy_sha256=policy_sha, cell_sha256="e" * 64,
                                  deadline=now + 120)
                # Configuration and observer origin revalidation both see the
                # exact authorized C56 lease and its Ledger-validated token.
                for _ in ("configuration", "observer"):
                    run_factory._require_fifty_fifth_successor_bank(
                        str(bank), failed["origin"]["bank"], successor)
                historical = dict(successor, source_sha=operating_cells.FIFTY_FIFTH_MAIN)
                with self.assertRaisesRegex(Denied, "continuation-original-or-unknown-lease"):
                    run_factory._require_fifty_fifth_successor_bank(
                        str(bank), failed["origin"]["bank"], historical)

    def test_prepared_successor_without_host_grant_keeps_retained_c55_deadline(self):
        failed = _failed_delivery()
        successor = _descriptor(failed)["successor"]
        now = 1_800_000_000
        worker = ledger.Worker(uid=2101, runner_id=78, pid=12345, start_ticks=987654,
                               boot_id="12345678-1234-4234-8234-123456789abc")
        policy = {
            "custodian_ref": "synthetic-custodian-reference",
            "storage_ref": "synthetic-private-store-reference",
            "approval_ref": "synthetic-policy-reference-not-operating-acceptance",
            "retention_seconds": 3600,
            "max_lease_seconds": 1800,
        }
        retained_lease = operating_cells.FIFTY_FIFTH_LEASE
        retained_identity = (
            operating_cells.FIFTY_FIFTH_RUN,
            operating_cells.FIFTY_FIFTH_MAIN,
            operating_cells.FIFTY_FIFTH_REUSABLE,
        )
        baseline = {
            "baseline_sha256": "a" * 64,
            "policy_sha256": "b" * 64,
            "boot_id": worker.boot_id,
            "host_netns_device": 61,
            "host_netns_inode": 62,
            "nft_table_handle": 111,
        }
        deadline = now + 600
        authorization = {
            "audience": "urn:unit:c55",
            "token_id_sha256": "c" * 64,
            "valid_until": deadline,
        }
        target = "fence:" + retained_lease
        retained_record = {
            "state": "closed",
            "identity": {
                "run_id": retained_identity[0],
                "caller_sha": retained_identity[1],
                "reusable_sha": retained_identity[2],
            },
            "authorizations": [authorization],
            "effects": {
                "create": {
                    "operation": "fence-create", "state": "verified",
                    "target": target, "at": 10,
                    "host_api": baseline, "fence": {"host_ifindex": 41},
                },
                "grant": {
                    "operation": "fence-renew", "state": "verified",
                    "target": target + ":" + authorization["token_id_sha256"], "at": 11,
                    "host_api_authorization": {
                        "baseline_sha256": baseline["baseline_sha256"],
                        "host_ifindex": 41,
                        "peer_ipv4": "10.250.23.2",
                        "issued_boot_ns": 1_000_000_000,
                        "authorization_sha256": ledger.digest(authorization),
                        "allow_expires_at": deadline,
                    },
                },
                "withdraw": {
                    "operation": "fence-disable", "state": "verified",
                    "target": target, "at": 12,
                    "host_api_withdrawal": {
                        "baseline_sha256": baseline["baseline_sha256"]},
                },
                "remove": {
                    "operation": "fence-remove", "state": "verified",
                    "target": target, "at": 13,
                },
            },
        }
        retained = run_factory._RetainedHostGate(
            canonical_record=ledger.canonical(retained_record),
            source_identity=retained_identity,
            lease_id=retained_lease,
            host_ifindex=41,
        )
        bound = run_factory._BoundSuccessor(ledger.canonical(successor), retained)
        fence_policy = SimpleNamespace(sha256=baseline["policy_sha256"])
        config = SimpleNamespace(
            host_api_fence_policy_path="/unit/host-api-fence.json",
            host_api_fence_policy_sha256=fence_policy.sha256,
        )

        with tempfile.TemporaryDirectory() as directory:
            bank = Path(directory).resolve() / "ledger"
            bank.mkdir(mode=0o700)
            ledger.Ledger.initialize(bank, owner_uid=os.getuid(), clock=lambda: now)
            actual_ledger = ledger.Ledger
            with actual_ledger(bank, owner_uid=os.getuid(), clock=lambda: now) as store:
                policy_sha = store.archive_policy(policy)
                challenge = store.challenge(worker)
                current = Identity(
                    run_id=successor["run_id"], job_id=902, check_run_id=731,
                    runner_id=worker.runner_id, service_uid=worker.uid,
                    caller_sha=successor["source_sha"],
                    reusable_sha=successor["reusable_sha"], valid_until=now + 300,
                    token_id_sha256="d" * 64, audience=challenge["audience"])
                store.prepare(challenge["nonce"], worker, current,
                              policy_sha256=policy_sha, cell_sha256="e" * 64,
                              deadline=now + 120)
            with (
                mock.patch.object(
                    run_factory.ledger, "Ledger",
                    side_effect=lambda path, clock=time.time: actual_ledger(
                        path, owner_uid=os.getuid(), clock=clock)),
                mock.patch.object(host_api_fence, "_bound", return_value=fence_policy),
                mock.patch.object(host_api_fence, "_host", return_value=nullcontext()),
                mock.patch.object(host_api_fence, "_baseline", return_value=baseline),
                mock.patch.object(
                    host_api_fence, "_readback",
                    return_value=(baseline["nft_table_handle"], 99, 0, deadline)) as readback,
            ):
                run_factory._twelfth_host_fence(
                    config, 41, str(bank), bound, original_lease=retained_lease)
            readback.assert_called_once_with(fence_policy)

            with actual_ledger(bank, owner_uid=os.getuid(), clock=lambda: now) as store:
                lease_id = store.lease_ids()[0]
                effect = store.begin(lease_id, "fence-create", "fence:" + lease_id)
                store.bind_fence(
                    lease_id, effect, policy_sha256="f" * 64,
                    boot_id=worker.boot_id, netns_device=51, netns_inode=52,
                    host_ifindex=99, peer_ifindex=100, nft_table_handle=222)
                store.bind_host_api_fence(
                    lease_id, effect, policy_sha256=baseline["policy_sha256"],
                    baseline_sha256=baseline["baseline_sha256"],
                    boot_id=worker.boot_id, host_netns_device=61,
                    host_netns_inode=62, nft_table_handle=baseline["nft_table_handle"])
                store.record(lease_id, effect, "verified", evidence_sha256="f" * 64)
            with (
                mock.patch.object(
                    run_factory.ledger, "Ledger",
                    side_effect=lambda path, clock=time.time: actual_ledger(
                        path, owner_uid=os.getuid(), clock=clock)),
                mock.patch.object(host_api_fence, "_bound", return_value=fence_policy),
                mock.patch.object(host_api_fence, "_host", return_value=nullcontext()),
                mock.patch.object(host_api_fence, "_baseline", return_value=baseline),
                mock.patch.object(
                    host_api_fence, "_readback",
                    return_value=(baseline["nft_table_handle"], 99, 0, deadline)) as readback,
            ):
                run_factory._twelfth_host_fence(
                    config, 41, str(bank), bound, original_lease=retained_lease)
            readback.assert_called_once_with(
                fence_policy, tuple_value=None, maximum_ms=5400000, allow_expiring=True)

            with actual_ledger(bank, owner_uid=os.getuid(), clock=lambda: now) as store:
                lease_id = store.lease_ids()[0]
                record = store.read(lease_id)
                archived = record["authorizations"][-1]
                grant_deadline = min(record["expires_at"], archived["valid_until"])
                renewal = store.begin(
                    lease_id, "fence-renew",
                    "fence:" + lease_id + ":" + archived["token_id_sha256"])
                store.bind_fence_authorization(
                    lease_id, renewal, authorization_sha256=ledger.digest(archived),
                    allow_expires_at=grant_deadline, issued_boot_ns=1_000_000_000,
                    expires_boot_ns=61_000_000_000)
                store.bind_host_api_authorization(
                    lease_id, renewal, baseline_sha256=baseline["baseline_sha256"],
                    host_ifindex=99, peer_ipv4="10.250.23.2",
                    authorization_sha256=ledger.digest(archived),
                    allow_expires_at=grant_deadline, issued_boot_ns=1_000_000_000,
                    expires_boot_ns=61_000_000_000)
            with (
                mock.patch.object(
                    run_factory.ledger, "Ledger",
                    side_effect=lambda path, clock=time.time: actual_ledger(
                        path, owner_uid=os.getuid(), clock=clock)),
                mock.patch.object(host_api_fence, "_bound", return_value=fence_policy),
                mock.patch.object(host_api_fence, "_host", return_value=nullcontext()),
                mock.patch.object(host_api_fence, "_baseline", return_value=baseline),
                mock.patch.object(
                    host_api_fence, "_readback",
                    return_value=(baseline["nft_table_handle"], 99, 0, deadline)),
            ):
                with self.assertRaisesRegex(
                        Denied, "continuation-twelfth-host-fence-read-drift"):
                    run_factory._twelfth_host_fence(
                        config, 41, str(bank), bound,
                        original_lease=retained_lease)

    def test_valid_closed_record_archive_and_catalogue_chain_are_revalidated(self):
        failed = _failed_delivery()
        previous = {"schema": 54}
        successor = _descriptor(failed)["successor"]
        old_bank = failed["origin"]["bank"]["path"]
        successor_bank = "/private/c56/ledger"
        terminal = {
            "run_id": operating_cells.FIFTY_FIFTH_RUN,
            "run_attempt": 1,
            "job_id": operating_cells.FIFTY_FIFTH_CHECKS[0],
            "check_run_id": operating_cells.FIFTY_FIFTH_CHECKS[0],
            "source_sha": operating_cells.FIFTY_FIFTH_MAIN,
            "controller_sha": operating_cells.FIFTY_FIFTH_REUSABLE,
            "conclusion": "failure",
            "native_sha256": "c" * 64,
            "observed_at": 1796763000,
        }
        engine_capture = {"run": operating_cells.FIFTY_FIFTH_RUN}
        engine_exit = {"exit_code": 1, "signal": None}
        record = {
            "state": "closed",
            "cell_sha256": "a" * 64,
            "native_terminal": terminal,
            "effects": {
                "engine": {
                    "operation": "engine-start", "state": "verified", "target": "engine",
                    "engine_capture": engine_capture, "engine_exit": engine_exit,
                    "evidence_sha256": "e" * 64,
                },
                "fence": {
                    "operation": "fence-create", "state": "verified", "target": "fence",
                    "fence": {"host_ifindex": 55},
                },
                "project-create": {
                    "operation": "project-create", "state": "verified", "target": "project",
                },
                "project-delete": {
                    "operation": "project-delete", "state": "verified", "target": "project",
                },
                "instance-stop": {
                    "operation": "instance-stop", "state": "verified", "target": "instance",
                    "reconciled": True,
                    "evidence_sha256": failed["reconciliation"]["evidence_sha256"],
                },
            },
            "custody": {},
        }
        projection = {key: terminal[key] for key in (
            "run_id", "job_id", "check_run_id", "conclusion", "native_sha256", "observed_at")}
        self.assertNotEqual(ledger.digest(terminal), ledger.digest(projection))
        expected = failed["origin"]["lease"]
        expected.update({
            "closed_record_sha256": ledger.digest(record),
            "cell_sha256": record["cell_sha256"],
            "native_terminal_sha256": ledger.digest(terminal),
            "native_sha256": terminal["native_sha256"],
            "effect_count": len(record["effects"]),
            "cleanup_pair_count": 1,
            "engine_start": {
                "capture_sha256": ledger.digest(engine_capture),
                "exit_sha256": ledger.digest(engine_exit),
                "evidence_sha256": "e" * 64,
                "exit_code": 1,
                "signal": None,
            },
        })
        old = SimpleNamespace(
            path=failed["origin"]["bootstrap"]["path"],
            sha256=failed["origin"]["bootstrap"]["sha256"],
            file_stamp=(failed["origin"]["bootstrap"]["device"],
                        failed["origin"]["bootstrap"]["inode"]),
            value={"ledger_path": old_bank},
        )
        descriptor54 = {"schema": 54, "successor": {
            "source_sha": operating_cells.FIFTY_FIFTH_MAIN,
            "run_id": operating_cells.FIFTY_FIFTH_RUN,
            "reusable_sha": operating_cells.FIFTY_FIFTH_REUSABLE,
        }}
        configuration = SimpleNamespace(
            registry_path="/private/registry.json", registry_sha256="1" * 64,
            preparation_config_path="/private/preparation.json",
            preparation_config_sha256="2" * 64,
        )
        config = SimpleNamespace()
        owner = SimpleNamespace()
        store = mock.MagicMock(path=Path(old_bank))
        store.__enter__.return_value = store
        store.lease_ids.return_value = (operating_cells.FIFTY_FIFTH_LEASE,)
        store.read.return_value = record
        store._transaction.return_value = nullcontext({
            "generation": failed["origin"]["bank"]["generation"],
            "leases": {operating_cells.FIFTY_FIFTH_LEASE: {}},
        })
        state_proof = SimpleNamespace(sha256=failed["origin"]["bank"]["state_file_sha256"])
        state_stamp = (failed["origin"]["bank"]["state_file_device"],
                       failed["origin"]["bank"]["state_file_inode"], 0, 0, 0, 0, 0)
        archive = Path(failed["private_archive"]["path"])
        manifest = {
            "kind": "custody-failure",
            "lease_id": operating_cells.FIFTY_FIFTH_LEASE,
            "members": {name: {"size": 1, "sha256": "0" * 64}
                        for name in failed["private_archive"]["members"]},
        }
        reconciliation_archive = Path(failed["reconciliation"]["archive_path"])
        reconciliation_manifest = {
            "kind": "observed-instance-stop",
            "lease_id": operating_cells.FIFTY_FIFTH_LEASE,
            "members": {"stop-readback.json": {"size": 1, "sha256": "1" * 64}},
        }

        def read_file(path, maximum, *, private, keep=False):
            self.assertTrue(private)
            if path == old_bank + "/state.json":
                return state_proof, b"", state_stamp
            if path == str(archive / "manifest.json"):
                self.assertTrue(keep)
                return SimpleNamespace(sha256="3" * 64), ledger.canonical(manifest), (61, 62)
            if path == str(reconciliation_archive / "manifest.json"):
                self.assertTrue(keep)
                return (SimpleNamespace(sha256="4" * 64),
                        ledger.canonical(reconciliation_manifest), (63, 64))
            self.fail(path)

        with ExitStack() as stack:
            stack.enter_context(_published(failed))
            empty = stack.enter_context(mock.patch.object(
                run_factory, "_require_fifty_fifth_successor_bank"))
            stack.enter_context(mock.patch.object(run_factory, "load_bootstrap", return_value=old))
            stack.enter_context(mock.patch.object(
                run_factory, "_continuation_receipt",
                return_value=(descriptor54, previous, {}, None)))
            stack.enter_context(mock.patch.object(
                run_factory, "_retired_original_entries",
                return_value=({}, configuration, {
                    "invocation": {"selector": "heavy/keycloak-heavy/ubuntu-24.04"}})))
            stack.enter_context(mock.patch.object(
                run_factory.policy_registry, "load_registry", return_value=object()))
            stack.enter_context(mock.patch.object(
                run_factory.preparation, "_config", return_value=(config, None, None)))
            stack.enter_context(mock.patch.object(
                ledger, "_observe_historical_bank", return_value=nullcontext()))
            stack.enter_context(mock.patch.object(ledger, "Ledger", return_value=store))
            stack.enter_context(mock.patch.object(
                run_factory.installation, "_file", side_effect=read_file))
            stack.enter_context(mock.patch.object(operating_custody, "_terminal_record"))
            stack.enter_context(mock.patch.object(ledger.Ledger, "_cleanup_complete"))
            stack.enter_context(mock.patch.object(ledger.Ledger, "_owned_instance_deleted"))
            stack.enter_context(mock.patch.object(
                run_factory.cell_contract, "owned_cell_for_cleanup", return_value=owner))
            stack.enter_context(mock.patch.object(
                startup_retirement, "_post_engine_archive_path", return_value=archive))
            stack.enter_context(mock.patch.object(
                startup_retirement, "_post_engine_evidence_quota", return_value=nullcontext()))
            verifier = stack.enter_context(mock.patch.object(
                startup_retirement, "_verify_post_engine_archive"))
            absence = stack.enter_context(mock.patch.object(
                run_factory, "_revalidate_fifty_fifth_absence"))
            result = run_factory._revalidate_fifty_fifth_failed_delivery(
                failed, previous, successor_bank, successor)

        self.assertIsInstance(result, run_factory._BoundSuccessor)
        empty.assert_called_once_with(successor_bank, failed["origin"]["bank"], successor)
        self.assertEqual(verifier.call_args_list, [
            mock.call(archive, manifest, failed["private_archive"]["manifest_sha256"]),
            mock.call(reconciliation_archive, reconciliation_manifest,
                      failed["reconciliation"]["archive_sha256"]),
        ])
        absence.assert_called_once()

    def test_origin_preserves_c55_bound_successor_through_older_history(self):
        failed = _failed_delivery()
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
        successor = _descriptor(failed)["successor"]
        current = run_factory._BoundSuccessor(ledger.canonical(successor), object())
        historical = run_factory._BoundSuccessor(ledger.canonical(successor), object())

        class EndOfRelevantChain(Exception):
            pass

        with (
            mock.patch.object(run_factory, "_failed_delivery_receipt",
                              return_value=(failed, object(), object())),
            mock.patch.object(run_factory, "_revalidate_fifty_fifth_failed_delivery",
                              return_value=current),
            mock.patch.object(run_factory, "_fifty_fifth_retired_catalogues",
                              return_value=catalogues),
            mock.patch.object(run_factory, "_revalidate_fifty_fourth_prelease"),
            mock.patch.object(run_factory, "_revalidate_fifty_third_prelease"),
            mock.patch.object(run_factory, "_revalidate_fifty_second_prelease"),
            mock.patch.object(run_factory, "_revalidate_fifty_first_prelease"),
            mock.patch.object(run_factory, "_revalidate_fiftieth_prelease",
                              return_value=historical) as c50,
            mock.patch.object(run_factory, "_revalidate_forty_eighth_prelease",
                              side_effect=EndOfRelevantChain) as c48,
            self.assertRaises(EndOfRelevantChain),
        ):
            run_factory._continuation_origin_observations(
                SimpleNamespace(value={"ledger_path": "/private/c56/ledger"}),
                ({"schema": 55, "successor": successor}, receipt54, {}, None))
        c50.assert_called_once_with(
            receipt50, "/private/c56/ledger", successor, current_successor=current)
        c48.assert_called_once_with(
            receipt48, "/private/c56/ledger", successor, current_successor=current)


if __name__ == "__main__":
    unittest.main()
