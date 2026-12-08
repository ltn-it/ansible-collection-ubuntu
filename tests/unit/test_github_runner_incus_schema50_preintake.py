"""Schema-50 continuation for the exact C50 before-intake failure."""

import os
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))

from incus_lease_issuer import ledger, operating_cells, run_factory, runtime_rpc
from incus_lease_issuer.identity import Denied, Identity


WORKFLOW = "374a272832e899dfeda45115c2050948539414fb8a010cc717caa12803312f3e"
SUCCESSOR = "b" * 40


def _previous():
    return {
        "schema": 48,
        "catalogues": {
            "native_intake_catalogue": {"1" * 64: "2" * 64},
            "native_run_configuration_catalogue": {"3" * 64: "4" * 64},
        },
    }


def _failed(previous):
    return {
        "previous_qualification_sha256": ledger.digest(previous),
        "origin": {
            "entries": {
                "intake": {"name": "5" * 64, "inventory_sha256": "6" * 64},
                "configuration": {"name": "7" * 64, "inventory_sha256": "8" * 64},
            },
        },
        "native_forty_ninth": {"fixture": "forty-ninth"},
    }


def _qualification():
    previous = _previous()
    failed = _failed(previous)
    catalogues = {
        "native_intake_catalogue": previous["catalogues"]["native_intake_catalogue"]
        | {failed["origin"]["entries"]["intake"]["name"]:
           failed["origin"]["entries"]["intake"]["inventory_sha256"]},
        "native_run_configuration_catalogue":
            previous["catalogues"]["native_run_configuration_catalogue"]
            | {failed["origin"]["entries"]["configuration"]["name"]:
               failed["origin"]["entries"]["configuration"]["inventory_sha256"]},
    }
    return {
        "schema": 50,
        "purpose": operating_cells.FIFTIETH_REASON,
        "native_fiftieth": {"fixture": "fiftieth"},
        "previous_qualification": previous,
        "previous_failed_delivery": failed,
        "retirement": {
            "original_bootstrap": {
                "path": "/private/c50/bootstrap.json",
                "sha256": operating_cells.FIFTIETH_BOOTSTRAP,
                "device": 41,
                "inode": 42,
            },
            "original_bank": {
                "path": "/private/c50/ledger",
                "device": 41,
                "inode": 43,
                "state_file_sha256": "9" * 64,
            },
            "catalogues": catalogues,
        },
    }


def _descriptor():
    return {
        "schema": 50,
        "reason": operating_cells.FIFTIETH_REASON,
        "qualification": {
            "path": "/private/c50-qualification.json",
            "sha256": operating_cells.FIFTIETH_QUALIFICATION,
        },
        "successor": {
            "source_sha": SUCCESSOR,
            "run_id": operating_cells.FIFTIETH_RUN + 1,
            "run_attempt": 1,
            "first_parent": operating_cells.FIFTIETH_MAIN,
            "source_workflow_sha256": WORKFLOW,
            "reusable_sha": operating_cells.FIFTIETH_SUCCESSOR_REUSABLE,
        },
    }


class Schema50PreIntakeTests(unittest.TestCase):
    def test_exact_c50_and_c51_publication_pins(self):
        self.assertEqual(operating_cells.FIFTIETH_MAIN,
                         "e4bf1bb0f28f257abd565f30346ec1dd6e606760")
        self.assertEqual(operating_cells.FIFTIETH_RUN, 47887997504)
        self.assertEqual(operating_cells.FIFTIETH_CHECKS,
                         (146879833333, 146895550834))
        self.assertEqual(operating_cells.FIFTIETH_GRAPH,
                         "bfb09c7e7361719405ce48c892a59b5061d45abe73844dfeaa2285e0dfc28b31")
        self.assertEqual(operating_cells.FIFTIETH_QUALIFICATION,
                         "42af14a758a2293ee1ac95aa27b4b2e3560ef7d99699c6f0f4768fd6960d8346")
        self.assertEqual(operating_cells.FIFTIETH_SUCCESSOR_WORKFLOW, WORKFLOW)
        with self.assertRaises(Denied):
            operating_cells.validate_continuation_descriptor(
                _descriptor(), "a" * 64, operating_cells.FIFTIETH_SUCCESSOR_REUSABLE)

    def test_published_descriptor_requires_exact_parent_run_and_caller(self):
        descriptor = _descriptor()
        self.assertIs(operating_cells.validate_continuation_descriptor(
            descriptor, WORKFLOW, operating_cells.FIFTIETH_SUCCESSOR_REUSABLE), descriptor)
        operating_cells.validate_continuation_commit(
            {"sha": SUCCESSOR, "parents": [{"sha": operating_cells.FIFTIETH_MAIN}]},
            descriptor, SUCCESSOR, operating_cells.FIFTIETH_RUN + 1,
            operating_cells.FIFTIETH_SUCCESSOR_REUSABLE)
        for field, value in (("first_parent", "c" * 40),
                             ("run_id", operating_cells.FIFTIETH_RUN)):
            changed = deepcopy(descriptor)
            changed["successor"][field] = value
            with self.subTest(field=field), self.assertRaises(Denied):
                operating_cells.validate_continuation_descriptor(
                    changed, WORKFLOW, operating_cells.FIFTIETH_SUCCESSOR_REUSABLE)

    def test_qualification_accepts_only_c49_catalogues_without_c50_addition(self):
        qualification = _qualification()
        identities = {"runtime_lease_count": 0}
        patches = (
            mock.patch.object(operating_cells, "FIFTIETH_QUALIFICATION",
                              ledger.digest(qualification)),
            mock.patch.object(operating_cells, "FIFTIETH_GRAPH",
                              ledger.digest(qualification["native_fiftieth"])),
            mock.patch.object(operating_cells, "_validate_forty_eighth_qualification",
                              return_value=identities),
            mock.patch.object(operating_cells, "validate_forty_ninth_failed_delivery"),
        )
        with patches[0], patches[1], patches[2] as previous, patches[3] as failed:
            self.assertEqual(
                operating_cells.validate_continuation_qualification(qualification), identities)
        previous.assert_called_once_with(qualification["previous_qualification"])
        failed.assert_called_once_with(qualification["previous_failed_delivery"])

        changed = deepcopy(qualification)
        changed["retirement"]["catalogues"]["native_intake_catalogue"]["a" * 64] = "b" * 64
        with (
            mock.patch.object(operating_cells, "FIFTIETH_QUALIFICATION", ledger.digest(changed)),
            mock.patch.object(operating_cells, "FIFTIETH_GRAPH",
                              ledger.digest(changed["native_fiftieth"])),
            mock.patch.object(operating_cells, "_validate_forty_eighth_qualification",
                              return_value=identities),
            mock.patch.object(operating_cells, "validate_forty_ninth_failed_delivery"),
            self.assertRaisesRegex(Denied, "continuation-fiftieth-no-native-intake"),
        ):
            operating_cells.validate_continuation_qualification(changed)

    def test_previous_catalogue_projection_rejects_replayed_c49_entry(self):
        previous = _previous()
        failed = _failed(previous)
        previous["catalogues"]["native_intake_catalogue"][
            failed["origin"]["entries"]["intake"]["name"]] = "f" * 64
        failed["previous_qualification_sha256"] = ledger.digest(previous)
        with (
            mock.patch.object(operating_cells, "validate_forty_ninth_failed_delivery"),
            self.assertRaisesRegex(Denied, "continuation-fiftieth-previous-entry-replay"),
        ):
            operating_cells.fiftieth_previous_catalogues(previous, failed)

    def test_prelease_revalidation_authenticates_c50_but_binds_current_c51_successor(self):
        receipt = _qualification()
        historical_successor = {
            "source_sha": operating_cells.FIFTIETH_MAIN,
            "run_id": operating_cells.FIFTIETH_RUN,
            "reusable_sha": operating_cells.FIFTIETH_REUSABLE,
        }
        current_successor = _descriptor()["successor"]
        descriptor = {"schema": 49, "successor": historical_successor}
        original = SimpleNamespace(
            path=receipt["retirement"]["original_bootstrap"]["path"],
            sha256=receipt["retirement"]["original_bootstrap"]["sha256"],
            value={"operating_continuation": descriptor},
        )
        historical_bound = run_factory._BoundSuccessor(
            ledger.canonical(historical_successor), object())
        current_bound = run_factory._BoundSuccessor(
            ledger.canonical(current_successor), object())
        with (
            mock.patch.object(run_factory, "_revalidate_prelease_origin") as prelease,
            mock.patch.object(run_factory, "load_bootstrap", return_value=original),
            mock.patch.object(run_factory, "_continuation_receipt",
                              return_value=(descriptor, receipt["previous_qualification"], {}, None)),
            mock.patch.object(run_factory, "_failed_delivery_receipt",
                              return_value=(receipt["previous_failed_delivery"], object(), object())),
            mock.patch.object(run_factory, "_revalidate_forty_ninth_failed_delivery",
                              return_value=historical_bound) as c49,
        ):
            self.assertIs(run_factory._revalidate_fiftieth_prelease(
                receipt, "/new/ledger", current_successor,
                current_successor=current_bound), current_bound)
        prelease.assert_called_once()
        self.assertEqual(prelease.call_args.args[1:5],
                         ("/new/ledger", 49, operating_cells.FIFTIETH_RUN,
                          operating_cells.FIFTIETH_MAIN))
        c49.assert_called_once_with(
            receipt["previous_failed_delivery"], receipt["previous_qualification"],
            "/new/ledger", current_successor, current_successor=current_bound)

    def test_prelease_bound_successor_accepts_real_c51_lease_and_rejects_c50_identity(self):
        receipt = _qualification()
        historical_successor = {
            "source_sha": operating_cells.FIFTIETH_MAIN,
            "run_id": operating_cells.FIFTIETH_RUN,
            "reusable_sha": operating_cells.FIFTIETH_REUSABLE,
        }
        current_successor = _descriptor()["successor"]
        descriptor = {"schema": 49, "successor": historical_successor}
        original = SimpleNamespace(
            path=receipt["retirement"]["original_bootstrap"]["path"],
            sha256=receipt["retirement"]["original_bootstrap"]["sha256"],
            value={"operating_continuation": descriptor},
        )

        def bind_current(_failed, _previous, _bank, successor):
            return run_factory._BoundSuccessor(ledger.canonical(successor), object())

        with (
            mock.patch.object(run_factory, "_revalidate_prelease_origin"),
            mock.patch.object(run_factory, "load_bootstrap", return_value=original),
            mock.patch.object(run_factory, "_continuation_receipt",
                              return_value=(descriptor, receipt["previous_qualification"], {}, None)),
            mock.patch.object(run_factory, "_failed_delivery_receipt",
                              return_value=(receipt["previous_failed_delivery"], object(), object())),
            mock.patch.object(run_factory, "_revalidate_forty_ninth_failed_delivery",
                              side_effect=bind_current),
        ):
            bound = run_factory._revalidate_fiftieth_prelease(
                receipt, "/new/ledger", current_successor)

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
            with ledger.Ledger(bank, owner_uid=os.getuid(), clock=lambda: now) as store:
                policy_sha = store.archive_policy(policy)
                challenge = store.challenge(worker)
                identity = Identity(
                    run_id=current_successor["run_id"], job_id=902, check_run_id=731,
                    runner_id=worker.runner_id, service_uid=worker.uid,
                    caller_sha=current_successor["source_sha"],
                    reusable_sha=current_successor["reusable_sha"], valid_until=now + 300,
                    token_id_sha256="d" * 64, audience=challenge["audience"])
                store.prepare(challenge["nonce"], worker, identity,
                              policy_sha256=policy_sha, cell_sha256="e" * 64,
                              deadline=now + 120)
            actual_ledger = ledger.Ledger
            with mock.patch.object(
                    run_factory.ledger, "Ledger",
                    side_effect=lambda path, clock: actual_ledger(
                        path, owner_uid=os.getuid(), clock=clock)):
                run_factory._require_continuation_bank(str(bank), bound)
                historical = run_factory._BoundSuccessor(
                    ledger.canonical(historical_successor), object())
                with self.assertRaisesRegex(Denied, "continuation-original-or-unknown-lease"):
                    run_factory._require_continuation_bank(str(bank), historical)

    def test_native_family_uses_exact_c50_run_checks_and_projection(self):
        get = object()
        expected = object()
        with mock.patch.object(run_factory, "_terminal_family", return_value=expected) as family:
            self.assertIs(run_factory._continuation_fiftieth_native(get), expected)
        family.assert_called_once_with(
            get, operating_cells.FIFTIETH_RUN, operating_cells.FIFTIETH_CHECKS,
            operating_cells.fiftieth_native_projection)

    def test_schema50_observer_uses_current_lightweight_reader(self):
        who = SimpleNamespace(run_id=500, caller_sha="1" * 40, reusable_sha="3" * 40,
                              job_id=502, check_run_id=503)
        origin = {"run_id": 500, "source_sha": "1" * 40, "reusable_sha": "3" * 40,
                  "job_id": 500, "check_run_id": 501}
        bootstrap = SimpleNamespace(value={"runtime": {"authentication_timeout_seconds": 90},
                                           "operating_continuation": {"schema": 50}})
        proof = SimpleNamespace(policy=object())
        configuration = SimpleNamespace(runtime_config_path="/private/configuration",
                                        runtime_config_sha256="f" * 64)
        observer = mock.Mock(return_value=(None, who, 60))
        native = mock.Mock()

        class PastObserverRouting(Exception):
            pass

        with (
            mock.patch.object(run_factory, "challenge_bootstrap",
                              return_value={"nonce": "4" * 64, "audience": "synthetic"}),
            mock.patch.object(runtime_rpc, "_authentication",
                              return_value={"nonce": "4" * 64, "token": "token",
                                            "api_token": "api-token"}),
            mock.patch.object(run_factory, "verify_bootstrap_native", return_value=proof),
            mock.patch.object(run_factory, "find_existing_configuration",
                              return_value=configuration),
            mock.patch.object(run_factory, "require_bootstrap_observer_reader", observer),
            mock.patch.object(run_factory, "require_bootstrap_native", native),
            mock.patch.object(run_factory, "read_configuration_origin", return_value=origin),
            mock.patch.object(runtime_rpc, "_write"),
            mock.patch.object(runtime_rpc, "RuntimeRPC", side_effect=PastObserverRouting),
            self.assertRaises(PastObserverRouting),
        ):
            runtime_rpc.BootstrapRuntimeRPC("/private/bootstrap", "5" * 64)._observe(
                object(), bootstrap, "heavy/keycloak-heavy/ubuntu-24.04", "observe-profile")
        observer.assert_called_once()
        native.assert_not_called()


if __name__ == "__main__":
    unittest.main()
