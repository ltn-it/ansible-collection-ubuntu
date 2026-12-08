"""Schema-54 exact C54 before-intake successor."""

import json
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))

from incus_lease_issuer import ledger, operating_cells, run_factory, runtime_rpc
from incus_lease_issuer.identity import Denied

SUCCESSOR = "1" * 40
BANK_STATE = "0eb61d438018c4b4ff7cafdbe06ffc028d6b47cd9daafedfe2a84a7c2d0d1c48"


def _qualification():
    catalogues = {
        "native_intake_catalogue": {"2" * 64: "3" * 64},
        "native_run_configuration_catalogue": {"4" * 64: "5" * 64},
    }
    previous = {"schema": 53, "catalogues": catalogues}
    native = {"run": {"id": operating_cells.FIFTY_FOURTH_RUN}, "jobs": []}
    value = {
        "schema": 54,
        "purpose": operating_cells.FIFTY_FOURTH_REASON,
        "native_fifty_fourth": native,
        "previous_qualification": previous,
        "retirement": {
            "original_bootstrap": {
                "path": (
                    "/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/"
                    "oidc-config-successor-2030bc6a538010b53e3b1b23b0df86d9/bootstrap.json"
                ),
                "sha256": operating_cells.FIFTY_FOURTH_BOOTSTRAP,
                "device": 64517,
                "inode": 2229029,
            },
            "original_bank": {
                "path": (
                    "/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/"
                    "oidc-config-successor-2030bc6a538010b53e3b1b23b0df86d9/ledger"
                ),
                "device": 64517,
                "inode": 2229025,
                "state_file_sha256": BANK_STATE,
            },
            "catalogues": deepcopy(catalogues),
        },
    }
    return value, native, previous


def _descriptor():
    return {
        "schema": 54,
        "reason": operating_cells.FIFTY_FOURTH_REASON,
        "qualification": {
            "path": "/private/c54-qualification.json",
            "sha256": operating_cells.FIFTY_FOURTH_QUALIFICATION,
        },
        "successor": {
            "source_sha": SUCCESSOR,
            "run_id": operating_cells.FIFTY_FOURTH_RUN + 1,
            "run_attempt": 1,
            "first_parent": operating_cells.FIFTY_FOURTH_MAIN,
            "source_workflow_sha256": operating_cells.FIFTY_FOURTH_SUCCESSOR_WORKFLOW,
            "reusable_sha": operating_cells.FIFTY_FOURTH_SUCCESSOR_REUSABLE,
        },
    }


class Schema54QualificationTests(unittest.TestCase):
    def _validate(self, value, native, previous):
        identities = {"runtime_lease_count": 0}
        with (
            mock.patch.object(operating_cells, "FIFTY_FOURTH_QUALIFICATION",
                              ledger.digest(value)),
            mock.patch.object(operating_cells, "FIFTY_FOURTH_GRAPH",
                              ledger.digest(native)),
            mock.patch.object(operating_cells, "_validate_fifty_third_qualification",
                              return_value=identities) as prior,
        ):
            result = operating_cells.validate_continuation_qualification(value)
        prior.assert_called_once_with(previous)
        return result

    def test_exact_published_pins_and_descriptor_parent(self):
        self.assertEqual(operating_cells.FIFTY_FOURTH_MAIN,
                         "ffeaaf09677fc8e64218b780ccaca65bd8850660")
        self.assertEqual(operating_cells.FIFTY_FOURTH_RUN, 48089462787)
        self.assertEqual(operating_cells.FIFTY_FOURTH_CHECKS,
                         (147567092575, 147579807123))
        self.assertEqual(operating_cells.FIFTY_FOURTH_GRAPH,
                         "d078e2b5e1912bc474b355e8f9149eb84c95621e90d9eb37688f50e50f73198f")
        self.assertEqual(operating_cells.FIFTY_FOURTH_QUALIFICATION,
                         "dbe756f8a37998e528212298c80e2efdb406d1916b42fae4bf9c1b34cd87ea98")
        self.assertEqual(operating_cells.FIFTY_FOURTH_SUCCESSOR_REUSABLE,
                         "4d3747b86d39469aa10dd614014ede3ea1b3d33d")
        self.assertEqual(operating_cells.FIFTY_FOURTH_SUCCESSOR_WORKFLOW,
                         "b7c4ff67ff209352ae22eaa3c9a712e7aa5174465b18a5f26dd8911dc4582131")
        descriptor = _descriptor()
        self.assertIs(operating_cells.validate_continuation_descriptor(
            descriptor, operating_cells.FIFTY_FOURTH_SUCCESSOR_WORKFLOW,
            operating_cells.FIFTY_FOURTH_SUCCESSOR_REUSABLE), descriptor)
        operating_cells.validate_continuation_commit(
            {"sha": SUCCESSOR,
             "parents": [{"sha": operating_cells.FIFTY_FOURTH_MAIN}]},
            descriptor, SUCCESSOR, operating_cells.FIFTY_FOURTH_RUN + 1,
            operating_cells.FIFTY_FOURTH_SUCCESSOR_REUSABLE)

    def test_descriptor_rejects_stale_parent_workflow_and_replay(self):
        for field, value, reason in (
            ("first_parent", "2" * 40, "continuation-fifty-fourth-successor"),
            ("source_workflow_sha256", "3" * 64,
             "continuation-fifty-fourth-successor"),
            ("run_id", operating_cells.FIFTY_FOURTH_RUN,
             "continuation-fifty-fourth-replay"),
        ):
            changed = deepcopy(_descriptor())
            changed["successor"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(Denied, reason):
                operating_cells.validate_continuation_descriptor(
                    changed, changed["successor"]["source_workflow_sha256"],
                    changed["successor"]["reusable_sha"])

    def test_schema53_descriptor_cannot_replay_schema54_evidence(self):
        changed = deepcopy(_descriptor())
        changed["schema"] = 53
        with self.assertRaisesRegex(Denied,
                                   "continuation-fifty-third-qualification"):
            operating_cells.validate_continuation_descriptor(
                changed, changed["successor"]["source_workflow_sha256"],
                changed["successor"]["reusable_sha"])

    def test_qualification_preserves_catalogues_without_c54_addition(self):
        value, native, previous = _qualification()
        self.assertEqual(self._validate(value, native, previous),
                         {"runtime_lease_count": 0})
        for kind in ("native_intake_catalogue", "native_run_configuration_catalogue"):
            changed = deepcopy(value)
            changed["retirement"]["catalogues"][kind]["9" * 64] = "a" * 64
            with self.subTest(kind=kind), self.assertRaisesRegex(
                    Denied, "continuation-fifty-fourth-no-native-intake"):
                self._validate(changed, native, previous)

    def test_qualification_rejects_previous_schema_locator_and_extra_delivery(self):
        value, native, previous = _qualification()
        changed = deepcopy(value)
        changed["previous_qualification"]["schema"] = 52
        with self.assertRaisesRegex(Denied,
                                   "continuation-fifty-fourth-previous-schema"):
            self._validate(changed, native, changed["previous_qualification"])

        changed = deepcopy(value)
        changed["retirement"]["original_bank"]["path"] = "/private/other/ledger"
        with self.assertRaisesRegex(Denied,
                                   "continuation-fifty-fourth-original-locators"):
            self._validate(changed, native, previous)

        changed = deepcopy(value)
        changed["failed_delivery"] = {"invented": True}
        with self.assertRaises(Denied):
            self._validate(changed, native, previous)

    def test_native_family_uses_exact_c54_tuple(self):
        projected = object()
        with mock.patch.object(operating_cells, "_terminal_native_projection",
                               return_value=projected) as projection:
            self.assertIs(operating_cells.fifty_fourth_native_projection({}, {}, []),
                          projected)
        projection.assert_called_once_with(
            {}, {}, [], operating_cells.FIFTY_FOURTH_REUSABLE,
            operating_cells.FIFTY_FOURTH_GRAPH, operating_cells.FIFTY_FOURTH_CHECKS,
            operating_cells.FIFTY_FOURTH_MAIN)

    def test_origin_chain_binds_current_successor_through_c50_and_c48(self):
        current_successor = _descriptor()["successor"]
        catalogues = {
            "native_intake_catalogue": {},
            "native_run_configuration_catalogue": {},
        }
        receipt48 = {"schema": 48, "catalogues": catalogues}
        receipt50 = {
            "schema": 50,
            "retirement": {"catalogues": catalogues},
            "previous_qualification": receipt48,
        }
        receipt51 = {
            "schema": 51,
            "catalogues": catalogues,
            "previous_qualification": receipt50,
        }
        receipt52 = {
            "schema": 52,
            "retirement": {"catalogues": catalogues},
            "previous_qualification": receipt51,
        }
        receipt53 = {
            "schema": 53,
            "catalogues": catalogues,
            "previous_qualification": receipt52,
        }
        receipt54 = {
            "schema": 54,
            "retirement": {"catalogues": catalogues},
            "previous_qualification": receipt53,
        }
        descriptor = {"schema": 54, "successor": current_successor}
        bootstrap = SimpleNamespace(value={"ledger_path": "/private/c55-ledger"})
        bound = run_factory._BoundSuccessor(
            ledger.canonical(current_successor), object())

        class PastCurrentSuccessorBinding(Exception):
            pass

        with (
            mock.patch.object(run_factory, "_revalidate_fifty_fourth_prelease") as c54,
            mock.patch.object(run_factory, "_revalidate_fifty_third_prelease") as c53,
            mock.patch.object(run_factory, "_revalidate_fifty_second_prelease") as c52,
            mock.patch.object(run_factory, "_revalidate_fifty_first_prelease") as c51,
            mock.patch.object(run_factory, "_revalidate_fiftieth_prelease",
                              return_value=bound) as c50,
            mock.patch.object(run_factory, "_revalidate_forty_eighth_prelease",
                              side_effect=PastCurrentSuccessorBinding) as c48,
            self.assertRaises(PastCurrentSuccessorBinding),
        ):
            run_factory._continuation_origin_observations(
                bootstrap, (descriptor, receipt54, {}, None))

        for validator, receipt in (
                (c54, receipt54), (c53, receipt53), (c52, receipt52),
                (c51, receipt51)):
            validator.assert_called_once_with(receipt, "/private/c55-ledger")
        c50.assert_called_once_with(
            receipt50, "/private/c55-ledger", current_successor)
        c48.assert_called_once_with(
            receipt48, "/private/c55-ledger", current_successor,
            current_successor=bound)

    def test_current_catalogue_uses_schema54_retired_catalogue(self):
        retired = {"d" * 64: "e" * 64}
        qualified = (
            {"schema": 54},
            {"retirement": {"catalogues": {
                "native_run_configuration_catalogue": retired,
            }}},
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

    def test_schema54_observer_uses_current_lightweight_reader(self):
        who = SimpleNamespace(
            run_id=500, caller_sha="1" * 40, reusable_sha="3" * 40,
            job_id=502, check_run_id=503)
        origin = {
            "run_id": 500,
            "source_sha": "1" * 40,
            "reusable_sha": "3" * 40,
            "job_id": 500,
            "check_run_id": 501,
        }
        bootstrap = SimpleNamespace(value={
            "runtime": {"authentication_timeout_seconds": 90},
            "operating_continuation": {"schema": 54},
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

    def test_exact_offline_evidence_binds_no_intake_and_empty_bank(self):
        evidence = json.loads((Path(__file__).parent / "fixtures"
            / "g06-c54-schema54-qualification-evidence.json").read_bytes())
        self.assertEqual(evidence["state"],
                         "C54_SCHEMA54_QUALIFICATION_OFFLINE_MATERIALIZED")
        self.assertEqual(evidence["github_reads"], 8)
        self.assertEqual((evidence["github_writes"], evidence["host_writes"]),
                         (0, 0))
        self.assertEqual((evidence["host_reads"], evidence["host_effects"]),
                         (0, 0))
        self.assertEqual(evidence["vm_stage"], "project-pending")
        self.assertEqual((evidence["bank"]["leases"], evidence["bank"]["tokens"]),
                         (0, 0))
        self.assertEqual(evidence["current_run_entries"],
                         {"configuration": 0, "intake": 0})
        self.assertEqual(evidence["catalogue_counts"],
                         {"configuration": 32, "intake": 42})
        self.assertEqual(evidence["bank"]["state_sha256"], BANK_STATE)
        self.assertEqual(evidence["native_graph_sha256"],
                         operating_cells.FIFTY_FOURTH_GRAPH)
        self.assertEqual(evidence["qualification_sha256"],
                         operating_cells.FIFTY_FOURTH_QUALIFICATION)
        self.assertEqual(evidence["previous_qualification_sha256"],
                         operating_cells.FIFTY_THIRD_QUALIFICATION)
        self.assertEqual(evidence["source_evidence_sha256"], {
            "01-stage-result.json":
                "10cd12ae215ee449c59d38fbe6a3074dd56914456e3d45df3e4ea278a484d241",
            "06-terminal-vm-readback.json":
                "539140d2d01f3871b0fb9ba548a0bbe651ae412fbc5cec945756243c8cd8d7f6",
            "07-terminal-entry-counts.json":
                "bb836b5915810fe529d7c28bcf7f784aa5635878eb5a9a2bbf7682f4dae40bad",
            "08-terminal-ledger.json":
                "26cc0fa54f75e7f638181e793971abf315fd87f65043be8538cd0b1bdb700cfc",
            "c53-schema53-qualification.json":
                operating_cells.FIFTY_THIRD_QUALIFICATION,
            "c54-runtime-diagnostic-48089462787.json":
                "087fcb5ecd261099c7c1dae4cd082b8384ca2b9012198f7df45b39de90f27d6c",
        })


if __name__ == "__main__":
    unittest.main()
