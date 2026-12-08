"""Schema-53 exact C53 sealed-intake-only successor."""

from copy import deepcopy
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock


FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))

from incus_lease_issuer import ledger, operating_cells, run_factory
from incus_lease_issuer.identity import Denied


SUCCESSOR = "1" * 40
INTAKE_NAME = "f996250ef02ed2d3ec35847eb50cab12f4ee29863248af5ba9e7705c8e2437ed"
INTAKE_CATALOGUE = "aea5bf2111185a61eeb267088088bb97ba13d71ffe5d2cca0ee40af22f119556"
INTAKE_INTENT = "0d7e63b9939567cd9bbc65548844cafad4c77937d029746a9ca0b0c6cd1f0106"
INTAKE_SEAL = "4e576744d6913c59745b6bbc1421b266b2afd87e4efc8e60324b183605e941b4"
BANK_STATE = "a506ca28997048444d18aa083235313560ec35c0dcc4bfe51e0e5c3ea2f0c472"


def _qualification():
    old = {
        "native_intake_catalogue": {"2" * 64: "3" * 64},
        "native_run_configuration_catalogue": {"4" * 64: "5" * 64},
    }
    previous = {"schema": 52, "retirement": {"catalogues": old}}
    intake = {
        "name": INTAKE_NAME,
        "device": 64517,
        "inode": 2131545,
        "seal_sha256": INTAKE_SEAL,
        "intent_sha256": INTAKE_INTENT,
        "catalogue_sha256": INTAKE_CATALOGUE,
    }
    native = {"run": {"id": operating_cells.FIFTY_THIRD_RUN}, "jobs": []}
    value = {
        "schema": 53,
        "purpose": operating_cells.FIFTY_THIRD_REASON,
        "native_fifty_third": native,
        "previous_qualification": previous,
        "previous_bootstrap": {
            "path": "/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/oidc-config-successor-248b36d9a7b598348e8b8ba1c0022394/bootstrap.json",
            "sha256": operating_cells.FIFTY_THIRD_BOOTSTRAP,
            "device": 64517,
            "inode": 2229009,
        },
        "previous_bank": {
            "path": "/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/oidc-config-successor-248b36d9a7b598348e8b8ba1c0022394/ledger",
            "device": 64517,
            "inode": 2229005,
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
        "schema": 53,
        "reason": operating_cells.FIFTY_THIRD_REASON,
        "qualification": {
            "path": "/private/c53-qualification.json",
            "sha256": operating_cells.FIFTY_THIRD_QUALIFICATION,
        },
        "successor": {
            "source_sha": SUCCESSOR,
            "run_id": operating_cells.FIFTY_THIRD_RUN + 1,
            "run_attempt": 1,
            "first_parent": operating_cells.FIFTY_THIRD_MAIN,
            "source_workflow_sha256": operating_cells.FIFTY_THIRD_SUCCESSOR_WORKFLOW,
            "reusable_sha": operating_cells.FIFTY_THIRD_SUCCESSOR_REUSABLE,
        },
    }


class Schema53QualificationTests(unittest.TestCase):
    def _validate(self, value, native, previous):
        identities = {"runtime_lease_count": 0}
        with (
            mock.patch.object(operating_cells, "FIFTY_THIRD_QUALIFICATION",
                              ledger.digest(value)),
            mock.patch.object(operating_cells, "FIFTY_THIRD_GRAPH",
                              ledger.digest(native)),
            mock.patch.object(operating_cells, "_validate_fifty_second_qualification",
                              return_value=identities) as prior,
        ):
            result = operating_cells.validate_continuation_qualification(value)
        prior.assert_called_once_with(previous)
        return result

    def test_exact_published_pins_and_descriptor_parent(self):
        self.assertEqual(operating_cells.FIFTY_THIRD_MAIN,
                         "0a2693a5bc38d47f88624bf87376a59974d0aaaf")
        self.assertEqual(operating_cells.FIFTY_THIRD_RUN, 48038804175)
        self.assertEqual(operating_cells.FIFTY_THIRD_CHECKS,
                         (147388482731, 147399457432))
        self.assertEqual(operating_cells.FIFTY_THIRD_GRAPH,
                         "442b6d8cc46bed9707b978abb34705b7e517de122e23a6a2f0e321130fe30bf1")
        self.assertEqual(operating_cells.FIFTY_THIRD_QUALIFICATION,
                         "f9c54488cc5502ec0c71eaa0136f68c0d392efcb9f3950676b5ca45c56088cfb")
        self.assertEqual(operating_cells.FIFTY_THIRD_SUCCESSOR_REUSABLE,
                         "4d3747b86d39469aa10dd614014ede3ea1b3d33d")
        self.assertEqual(operating_cells.FIFTY_THIRD_SUCCESSOR_WORKFLOW,
                         "4e02656ec22ed2bee30feb24aac667ce83c7cd2f7009c8372c7de0d5ca5f416c")
        descriptor = _descriptor()
        self.assertIs(operating_cells.validate_continuation_descriptor(
            descriptor, operating_cells.FIFTY_THIRD_SUCCESSOR_WORKFLOW,
            operating_cells.FIFTY_THIRD_SUCCESSOR_REUSABLE), descriptor)
        operating_cells.validate_continuation_commit(
            {"sha": SUCCESSOR,
             "parents": [{"sha": operating_cells.FIFTY_THIRD_MAIN}]},
            descriptor, SUCCESSOR, operating_cells.FIFTY_THIRD_RUN + 1,
            operating_cells.FIFTY_THIRD_SUCCESSOR_REUSABLE)

    def test_descriptor_rejects_stale_parent_workflow_and_replay(self):
        for field, value, reason in (
            ("first_parent", "2" * 40, "continuation-fifty-third-successor"),
            ("source_workflow_sha256", "3" * 64,
             "continuation-fifty-third-successor"),
            ("run_id", operating_cells.FIFTY_THIRD_RUN,
             "continuation-fifty-third-replay"),
        ):
            changed = deepcopy(_descriptor())
            changed["successor"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(Denied, reason):
                operating_cells.validate_continuation_descriptor(
                    changed, changed["successor"]["source_workflow_sha256"],
                    changed["successor"]["reusable_sha"])

    def test_schema52_descriptor_cannot_replay_the_c53_evidence(self):
        changed = deepcopy(_descriptor())
        changed["schema"] = 52
        with self.assertRaisesRegex(Denied,
                                   "continuation-fifty-second-qualification"):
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
                    Denied, "continuation-fifty-third-catalogue-extension"):
                self._validate(changed, native, previous)

    def test_qualification_rejects_previous_schema_and_locator_drift(self):
        value, native, previous = _qualification()
        changed = deepcopy(value)
        changed["previous_qualification"]["schema"] = 51
        with self.assertRaisesRegex(Denied,
                                   "continuation-fifty-third-previous-schema"):
            self._validate(changed, native, changed["previous_qualification"])
        changed = deepcopy(value)
        changed["previous_bank"]["path"] = "/private/other/ledger"
        with self.assertRaisesRegex(Denied,
                                   "continuation-fifty-third-original-locators"):
            self._validate(changed, native, previous)

    def test_native_family_uses_exact_c53_tuple(self):
        projected = object()
        with mock.patch.object(operating_cells, "_terminal_native_projection",
                               return_value=projected) as projection:
            self.assertIs(operating_cells.fifty_third_native_projection({}, {}, []),
                          projected)
        projection.assert_called_once_with(
            {}, {}, [], operating_cells.FIFTY_THIRD_REUSABLE,
            operating_cells.FIFTY_THIRD_GRAPH, operating_cells.FIFTY_THIRD_CHECKS,
            operating_cells.FIFTY_THIRD_MAIN)

        with mock.patch.object(
                run_factory, "_revalidate_sealed_intake_only_prelease") as validator:
            run_factory._revalidate_fifty_third_prelease(
                {"qualification": "c53"}, "/active-bank")
        validator.assert_called_once_with(
            {"qualification": "c53"}, "/active-bank", 52,
            operating_cells.FIFTY_THIRD_RUN, operating_cells.FIFTY_THIRD_MAIN,
            operating_cells.FIFTY_THIRD_REUSABLE,
            operating_cells.FIFTY_THIRD_CHECKS[0],
            "continuation-fifty-third")

    def test_current_catalogue_uses_schema53_direct_catalogues(self):
        retired = {"d" * 64: "e" * 64}
        qualified = (
            {"schema": 53},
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

    def test_native_reader_uses_exact_c53_family(self):
        get = object()
        expected = object()
        with mock.patch.object(run_factory, "_terminal_family",
                               return_value=expected) as family:
            self.assertIs(run_factory._continuation_fifty_third_native(get),
                          expected)
        family.assert_called_once_with(
            get, operating_cells.FIFTY_THIRD_RUN,
            operating_cells.FIFTY_THIRD_CHECKS,
            operating_cells.fifty_third_native_projection)

    def test_exact_offline_evidence_binds_sealed_intake_and_empty_bank(self):
        evidence = json.loads((Path(__file__).parent / "fixtures"
            / "g06-c53-schema53-qualification-evidence.json").read_bytes())
        self.assertEqual(evidence["state"],
                         "C53_SCHEMA53_QUALIFICATION_OFFLINE_MATERIALIZED")
        self.assertEqual((evidence["github_writes"], evidence["host_writes"]),
                         (0, 0))
        self.assertEqual((evidence["bank"]["leases"], evidence["bank"]["tokens"]),
                         (0, 0))
        self.assertEqual(evidence["catalogue_counts"],
                         {"configuration": 32, "intake": 42})
        self.assertEqual(evidence["sealed_intake"], {
            "catalogue_sha256": INTAKE_CATALOGUE,
            "intent_sha256": INTAKE_INTENT,
            "name": INTAKE_NAME,
            "seal_sha256": INTAKE_SEAL,
        })
        self.assertEqual(evidence["bank"]["state_sha256"], BANK_STATE)
        self.assertEqual(evidence["native_graph_sha256"],
                         operating_cells.FIFTY_THIRD_GRAPH)
        self.assertEqual(evidence["qualification_sha256"],
                         operating_cells.FIFTY_THIRD_QUALIFICATION)
        self.assertEqual(evidence["previous_qualification_sha256"],
                         operating_cells.FIFTY_SECOND_QUALIFICATION)


if __name__ == "__main__":
    unittest.main()
