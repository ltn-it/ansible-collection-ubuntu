"""Schema-51 exact C51 sealed-intake-only successor."""

from copy import deepcopy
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


def _qualification():
    old = {
        "native_intake_catalogue": {"2" * 64: "3" * 64},
        "native_run_configuration_catalogue": {"4" * 64: "5" * 64},
    }
    previous = {"schema": 50, "retirement": {"catalogues": old}}
    intake = {
        "name": "6" * 64, "device": 41, "inode": 42,
        "seal_sha256": "7" * 64, "intent_sha256": "8" * 64,
        "catalogue_sha256": "9" * 64,
    }
    native = {"run": {"id": operating_cells.FIFTY_FIRST_RUN}, "jobs": []}
    value = {
        "schema": 51,
        "purpose": operating_cells.FIFTY_FIRST_REASON,
        "native_fifty_first": native,
        "previous_qualification": previous,
        "previous_bootstrap": {
            "path": "/private/c51/bootstrap.json",
            "sha256": operating_cells.FIFTY_FIRST_BOOTSTRAP,
            "device": 41, "inode": 43,
        },
        "previous_bank": {
            "path": "/private/c51/ledger", "device": 41, "inode": 44,
            "state_file_sha256": "a" * 64,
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
        "schema": 51,
        "reason": operating_cells.FIFTY_FIRST_REASON,
        "qualification": {
            "path": "/private/c51-qualification.json",
            "sha256": operating_cells.FIFTY_FIRST_QUALIFICATION,
        },
        "successor": {
            "source_sha": SUCCESSOR,
            "run_id": operating_cells.FIFTY_FIRST_RUN + 1,
            "run_attempt": 1,
            "first_parent": operating_cells.FIFTY_FIRST_MAIN,
            "source_workflow_sha256": operating_cells.FIFTY_FIRST_SUCCESSOR_WORKFLOW,
            "reusable_sha": operating_cells.FIFTY_FIRST_SUCCESSOR_REUSABLE,
        },
    }


class Schema51QualificationTests(unittest.TestCase):
    def _validate(self, value, native, previous):
        identities = {"runtime_lease_count": 0}
        with (
            mock.patch.object(operating_cells, "FIFTY_FIRST_QUALIFICATION",
                              ledger.digest(value)),
            mock.patch.object(operating_cells, "FIFTY_FIRST_GRAPH",
                              ledger.digest(native)),
            mock.patch.object(operating_cells, "_validate_fiftieth_qualification",
                              return_value=identities) as prior,
        ):
            result = operating_cells.validate_continuation_qualification(value)
        prior.assert_called_once_with(previous)
        return result

    def test_exact_published_pins_and_descriptor_parent(self):
        self.assertEqual(operating_cells.FIFTY_FIRST_MAIN,
                         "22a62dfc2000c3f73cf1da831580abb156d7b772")
        self.assertEqual(operating_cells.FIFTY_FIRST_RUN, 47933721263)
        self.assertEqual(operating_cells.FIFTY_FIRST_CHECKS,
                         (147033423241, 147044511339))
        self.assertEqual(operating_cells.FIFTY_FIRST_GRAPH,
                         "03b8bf86c76e12f76939a4533beedfb50b03ee8546674dde726cde76e573eb88")
        self.assertEqual(operating_cells.FIFTY_FIRST_QUALIFICATION,
                         "d13d66eac623e3274e00a9ffb678c38d8e283e4206795c8dbdb50f14fcce4457")
        descriptor = _descriptor()
        self.assertIs(operating_cells.validate_continuation_descriptor(
            descriptor, operating_cells.FIFTY_FIRST_SUCCESSOR_WORKFLOW,
            operating_cells.FIFTY_FIRST_SUCCESSOR_REUSABLE), descriptor)
        operating_cells.validate_continuation_commit(
            {"sha": SUCCESSOR,
             "parents": [{"sha": operating_cells.FIFTY_FIRST_MAIN}]},
            descriptor, SUCCESSOR, operating_cells.FIFTY_FIRST_RUN + 1,
            operating_cells.FIFTY_FIRST_SUCCESSOR_REUSABLE)

    def test_descriptor_rejects_stale_parent_workflow_and_replay(self):
        for field, value, reason in (
            ("first_parent", "2" * 40, "continuation-fifty-first-successor"),
            ("source_workflow_sha256", "3" * 64,
             "continuation-fifty-first-successor"),
            ("run_id", operating_cells.FIFTY_FIRST_RUN,
             "continuation-fifty-first-replay"),
        ):
            changed = deepcopy(_descriptor())
            changed["successor"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(Denied, reason):
                operating_cells.validate_continuation_descriptor(
                    changed, changed["successor"]["source_workflow_sha256"],
                    changed["successor"]["reusable_sha"])

    def test_qualification_extends_only_the_intake_catalogue(self):
        value, native, previous = _qualification()
        self.assertEqual(self._validate(value, native, previous),
                         {"runtime_lease_count": 0})
        for kind in ("native_intake_catalogue",
                     "native_run_configuration_catalogue"):
            changed = deepcopy(value)
            changed["catalogues"][kind]["b" * 64] = "c" * 64
            with self.subTest(kind=kind), self.assertRaisesRegex(
                    Denied, "continuation-fifty-first-catalogue-extension"):
                self._validate(changed, native, previous)

    def test_qualification_rejects_previous_schema_and_locator_drift(self):
        value, native, previous = _qualification()
        changed = deepcopy(value)
        changed["previous_qualification"]["schema"] = 49
        with self.assertRaisesRegex(Denied, "continuation-fifty-first-previous-schema"):
            self._validate(changed, native, changed["previous_qualification"])
        changed = deepcopy(value)
        changed["previous_bank"]["path"] = "/private/other/ledger"
        with self.assertRaisesRegex(Denied, "continuation-fifty-first-original-locators"):
            self._validate(changed, native, previous)

    def test_native_family_and_prelease_use_exact_c51_tuple(self):
        projected = object()
        with mock.patch.object(operating_cells, "_terminal_native_projection",
                               return_value=projected) as projection:
            self.assertIs(operating_cells.fifty_first_native_projection({}, {}, []),
                          projected)
        projection.assert_called_once_with(
            {}, {}, [], operating_cells.FIFTY_FIRST_REUSABLE,
            operating_cells.FIFTY_FIRST_GRAPH, operating_cells.FIFTY_FIRST_CHECKS,
            operating_cells.FIFTY_FIRST_MAIN)
        with mock.patch.object(
                run_factory, "_revalidate_sealed_intake_only_prelease") as validator:
            run_factory._revalidate_fifty_first_prelease(
                {"qualification": "c51"}, "/active-bank")
        validator.assert_called_once_with(
            {"qualification": "c51"}, "/active-bank", 50,
            operating_cells.FIFTY_FIRST_RUN, operating_cells.FIFTY_FIRST_MAIN,
            operating_cells.FIFTY_FIRST_REUSABLE,
            operating_cells.FIFTY_FIRST_CHECKS[0], "continuation-fifty-first")

    def test_current_catalogue_uses_schema51_direct_catalogues(self):
        retired = {"d" * 64: "e" * 64}
        qualified = (
            {"schema": 51},
            {"catalogues": {"native_run_configuration_catalogue": retired}},
            {}, None,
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

    def test_native_reader_uses_exact_c51_family(self):
        get = object()
        expected = object()
        with mock.patch.object(run_factory, "_terminal_family",
                               return_value=expected) as family:
            self.assertIs(run_factory._continuation_fifty_first_native(get), expected)
        family.assert_called_once_with(
            get, operating_cells.FIFTY_FIRST_RUN,
            operating_cells.FIFTY_FIRST_CHECKS,
            operating_cells.fifty_first_native_projection)


if __name__ == "__main__":
    unittest.main()
