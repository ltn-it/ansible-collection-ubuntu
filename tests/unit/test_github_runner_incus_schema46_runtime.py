"""Schema-46 sealed-C45-intake qualification and private observer routing."""

from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock


FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))

from incus_lease_issuer import ledger, operating_cells, run_factory, runtime_rpc
from incus_lease_issuer.identity import Denied


def _catalogues(schema):
    return {
        "native_intake_catalogue": {f"{schema:064x}": f"{schema + 1:064x}"},
        "native_run_configuration_catalogue": {f"{schema + 2:064x}": f"{schema + 3:064x}"},
    }


def _qualification():
    previous_catalogues = _catalogues(45)
    intake = {"name": "a" * 64, "device": 41, "inode": 42, "seal_sha256": "b" * 64,
              "intent_sha256": "c" * 64, "catalogue_sha256": "d" * 64}
    native = {"run": {"id": operating_cells.FORTY_SIXTH_RUN},
              "jobs": [{"id": job} for job in operating_cells.FORTY_SIXTH_CHECKS]}
    previous = {"schema": 45, "retirement": {"catalogues": previous_catalogues}}
    value = {
        "schema": 46, "purpose": operating_cells.FORTY_SIXTH_REASON,
        "native_forty_sixth": native, "previous_qualification": previous,
        "previous_bootstrap": {"path": "/private/c45/bootstrap.json", "device": 41, "inode": 43,
                               "sha256": operating_cells.FORTY_SIXTH_BOOTSTRAP},
        "previous_bank": {"path": "/private/c45/ledger", "device": 41, "inode": 44,
                          "state_file_sha256": "e" * 64},
        "sealed_intake": intake,
        "catalogues": {
            "native_intake_catalogue": previous_catalogues["native_intake_catalogue"]
                                       | {intake["name"]: intake["catalogue_sha256"]},
            "native_run_configuration_catalogue":
                previous_catalogues["native_run_configuration_catalogue"].copy(),
        },
    }
    return value, native, previous


def _closed_history():
    """Minimal shape traversed after the C46/C45 layers are revalidated."""
    catalogues = {schema: _catalogues(schema) for schema in range(9, 46)}
    ninth = {"retirement": {"original_bootstrap": {}, "catalogues": catalogues[9]},
             "previous_qualification": {}}
    previous = {"previous_bank": {}, "previous_qualification": ninth}
    for schema in range(11, 44):
        if schema in {20, 32, 39}:
            current = {"catalogues": catalogues[schema], "previous_qualification": previous}
        else:
            current = {"retirement": {"catalogues": catalogues[schema]},
                       "previous_qualification": previous}
        if schema in {37, 42, 43}:
            current["retirement"].update(original_bootstrap={}, original_bank={})
        previous = current
    forty_fourth = {"retirement": {"catalogues": catalogues[44]},
                    "previous_qualification": previous}
    forty_fifth = {"retirement": {"catalogues": catalogues[45]},
                   "previous_qualification": forty_fourth}
    return forty_fifth, catalogues, ninth


class Schema46QualificationTests(unittest.TestCase):
    def _validate(self, value, native, previous):
        with (mock.patch.object(operating_cells, "FORTY_SIXTH_QUALIFICATION", ledger.digest(value)),
              mock.patch.object(operating_cells, "FORTY_SIXTH_GRAPH", ledger.digest(native)),
              mock.patch.object(operating_cells, "_validate_forty_fifth_qualification",
                                return_value=("intakes", "configurations")) as prior):
            result = operating_cells.validate_continuation_qualification(value)
        prior.assert_called_once_with(previous)
        return result

    def test_exactly_one_sealed_intake_and_no_configuration_change_is_accepted(self):
        value, native, previous = _qualification()
        self.assertEqual(self._validate(value, native, previous), ("intakes", "configurations"))

    def test_catalogue_native_previous_schema_and_locator_drift_are_rejected(self):
        value, native, previous = _qualification()
        changed = deepcopy(value)
        changed["catalogues"]["native_run_configuration_catalogue"]["f" * 64] = "1" * 64
        cases = [("configuration", changed, native, previous, "catalogue-extension")]
        changed = deepcopy(value)
        changed["catalogues"]["native_intake_catalogue"]["f" * 64] = "1" * 64
        cases.append(("second-intake", changed, native, previous, "catalogue-extension"))
        changed = deepcopy(value)
        changed_native = deepcopy(native)
        changed_native["jobs"][0]["id"] += 1
        changed["native_forty_sixth"] = changed_native
        cases.append(("native", changed, native, previous, "continuation-forty-sixth-history"))
        changed = deepcopy(value)
        changed["previous_qualification"] = previous | {"schema": 44}
        cases.append(("previous-schema", changed, native, changed["previous_qualification"],
                      "continuation-forty-sixth-previous-schema"))
        changed = deepcopy(value)
        changed["previous_bank"]["path"] = "/private/other/ledger"
        cases.append(("locator-parent", changed, native, previous,
                      "continuation-forty-sixth-original-locators"))
        for name, candidate, expected_native, expected_previous, reason in cases:
            with self.subTest(name=name), self.assertRaisesRegex(Denied, reason):
                self._validate(candidate, expected_native, expected_previous)

    def test_native_projection_is_bound_to_the_c45_controller_and_full_graph(self):
        projected = {"graph": "c45-terminal"}
        with mock.patch.object(operating_cells, "_terminal_native_projection",
                               return_value=projected) as projection:
            self.assertIs(operating_cells.forty_sixth_native_projection({}, {}, []), projected)
        projection.assert_called_once_with(
            {}, {}, [], operating_cells.FORTY_FIFTH_SUCCESSOR_REUSABLE,
            operating_cells.FORTY_SIXTH_GRAPH, operating_cells.FORTY_SIXTH_CHECKS,
            operating_cells.FORTY_SIXTH_MAIN)

    def test_descriptor_requires_the_exact_published_successor_pins(self):
        delivery_main = operating_cells.FORTY_SIXTH_DELIVERY_MAIN
        controller = operating_cells.FORTY_SIXTH_SUCCESSOR_REUSABLE
        workflow = operating_cells.FORTY_SIXTH_SUCCESSOR_WORKFLOW
        self.assertEqual(delivery_main, "3092105ce8c7d069837d76f5943fb6441b76609c")
        self.assertNotEqual(delivery_main, operating_cells.FORTY_SIXTH_MAIN)
        self.assertEqual(controller, "4d3747b86d39469aa10dd614014ede3ea1b3d33d")
        self.assertEqual(workflow, "2867999711ebd8863ad839e87e54e1dcfed8f17c69f6b9f267304732981adbbf")
        descriptor = {
            "schema": 46, "reason": operating_cells.FORTY_SIXTH_REASON,
            "qualification": {"path": "/private/qualification.json",
                              "sha256": operating_cells.FORTY_SIXTH_QUALIFICATION},
            "successor": {"source_sha": "1" * 40, "run_id": operating_cells.FORTY_SIXTH_RUN + 1,
                          "run_attempt": 1, "first_parent": delivery_main,
                          "source_workflow_sha256": workflow, "reusable_sha": controller},
        }
        operating_cells.validate_continuation_descriptor(descriptor, workflow, controller)
        operating_cells.validate_continuation_commit(
            {"sha": "1" * 40, "parents": [{"sha": delivery_main}]},
            descriptor, "1" * 40, operating_cells.FORTY_SIXTH_RUN + 1, controller)
        stale = deepcopy(descriptor)
        stale["successor"]["first_parent"] = operating_cells.FORTY_SIXTH_MAIN
        with self.assertRaisesRegex(Denied, "continuation-forty-sixth-successor"):
            operating_cells.validate_continuation_descriptor(stale, workflow, controller)
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            operating_cells.validate_continuation_commit(
                {"sha": "1" * 40,
                 "parents": [{"sha": operating_cells.FORTY_SIXTH_MAIN}]},
                descriptor, "1" * 40, operating_cells.FORTY_SIXTH_RUN + 1, controller)
        for pin in ("FORTY_SIXTH_DELIVERY_MAIN", "FORTY_SIXTH_SUCCESSOR_REUSABLE",
                    "FORTY_SIXTH_SUCCESSOR_WORKFLOW"):
            with (self.subTest(missing=pin), mock.patch.object(operating_cells, pin, None),
                  self.assertRaisesRegex(Denied, "continuation-forty-sixth-successor-unpublished")):
                operating_cells.validate_continuation_descriptor(descriptor, workflow, controller)
        for name, mismatched_workflow, mismatched_controller in (
                ("workflow", "9" * 64, controller),
                ("controller", workflow, "8" * 40),
                ("c45-workflow", operating_cells.FORTY_FIFTH_SUCCESSOR_WORKFLOW, controller)):
            changed = deepcopy(descriptor)
            changed["successor"]["source_workflow_sha256"] = mismatched_workflow
            changed["successor"]["reusable_sha"] = mismatched_controller
            with (self.subTest(name=name),
                  self.assertRaisesRegex(Denied, "continuation-forty-sixth-successor")):
                operating_cells.validate_continuation_descriptor(
                    changed, mismatched_workflow, mismatched_controller)


class Schema46OriginTests(unittest.TestCase):
    def test_current_configuration_catalogue_uses_the_schema46_direct_catalogue(self):
        retired = {"a" * 64: "b" * 64}
        qualified = ({"schema": 46},
                     {"catalogues": {"native_run_configuration_catalogue": retired}},
                     {}, None)
        bootstrap = SimpleNamespace(value={})
        current = object()
        with (mock.patch.object(run_factory, "_continuation_receipt", return_value=qualified),
              mock.patch.object(run_factory, "_continuation_origin_absent") as origin,
              mock.patch.object(run_factory.run_intake, "_directory_identity",
                                return_value=(41, 42)),
              mock.patch.object(run_factory.run_intake, "_entries",
                                return_value=set(retired)),
              mock.patch.object(run_factory.installation, "_open_directory",
                                return_value=current),
              mock.patch.object(run_factory, "_read_complete") as read_complete,
              mock.patch.object(run_factory.os, "close") as close):
            self.assertEqual(list(run_factory._current_configuration_catalogue(
                bootstrap, object())), [])
        self.assertEqual(origin.call_count, 2)
        read_complete.assert_not_called()
        close.assert_called_once_with(current)

        with (mock.patch.object(run_factory, "_continuation_receipt", return_value=qualified),
              mock.patch.object(run_factory, "_continuation_origin_absent"),
              mock.patch.object(run_factory.run_intake, "_directory_identity",
                                return_value=(41, 42)),
              mock.patch.object(run_factory.run_intake, "_entries", return_value=set())):
            with self.assertRaisesRegex(Denied, "run-config-catalogue-bound"):
                list(run_factory._current_configuration_catalogue(bootstrap, object()))

    def test_origin_revalidates_only_the_sealed_c45_intake_before_unwrapping_c45(self):
        previous, catalogues, ninth = _closed_history()
        intake = {"name": "a" * 64, "device": 41, "inode": 42, "seal_sha256": "b" * 64,
                  "intent_sha256": "c" * 64, "catalogue_sha256": "d" * 64}
        receipt = {"previous_qualification": previous, "sealed_intake": intake,
                   "catalogues": {
                       "native_intake_catalogue": catalogues[45]["native_intake_catalogue"]
                                                  | {intake["name"]: intake["catalogue_sha256"]},
                       "native_run_configuration_catalogue":
                           catalogues[45]["native_run_configuration_catalogue"].copy()}}
        successor = {"run_id": operating_cells.FORTY_SIXTH_RUN + 1,
                     "source_sha": "1" * 40, "reusable_sha": "3" * 40}
        descriptor = {"schema": 46, "successor": successor}
        counts = {"native_intake_catalogue": {}, "native_run_configuration_catalogue": {}}
        bootstrap = SimpleNamespace(sha256="f" * 64, value={"ledger_path": "/active-bank", "cells": {}})
        revalidators = (
            "_revalidate_forty_sixth_prelease", "_revalidate_closed_vm", "_revalidate_prelease_origin",
            "_revalidate_fortieth_retirement", "_revalidate_sealed_intake_only_prelease",
            "_revalidate_sealed_prelease", "_revalidate_thirty_fifth_prelease",
            "_revalidate_thirtieth_prelease", "_revalidate_twenty_ninth_retirement",
            "_revalidate_twenty_fourth_prelease", "_revalidate_oci_retirement",
            "_revalidate_twentieth_prelease", "_revalidate_eighteenth_retirement",
            "_revalidate_seventeenth_retirement", "_revalidate_sixteenth_prelease",
            "_revalidate_fifteenth_retirement", "_revalidate_fourteenth_preservation",
            "_revalidate_thirteenth_preservation", "_revalidate_twelfth_retirement",
            "_revalidate_eleventh_retirement", "_check_empty_previous_bank")
        with ExitStack() as stack:
            patched = {name: stack.enter_context(mock.patch.object(run_factory, name)) for name in revalidators}
            stack.enter_context(mock.patch.object(run_factory, "_ninth_retired_partial_projection",
                                                  return_value=ninth["retirement"]))
            catalogue = stack.enter_context(mock.patch.object(run_factory, "_continuation_catalogue"))
            stack.enter_context(mock.patch.object(run_factory, "_require_continuation_bank"))
            run_factory._continuation_origin_observations(bootstrap, (descriptor, receipt, counts, None))
        patched["_revalidate_forty_sixth_prelease"].assert_called_once_with(receipt, "/active-bank")
        intake_call, configuration_call = catalogue.call_args_list
        self.assertEqual(intake_call.kwargs["retired"], receipt["catalogues"]["native_intake_catalogue"])
        self.assertEqual(configuration_call.kwargs["retired"],
                         receipt["catalogues"]["native_run_configuration_catalogue"])

    def test_prelease_wrapper_uses_exact_c45_terminal_tuple(self):
        with mock.patch.object(run_factory, "_revalidate_sealed_intake_only_prelease") as validator:
            run_factory._revalidate_forty_sixth_prelease({"qualification": "c46"}, "/active-bank")
        validator.assert_called_once_with(
            {"qualification": "c46"}, "/active-bank", 45,
            operating_cells.FORTY_SIXTH_RUN, operating_cells.FORTY_SIXTH_MAIN,
            operating_cells.FORTY_FIFTH_SUCCESSOR_REUSABLE, operating_cells.FORTY_SIXTH_CHECKS[0],
            "continuation-forty-sixth")


class Schema46ObserverTests(unittest.TestCase):
    def test_schema46_uses_private_observer_reader(self):
        who = SimpleNamespace(run_id=500, caller_sha="1" * 40, reusable_sha="3" * 40,
                              job_id=502, check_run_id=503)
        origin = {"run_id": 500, "source_sha": "1" * 40, "reusable_sha": "3" * 40,
                  "job_id": 500, "check_run_id": 501}
        bootstrap = SimpleNamespace(value={"runtime": {"authentication_timeout_seconds": 5},
                                           "operating_continuation": {"schema": 46}})
        proof = SimpleNamespace(policy=object())
        configuration = SimpleNamespace(runtime_config_path="/private/configuration",
                                        runtime_config_sha256="f" * 64)
        observer = mock.Mock(return_value=(None, who, 60))
        native = mock.Mock()

        class PastObserverRouting(Exception):
            pass

        with (mock.patch.object(run_factory, "challenge_bootstrap",
                                return_value={"nonce": "4" * 64, "audience": "synthetic"}),
              mock.patch.object(runtime_rpc, "_authentication", return_value={
                  "nonce": "4" * 64, "token": "token", "api_token": "api-token"}),
              mock.patch.object(run_factory, "verify_bootstrap_native", return_value=proof),
              mock.patch.object(run_factory, "find_existing_configuration", return_value=configuration),
              mock.patch.object(run_factory, "require_bootstrap_observer_reader", observer),
              mock.patch.object(run_factory, "require_bootstrap_native", native),
              mock.patch.object(run_factory, "read_configuration_origin", return_value=origin),
              mock.patch.object(runtime_rpc, "_write"),
              mock.patch.object(runtime_rpc, "RuntimeRPC", side_effect=PastObserverRouting)):
            broker = runtime_rpc.BootstrapRuntimeRPC("/private/bootstrap", "5" * 64)
            with self.assertRaises(PastObserverRouting):
                broker._observe(object(), bootstrap, "heavy/keycloak-heavy/ubuntu-24.04", "observe-profile")
        observer.assert_called_once()
        native.assert_not_called()


if __name__ == "__main__":
    unittest.main()
