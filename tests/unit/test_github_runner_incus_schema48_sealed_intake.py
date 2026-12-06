"""Schema-48 qualification for the exact C48 sealed-intake-only terminal state."""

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
import test_github_runner_incus_schema46_runtime as schema46


def _qualification():
    previous_catalogues = schema46._catalogues(46)
    previous = {"schema": 46, "catalogues": previous_catalogues}
    c47_intake = {"name": "1" * 64, "inventory_sha256": "2" * 64}
    c47_configuration = {"name": "3" * 64, "inventory_sha256": "4" * 64}
    failed = {
        "previous_qualification_sha256": ledger.digest(previous),
        "origin": {"entries": {
            "intake": c47_intake,
            "configuration": c47_configuration,
        }},
    }
    old = {
        "native_intake_catalogue": previous_catalogues["native_intake_catalogue"]
                                   | {c47_intake["name"]: c47_intake["inventory_sha256"]},
        "native_run_configuration_catalogue":
            previous_catalogues["native_run_configuration_catalogue"]
            | {c47_configuration["name"]: c47_configuration["inventory_sha256"]},
    }
    intake = {
        "name": "5" * 64, "device": 51, "inode": 52,
        "seal_sha256": "6" * 64, "intent_sha256": "7" * 64,
        "catalogue_sha256": "8" * 64,
    }
    native = {
        "run": {"id": operating_cells.FORTY_EIGHTH_RUN},
        "jobs": [{"id": job} for job in operating_cells.FORTY_EIGHTH_CHECKS],
    }
    value = {
        "schema": 48,
        "purpose": operating_cells.FORTY_EIGHTH_REASON,
        "native_forty_eighth": native,
        "previous_qualification": previous,
        "previous_failed_delivery": failed,
        "previous_bootstrap": {
            "path": "/private/c48/bootstrap.json", "device": 51, "inode": 53,
            "sha256": operating_cells.FORTY_EIGHTH_BOOTSTRAP,
        },
        "previous_bank": {
            "path": "/private/c48/ledger", "device": 51, "inode": 54,
            "state_file_sha256": "9" * 64,
        },
        "sealed_intake": intake,
        "catalogues": {
            "native_intake_catalogue":
                old["native_intake_catalogue"]
                | {intake["name"]: intake["catalogue_sha256"]},
            "native_run_configuration_catalogue":
                old["native_run_configuration_catalogue"].copy(),
        },
    }
    return value, native, previous, failed


class Schema48QualificationTests(unittest.TestCase):
    def _validate(self, value, native, previous, failed):
        with (
            mock.patch.object(operating_cells, "FORTY_EIGHTH_QUALIFICATION", ledger.digest(value)),
            mock.patch.object(operating_cells, "FORTY_EIGHTH_GRAPH", ledger.digest(native)),
            mock.patch.object(operating_cells, "_validate_forty_sixth_qualification",
                              return_value=("intakes", "configurations")) as prior,
            mock.patch.object(operating_cells, "validate_forty_seventh_failed_delivery",
                              side_effect=lambda candidate: candidate) as failed_validator,
        ):
            result = operating_cells.validate_continuation_qualification(value)
        prior.assert_called_once_with(previous)
        failed_validator.assert_called_once_with(failed)
        return result

    def test_exact_c47_history_plus_one_c48_intake_is_accepted(self):
        value, native, previous, failed = _qualification()
        self.assertEqual(self._validate(value, native, previous, failed),
                         ("intakes", "configurations"))

    def test_catalogue_chain_and_locator_drift_are_rejected(self):
        value, native, previous, failed = _qualification()
        cases = []
        changed = deepcopy(value)
        changed["catalogues"]["native_run_configuration_catalogue"]["a" * 64] = "b" * 64
        cases.append(("configuration", changed, "catalogue-extension"))
        changed = deepcopy(value)
        changed["catalogues"]["native_intake_catalogue"]["a" * 64] = "b" * 64
        cases.append(("second-intake", changed, "catalogue-extension"))
        changed = deepcopy(value)
        changed["previous_failed_delivery"]["previous_qualification_sha256"] = "c" * 64
        cases.append(("previous-chain", changed, "previous-chain"))
        changed = deepcopy(value)
        changed["previous_bank"]["path"] = "/private/other/ledger"
        cases.append(("locator", changed, "original-locators"))
        for name, candidate, reason in cases:
            with self.subTest(name=name), self.assertRaisesRegex(Denied, reason):
                self._validate(candidate, candidate["native_forty_eighth"],
                               candidate["previous_qualification"],
                               candidate["previous_failed_delivery"])

    def test_exact_c48_native_graph_constants_are_forwarded(self):
        projected = {"graph": "c48-terminal"}
        with mock.patch.object(operating_cells, "_terminal_native_projection",
                               return_value=projected) as projection:
            self.assertIs(operating_cells.forty_eighth_native_projection({}, {}, []), projected)
        projection.assert_called_once_with(
            {}, {}, [], operating_cells.FORTY_EIGHTH_REUSABLE,
            operating_cells.FORTY_EIGHTH_GRAPH, operating_cells.FORTY_EIGHTH_CHECKS,
            operating_cells.FORTY_EIGHTH_MAIN)
        self.assertEqual(operating_cells.FORTY_EIGHTH_GRAPH,
                         "bd9bac86df429ac93bbbbec1500ece0bef319a569b967135693b165e2689bbcf")
        self.assertEqual(operating_cells.FORTY_EIGHTH_QUALIFICATION,
                         "ea5ff3d469f3d41abddcecfda093f9c2cb4bbd37846617d8ffb886158305b8dd")

    def test_descriptor_binds_the_projected_real_caller_without_future_run_ids(self):
        controller = operating_cells.FORTY_EIGHTH_SUCCESSOR_REUSABLE
        workflow = operating_cells.FORTY_EIGHTH_SUCCESSOR_WORKFLOW
        descriptor = {
            "schema": 48, "reason": operating_cells.FORTY_EIGHTH_REASON,
            "qualification": {"path": "/private/c48-qualification.json",
                              "sha256": operating_cells.FORTY_EIGHTH_QUALIFICATION},
            "successor": {"source_sha": "b" * 40,
                          "run_id": operating_cells.FORTY_EIGHTH_RUN + 1,
                          "run_attempt": 1,
                          "first_parent": operating_cells.FORTY_EIGHTH_DELIVERY_MAIN,
                          "source_workflow_sha256": workflow,
                          "reusable_sha": controller},
        }
        self.assertEqual(workflow,
                         "6c58d334638212bdb19429136154959ce70815adf7b697044c7ce9455eb24e54")
        operating_cells.validate_continuation_descriptor(descriptor, workflow, controller)
        operating_cells.validate_continuation_commit(
            {"sha": "b" * 40,
             "parents": [{"sha": operating_cells.FORTY_EIGHTH_DELIVERY_MAIN}]},
            descriptor, "b" * 40, operating_cells.FORTY_EIGHTH_RUN + 1, controller)
        stale = deepcopy(descriptor)
        stale["successor"]["first_parent"] = operating_cells.FORTY_SEVENTH_MAIN
        with self.assertRaisesRegex(Denied, "continuation-forty-eighth-successor"):
            operating_cells.validate_continuation_descriptor(stale, workflow, controller)
        with (mock.patch.object(operating_cells, "FORTY_EIGHTH_SUCCESSOR_WORKFLOW", None),
              self.assertRaisesRegex(Denied, "successor-unpublished")):
            operating_cells.validate_continuation_descriptor(descriptor, workflow, controller)


class Schema48OriginTests(unittest.TestCase):
    def test_both_fresh_schema48_observer_connections_use_the_private_reader(self):
        who = SimpleNamespace(run_id=500, caller_sha="1" * 40, reusable_sha="3" * 40,
                              job_id=502, check_run_id=503)
        origin = {"run_id": 500, "source_sha": "1" * 40, "reusable_sha": "3" * 40,
                  "job_id": 500, "check_run_id": 501}
        bootstrap = SimpleNamespace(value={"runtime": {"authentication_timeout_seconds": 90},
                                           "operating_continuation": {"schema": 48}})
        proof = SimpleNamespace(policy=object())
        configuration = SimpleNamespace(runtime_config_path="/private/configuration",
                                        runtime_config_sha256="f" * 64)
        observer = mock.Mock(return_value=(None, who, 60))
        native = mock.Mock()
        authentications = []

        class PastObserverRouting(Exception):
            pass

        def authenticate(*args):
            authentications.append(args)
            return {"nonce": "4" * 64, "token": "token", "api_token": "api-token"}

        with (mock.patch.object(run_factory, "challenge_bootstrap",
                                return_value={"nonce": "4" * 64, "audience": "synthetic"}),
              mock.patch.object(runtime_rpc, "_authentication", side_effect=authenticate),
              mock.patch.object(run_factory, "verify_bootstrap_native", return_value=proof),
              mock.patch.object(run_factory, "find_existing_configuration", return_value=configuration),
              mock.patch.object(run_factory, "require_bootstrap_observer_reader", observer),
              mock.patch.object(run_factory, "require_bootstrap_native", native),
              mock.patch.object(run_factory, "read_configuration_origin", return_value=origin),
              mock.patch.object(runtime_rpc, "_write"),
              mock.patch.object(runtime_rpc, "RuntimeRPC", side_effect=PastObserverRouting)):
            broker = runtime_rpc.BootstrapRuntimeRPC("/private/bootstrap", "5" * 64)
            for operation in ("observe-profile", "observe-profile"):
                with self.assertRaises(PastObserverRouting):
                    broker._observe(object(), bootstrap, "heavy/keycloak-heavy/ubuntu-24.04", operation)
        self.assertEqual(len(authentications), 2)
        self.assertEqual([call[1] for call in authentications],
                         ["observe-profile", "observe-profile"])
        self.assertEqual([call[3] for call in authentications], [90, 90])
        self.assertEqual(observer.call_count, 2)
        native.assert_not_called()

    def test_prelease_wrapper_binds_schema47_delivery_and_exact_c48_tuple(self):
        value, _, previous, failed = _qualification()
        descriptor = {"schema": 47}
        successor = {"source_sha": "1" * 40, "run_id": 500, "reusable_sha": "2" * 40}
        bound = object()
        original = SimpleNamespace(
            path=value["previous_bootstrap"]["path"],
            sha256=value["previous_bootstrap"]["sha256"],
            file_stamp=(value["previous_bootstrap"]["device"],
                        value["previous_bootstrap"]["inode"]),
            value={"operating_continuation": descriptor})
        with (
            mock.patch.object(run_factory, "load_bootstrap", return_value=original),
            mock.patch.object(run_factory, "_continuation_receipt",
                              return_value=(descriptor, previous, {}, None)),
            mock.patch.object(run_factory, "_failed_delivery_receipt",
                              return_value=(failed, object(), object())),
            mock.patch.object(run_factory, "_revalidate_forty_seventh_failed_delivery",
                              return_value=bound) as c47_validator,
            mock.patch.object(run_factory, "_revalidate_sealed_intake_only_prelease") as validator,
        ):
            self.assertIs(run_factory._revalidate_forty_eighth_prelease(
                value, "/active-bank", successor), bound)
        c47_validator.assert_called_once_with(failed, previous, "/active-bank", successor)
        validator.assert_called_once_with(
            value, "/active-bank", 47, operating_cells.FORTY_EIGHTH_RUN,
            operating_cells.FORTY_EIGHTH_MAIN, operating_cells.FORTY_EIGHTH_REUSABLE,
            operating_cells.FORTY_EIGHTH_CHECKS[0], "continuation-forty-eighth")

    def test_prelease_stops_on_c47_live_drift_before_accepting_c48_intake(self):
        value, _, previous, failed = _qualification()
        descriptor = {"schema": 47}
        original = SimpleNamespace(
            path=value["previous_bootstrap"]["path"],
            sha256=value["previous_bootstrap"]["sha256"],
            file_stamp=(value["previous_bootstrap"]["device"],
                        value["previous_bootstrap"]["inode"]),
            value={"operating_continuation": descriptor})
        with (
            mock.patch.object(run_factory, "load_bootstrap", return_value=original),
            mock.patch.object(run_factory, "_continuation_receipt",
                              return_value=(descriptor, previous, {}, None)),
            mock.patch.object(run_factory, "_failed_delivery_receipt",
                              return_value=(failed, object(), object())),
            mock.patch.object(run_factory, "_revalidate_forty_seventh_failed_delivery",
                              side_effect=Denied("continuation-forty-seventh-live-drift")) as c47_validator,
            mock.patch.object(run_factory, "_revalidate_sealed_intake_only_prelease") as intake_validator,
            self.assertRaisesRegex(Denied, "continuation-forty-seventh-live-drift"),
        ):
            run_factory._revalidate_forty_eighth_prelease(
                value, "/active-bank", {"source_sha": "1" * 40})
        c47_validator.assert_called_once()
        intake_validator.assert_not_called()

    def test_origin_unwraps_c48_then_c46_and_uses_the_c48_catalogues(self):
        c45, catalogues, ninth = schema46._closed_history()
        c46 = {"previous_qualification": c45,
               "catalogues": {
                   "native_intake_catalogue": catalogues[45]["native_intake_catalogue"]
                                              | {"a" * 64: "b" * 64},
                   "native_run_configuration_catalogue":
                       catalogues[45]["native_run_configuration_catalogue"].copy()}}
        c48 = {"previous_qualification": c46,
               "previous_failed_delivery": {"failed": "c47"},
               "catalogues": {
                   "native_intake_catalogue": c46["catalogues"]["native_intake_catalogue"]
                                              | {"c" * 64: "d" * 64},
                   "native_run_configuration_catalogue":
                       c46["catalogues"]["native_run_configuration_catalogue"]
                       | {"e" * 64: "f" * 64}}}
        descriptor = {"schema": 48, "successor": {
            "run_id": operating_cells.FORTY_EIGHTH_RUN + 1,
            "source_sha": "1" * 40, "reusable_sha": "2" * 40}}
        bootstrap = SimpleNamespace(sha256="3" * 64,
                                    value={"ledger_path": "/active-bank", "cells": {}})
        bound = object()
        revalidators = (
            "_revalidate_forty_eighth_prelease", "_revalidate_forty_sixth_prelease",
            "_revalidate_closed_vm", "_revalidate_prelease_origin", "_revalidate_fortieth_retirement",
            "_revalidate_sealed_intake_only_prelease", "_revalidate_sealed_prelease",
            "_revalidate_thirty_fifth_prelease", "_revalidate_thirtieth_prelease",
            "_revalidate_twenty_ninth_retirement", "_revalidate_twenty_fourth_prelease",
            "_revalidate_oci_retirement", "_revalidate_twentieth_prelease",
            "_revalidate_eighteenth_retirement", "_revalidate_seventeenth_retirement",
            "_revalidate_sixteenth_prelease", "_revalidate_fifteenth_retirement",
            "_revalidate_fourteenth_preservation", "_revalidate_thirteenth_preservation",
            "_revalidate_twelfth_retirement", "_revalidate_eleventh_retirement",
            "_check_empty_previous_bank")
        with ExitStack() as stack:
            patched = {name: stack.enter_context(mock.patch.object(run_factory, name))
                       for name in revalidators}
            patched["_revalidate_forty_eighth_prelease"].return_value = bound
            stack.enter_context(mock.patch.object(
                run_factory, "_ninth_retired_partial_projection",
                return_value=ninth["retirement"]))
            catalogue = stack.enter_context(mock.patch.object(run_factory, "_continuation_catalogue"))
            stack.enter_context(mock.patch.object(run_factory, "_require_continuation_bank"))
            run_factory._continuation_origin_observations(
                bootstrap,
                (descriptor, c48,
                 {"native_intake_catalogue": 0,
                  "native_run_configuration_catalogue": 0},
                 None))
        patched["_revalidate_forty_eighth_prelease"].assert_called_once_with(
            c48, "/active-bank", descriptor["successor"])
        patched["_revalidate_forty_sixth_prelease"].assert_called_once_with(c46, "/active-bank")
        self.assertIs(patched["_revalidate_closed_vm"].call_args_list[0].args[-1], bound)
        intake_call, configuration_call = catalogue.call_args_list
        self.assertEqual(intake_call.kwargs["retired"],
                         c48["catalogues"]["native_intake_catalogue"])
        self.assertEqual(configuration_call.kwargs["retired"],
                         c48["catalogues"]["native_run_configuration_catalogue"])

    def test_current_configuration_catalogue_uses_schema48_direct_catalogue(self):
        retired = {"a" * 64: "b" * 64}
        qualified = ({"schema": 48},
                     {"catalogues": {"native_run_configuration_catalogue": retired}}, {}, None)
        bootstrap = SimpleNamespace(value={})
        current = object()
        with (
            mock.patch.object(run_factory, "_continuation_receipt", return_value=qualified),
            mock.patch.object(run_factory, "_continuation_origin_absent"),
            mock.patch.object(run_factory.run_intake, "_directory_identity", return_value=(41, 42)),
            mock.patch.object(run_factory.run_intake, "_entries", return_value=set(retired)),
            mock.patch.object(run_factory.installation, "_open_directory", return_value=current),
            mock.patch.object(run_factory, "_read_complete") as read_complete,
            mock.patch.object(run_factory.os, "close"),
        ):
            self.assertEqual(list(run_factory._current_configuration_catalogue(
                bootstrap, object())), [])
        read_complete.assert_not_called()


if __name__ == "__main__":
    unittest.main()
