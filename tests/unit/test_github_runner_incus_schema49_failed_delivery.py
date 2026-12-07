"""Schema-49 continuation for the exact closed C49 Heavy delivery failure."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock


FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
FIXTURE = Path(__file__).resolve().parent / "fixtures/g06-c49-failed-delivery-before-upload.json"
sys.path.insert(0, str(FILES))

from incus_lease_issuer import ledger, operating_cells, run_factory, runtime_rpc
from incus_lease_issuer.identity import Denied
import test_github_runner_incus_schema46_runtime as schema46


WORKFLOW = "a" * 64
REUSABLE = "b" * 40
SUCCESSOR = "c" * 40


def _failed_delivery():
    value = {
        "schema": 1,
        "state": operating_cells.FORTY_NINTH_REASON,
        "previous_qualification_sha256": operating_cells.FORTY_EIGHTH_QUALIFICATION,
        "native_forty_ninth": {
            "run": {
                "id": operating_cells.FORTY_NINTH_RUN,
                "head_sha": operating_cells.FORTY_NINTH_MAIN,
                "run_attempt": 1,
                "event": "push",
                "conclusion": "failure",
            },
            "jobs": ([{"id": job} for job in operating_cells.FORTY_NINTH_CHECKS]
                     + [{"id": 200000000000 + index} for index in range(22)]),
        },
        "origin": {
            "bootstrap": {
                "path": "/private/c49/bootstrap.json", "sha256": "1" * 64,
                "device": 41, "inode": 42,
            },
            "bank": {
                "path": "/private/c49/ledger", "device": 41, "inode": 43,
                "state_file_sha256": "2" * 64,
                "state_file_device": 41, "state_file_inode": 44,
            },
            "entries": {
                "intake": {
                    "name": "3" * 64, "device": 41, "inode": 45,
                    "receipt_sha256": "4" * 64, "inventory_sha256": "5" * 64,
                },
                "configuration": {
                    "name": "6" * 64, "device": 41, "inode": 46,
                    "receipt_sha256": "7" * 64, "inventory_sha256": "8" * 64,
                },
            },
            "lease": {
                "id": operating_cells.FORTY_NINTH_LEASE,
                "state": "closed",
                "closed_record_sha256": "9" * 64,
                "cell_sha256": "a" * 64,
                "native_terminal_sha256": "b" * 64,
                "native_sha256": "c" * 64,
                "effect_count": 28,
                "cleanup_pair_count": 9,
                "engine_start": {
                    "capture_sha256": "d" * 64,
                    "exit_sha256": "e" * 64,
                    "evidence_sha256": "f" * 64,
                    "exit_code": 0,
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
            "manifest_sha256": "0" * 64,
        },
    }
    return value


def _descriptor(failed):
    return {
        "schema": 49,
        "reason": operating_cells.FORTY_NINTH_REASON,
        "qualification": {
            "path": "/private/c48-qualification.json",
            "sha256": operating_cells.FORTY_EIGHTH_QUALIFICATION,
        },
        "failed_delivery": {
            "path": "/private/c49-failed-delivery.json",
            "sha256": ledger.digest(failed),
        },
        "successor": {
            "source_sha": SUCCESSOR,
            "run_id": operating_cells.FORTY_NINTH_RUN + 1,
            "run_attempt": 1,
            "first_parent": operating_cells.FORTY_NINTH_MAIN,
            "source_workflow_sha256": WORKFLOW,
            "reusable_sha": REUSABLE,
        },
    }


@contextmanager
def _published(failed):
    with (
        mock.patch.object(operating_cells, "FORTY_NINTH_FAILED_DELIVERY", ledger.digest(failed)),
        mock.patch.object(operating_cells, "FORTY_NINTH_GRAPH",
                          ledger.digest(failed["native_forty_ninth"])),
        mock.patch.object(operating_cells, "FORTY_NINTH_SUCCESSOR_REUSABLE", REUSABLE),
        mock.patch.object(operating_cells, "FORTY_NINTH_SUCCESSOR_WORKFLOW", WORKFLOW),
    ):
        yield


class Schema49DocumentTests(unittest.TestCase):
    def test_unpublished_real_closure_and_future_pins_fail_closed(self):
        failed = _failed_delivery()
        with (
            mock.patch.object(operating_cells, "FORTY_NINTH_FAILED_DELIVERY", None),
            mock.patch.object(operating_cells, "FORTY_NINTH_SUCCESSOR_REUSABLE", None),
            mock.patch.object(operating_cells, "FORTY_NINTH_SUCCESSOR_WORKFLOW", None),
        ):
            with self.assertRaisesRegex(Denied, "continuation-forty-ninth-successor-unpublished"):
                operating_cells.validate_continuation_descriptor(_descriptor(failed), WORKFLOW, REUSABLE)
            with self.assertRaisesRegex(Denied, "continuation-forty-ninth-successor-unpublished"):
                operating_cells.validate_forty_ninth_failed_delivery(failed)

    def test_exact_published_failed_delivery_fixture_is_canonical_and_accepted(self):
        raw = FIXTURE.read_bytes()
        failed = json.loads(raw)
        self.assertEqual(raw, ledger.canonical(failed))
        self.assertEqual(ledger.digest(failed), operating_cells.FORTY_NINTH_FAILED_DELIVERY)
        self.assertEqual(
            ledger.digest(failed["native_forty_ninth"]),
            operating_cells.FORTY_NINTH_GRAPH,
        )
        self.assertIs(operating_cells.validate_forty_ninth_failed_delivery(failed), failed)

    def test_exact_closed_exit_zero_failure_and_successor_descriptor_are_accepted(self):
        failed = _failed_delivery()
        descriptor = _descriptor(failed)
        with _published(failed):
            self.assertIs(operating_cells.validate_forty_ninth_failed_delivery(failed), failed)
            self.assertIs(operating_cells.validate_continuation_descriptor(
                descriptor, WORKFLOW, REUSABLE), descriptor)
            operating_cells.validate_continuation_commit(
                {"sha": SUCCESSOR, "parents": [{"sha": operating_cells.FORTY_NINTH_MAIN}]},
                descriptor, SUCCESSOR, operating_cells.FORTY_NINTH_RUN + 1, REUSABLE)

    def test_missing_or_altered_failed_delivery_is_rejected(self):
        failed = _failed_delivery()
        missing = deepcopy(failed)
        missing.pop("private_archive")
        altered = deepcopy(failed)
        altered["origin"]["lease"]["engine_start"]["exit_code"] = 1
        for name, candidate in (("missing", missing), ("altered", altered)):
            with self.subTest(name=name), _published(failed), self.assertRaises(Denied):
                operating_cells.validate_forty_ninth_failed_delivery(candidate)

    def test_base_qualification_schema_cannot_be_downgraded_and_schema48_is_unchanged(self):
        failed = _failed_delivery()
        descriptor49 = _descriptor(failed)

        def receipt_for(descriptor, receipt):
            raw = ledger.canonical(receipt)
            bootstrap = {
                "operating_continuation": descriptor,
                "source_workflow_sha256": descriptor["successor"]["source_workflow_sha256"],
                "source_identity": {"reusable_sha": descriptor["successor"]["reusable_sha"]},
            }
            return bootstrap, raw

        with _published(failed):
            bootstrap, raw = receipt_for(descriptor49, {"schema": 47})
            with (
                mock.patch.object(run_factory.installation, "_file",
                                  return_value=(SimpleNamespace(sha256=descriptor49["qualification"]["sha256"]),
                                                raw, (41, 42))),
                mock.patch.object(run_factory.operating_cells, "validate_continuation_descriptor"),
                self.assertRaisesRegex(Denied, "continuation-forty-ninth-base-qualification-kind"),
            ):
                run_factory._continuation_receipt(bootstrap)

            receipt48 = {"schema": 48}
            bootstrap, raw = receipt_for(descriptor49, receipt48)
            with (
                mock.patch.object(run_factory.installation, "_file",
                                  return_value=(SimpleNamespace(sha256=descriptor49["qualification"]["sha256"]),
                                                raw, (41, 42))),
                mock.patch.object(run_factory.operating_cells, "validate_continuation_descriptor"),
                mock.patch.object(run_factory.operating_cells, "validate_continuation_qualification",
                                  return_value={}) as qualification,
                mock.patch.object(run_factory, "_failed_delivery_receipt",
                                  return_value=(failed, object(), object())) as failed_reader,
            ):
                self.assertEqual(run_factory._continuation_receipt(bootstrap)[1], receipt48)
            qualification.assert_called_once_with(receipt48)
            failed_reader.assert_called_once_with(descriptor49)

        descriptor48 = {
            "schema": 48,
            "qualification": {"path": "/private/c48.json", "sha256": "9" * 64},
            "successor": {"source_workflow_sha256": WORKFLOW, "reusable_sha": REUSABLE},
        }
        bootstrap, raw = receipt_for(descriptor48, {"schema": 48})
        with (
            mock.patch.object(run_factory.installation, "_file",
                              return_value=(SimpleNamespace(sha256="9" * 64), raw, (41, 42))),
            mock.patch.object(run_factory.operating_cells, "validate_continuation_descriptor"),
            mock.patch.object(run_factory.operating_cells, "validate_continuation_qualification",
                              return_value={}),
            mock.patch.object(run_factory, "_failed_delivery_receipt") as failed_reader,
        ):
            self.assertEqual(run_factory._continuation_receipt(bootstrap)[1], {"schema": 48})
        failed_reader.assert_not_called()


class Schema49RuntimeTests(unittest.TestCase):
    def test_native_family_uses_exact_c49_run_checks_and_projection(self):
        current = object()
        get = object()
        with mock.patch.object(run_factory, "_terminal_family", return_value=current) as family:
            self.assertIs(run_factory._continuation_forty_ninth_native(get), current)
        family.assert_called_once_with(
            get, operating_cells.FORTY_NINTH_RUN, operating_cells.FORTY_NINTH_CHECKS,
            operating_cells.forty_ninth_native_projection)

    def test_successor_bank_inode_alias_is_rejected_before_historical_reads(self):
        failed = _failed_delivery()
        previous = {"schema": 48}
        descriptor48 = {"schema": 48, "successor": {
            "source_sha": operating_cells.FORTY_NINTH_MAIN,
            "run_id": operating_cells.FORTY_NINTH_RUN,
            "reusable_sha": operating_cells.FORTY_NINTH_REUSABLE,
        }}
        old = SimpleNamespace(
            file_stamp=(41, 42),
            value={"ledger_path": failed["origin"]["bank"]["path"]},
        )
        stamp = SimpleNamespace(
            st_dev=failed["origin"]["bank"]["device"],
            st_ino=failed["origin"]["bank"]["inode"],
        )
        with (
            mock.patch.object(operating_cells, "validate_forty_ninth_failed_delivery"),
            mock.patch.object(run_factory, "load_bootstrap", return_value=old),
            mock.patch.object(run_factory, "_continuation_receipt",
                              return_value=(descriptor48, previous, {}, None)),
            mock.patch.object(run_factory.installation, "_open_directory", return_value=51),
            mock.patch.object(run_factory.os, "fstat", return_value=stamp),
            mock.patch.object(run_factory.os, "close"),
            mock.patch.object(run_factory, "_retired_original_entries") as entries,
            self.assertRaisesRegex(Denied, "continuation-forty-ninth-bank-alias"),
        ):
            run_factory._revalidate_forty_ninth_failed_delivery(
                failed, previous, "/private/new-ledger", _descriptor(failed)["successor"])
        entries.assert_not_called()

    def test_history_unwraps_c49_then_c48_and_keeps_c49_catalogues_and_gate(self):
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
        failed = _failed_delivery()
        descriptor = _descriptor(failed)
        bootstrap = SimpleNamespace(sha256="3" * 64,
                                    value={"ledger_path": "/active-bank", "cells": {}})
        c49_bound = object()
        c47_bound = object()
        revalidators = (
            "_revalidate_forty_sixth_prelease", "_revalidate_closed_vm",
            "_revalidate_prelease_origin", "_revalidate_fortieth_retirement",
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
            c49 = stack.enter_context(mock.patch.object(
                run_factory, "_revalidate_forty_ninth_failed_delivery", return_value=c49_bound))
            c48_validator = stack.enter_context(mock.patch.object(
                run_factory, "_revalidate_forty_eighth_prelease", return_value=c47_bound))
            stack.enter_context(mock.patch.object(
                run_factory, "_failed_delivery_receipt", return_value=(failed, object(), object())))
            stack.enter_context(mock.patch.object(
                run_factory.operating_cells, "validate_forty_ninth_failed_delivery"))
            stack.enter_context(mock.patch.object(
                run_factory, "_ninth_retired_partial_projection", return_value=ninth["retirement"]))
            catalogue = stack.enter_context(mock.patch.object(run_factory, "_continuation_catalogue"))
            stack.enter_context(mock.patch.object(run_factory, "_require_continuation_bank"))
            run_factory._continuation_origin_observations(
                bootstrap,
                (descriptor, c48,
                 {"native_intake_catalogue": 0,
                  "native_run_configuration_catalogue": 0},
                 None))
        c49.assert_called_once_with(failed, c48, "/active-bank", descriptor["successor"])
        c48_validator.assert_called_once_with(c48, "/active-bank", descriptor["successor"])
        patched["_revalidate_forty_sixth_prelease"].assert_called_once_with(c46, "/active-bank")
        self.assertIs(patched["_revalidate_closed_vm"].call_args_list[0].args[-1], c49_bound)
        intake_call, configuration_call = catalogue.call_args_list
        self.assertEqual(
            intake_call.kwargs["retired"],
            c48["catalogues"]["native_intake_catalogue"]
            | {failed["origin"]["entries"]["intake"]["name"]:
               failed["origin"]["entries"]["intake"]["inventory_sha256"]})
        self.assertEqual(
            configuration_call.kwargs["retired"],
            c48["catalogues"]["native_run_configuration_catalogue"]
            | {failed["origin"]["entries"]["configuration"]["name"]:
               failed["origin"]["entries"]["configuration"]["inventory_sha256"]})

    def test_schema49_observer_uses_current_lightweight_reader(self):
        who = SimpleNamespace(run_id=500, caller_sha="1" * 40, reusable_sha="3" * 40,
                              job_id=502, check_run_id=503)
        origin = {"run_id": 500, "source_sha": "1" * 40, "reusable_sha": "3" * 40,
                  "job_id": 500, "check_run_id": 501}
        bootstrap = SimpleNamespace(value={"runtime": {"authentication_timeout_seconds": 90},
                                           "operating_continuation": {"schema": 49}})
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
                              return_value={"nonce": "4" * 64, "token": "token", "api_token": "api-token"}),
            mock.patch.object(run_factory, "verify_bootstrap_native", return_value=proof),
            mock.patch.object(run_factory, "find_existing_configuration", return_value=configuration),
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

    def test_current_configuration_catalogue_extends_schema48_with_exact_c49_configuration(self):
        failed = _failed_delivery()
        retired = {"a" * 64: "b" * 64}
        receipt = {"catalogues": {
            "native_intake_catalogue": {},
            "native_run_configuration_catalogue": retired,
        }}
        expected = retired | {
            failed["origin"]["entries"]["configuration"]["name"]:
            failed["origin"]["entries"]["configuration"]["inventory_sha256"]}
        qualified = ({"schema": 49}, receipt, {}, None)
        bootstrap = SimpleNamespace(value={})
        current = object()
        with (
            mock.patch.object(run_factory, "_continuation_receipt", return_value=qualified),
            mock.patch.object(run_factory, "_failed_delivery_receipt",
                              return_value=(failed, object(), object())),
            mock.patch.object(run_factory.operating_cells, "validate_forty_ninth_failed_delivery"),
            mock.patch.object(run_factory, "_continuation_origin_absent"),
            mock.patch.object(run_factory.run_intake, "_directory_identity", return_value=(41, 42)),
            mock.patch.object(run_factory.run_intake, "_entries", return_value=set(expected)),
            mock.patch.object(run_factory.installation, "_open_directory", return_value=current),
            mock.patch.object(run_factory, "_read_complete") as read_complete,
            mock.patch.object(run_factory.os, "close"),
        ):
            self.assertEqual(list(run_factory._current_configuration_catalogue(
                bootstrap, object())), [])
        read_complete.assert_not_called()


if __name__ == "__main__":
    unittest.main()
