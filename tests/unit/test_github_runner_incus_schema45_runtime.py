"""Schema-45 closed-C44 catalogues, native evidence, and observer routing."""

from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))

from incus_lease_issuer import operating_cells, run_factory, runtime_rpc
from incus_lease_issuer.identity import Denied


def _catalogues(schema):
    return {
        "native_intake_catalogue": {f"intake-{schema}": f"intake-digest-{schema}"},
        "native_run_configuration_catalogue": {f"config-{schema}": f"config-digest-{schema}"},
    }


def _closed_history():
    """Minimal shape traversed by the production schema-45 origin reader."""
    catalogues = {schema: _catalogues(schema) for schema in range(9, 46)}
    ninth = {
        "retirement": {"original_bootstrap": {}, "catalogues": catalogues[9]},
        "previous_qualification": {},
    }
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
    forty_fourth = {
        "retirement": {"catalogues": catalogues[44]},
        "previous_qualification": previous,
    }
    forty_fifth = {
        "retirement": {"catalogues": catalogues[45]},
        "previous_qualification": forty_fourth,
    }
    return forty_fifth, catalogues, ninth


class Schema45OriginTests(unittest.TestCase):
    def test_closed_c44_is_revalidated_and_its_catalogues_extend_both_current_views(self):
        receipt, catalogues, ninth = _closed_history()
        successor = {"run_id": 46900000000, "source_sha": "3" * 40,
                     "reusable_sha": "8" * 40}
        descriptor = {"schema": 45, "successor": successor}
        counts = {"native_intake_catalogue": {}, "native_run_configuration_catalogue": {}}
        bootstrap = SimpleNamespace(sha256="b" * 64,
                                    value={"ledger_path": "/active-bank", "cells": {}})
        revalidators = (
            "_revalidate_closed_vm", "_revalidate_prelease_origin",
            "_revalidate_fortieth_retirement", "_revalidate_sealed_intake_only_prelease",
            "_revalidate_sealed_prelease", "_revalidate_thirty_fifth_prelease",
            "_revalidate_thirtieth_prelease", "_revalidate_twenty_ninth_retirement",
            "_revalidate_twenty_fourth_prelease", "_revalidate_oci_retirement",
            "_revalidate_twentieth_prelease", "_revalidate_eighteenth_retirement",
            "_revalidate_seventeenth_retirement", "_revalidate_sixteenth_prelease",
            "_revalidate_fifteenth_retirement", "_revalidate_fourteenth_preservation",
            "_revalidate_thirteenth_preservation", "_revalidate_twelfth_retirement",
            "_revalidate_eleventh_retirement", "_check_empty_previous_bank",
        )
        with ExitStack() as stack:
            patched = {name: stack.enter_context(mock.patch.object(run_factory, name))
                       for name in revalidators}
            stack.enter_context(mock.patch.object(
                run_factory, "_ninth_retired_partial_projection",
                return_value=ninth["retirement"],
            ))
            catalogue = stack.enter_context(mock.patch.object(run_factory, "_continuation_catalogue"))
            bank = stack.enter_context(mock.patch.object(run_factory, "_require_continuation_bank"))

            run_factory._continuation_origin_observations(
                bootstrap, (descriptor, receipt, counts, None))

        first = patched["_revalidate_closed_vm"].call_args_list[0]
        self.assertEqual(first.args, (receipt["retirement"], receipt["previous_qualification"],
                                      "/active-bank", successor))
        self.assertIs(first.kwargs["native_cleanup"], True)
        self.assertEqual(catalogue.call_count, 2)
        intake, configuration = catalogue.call_args_list
        self.assertEqual(intake.args[:5],
                         (run_factory.run_intake.ROOT, counts["native_intake_catalogue"],
                          descriptor, bootstrap.sha256, bootstrap.value["cells"]))
        self.assertIs(intake.kwargs["intake"], True)
        self.assertEqual(intake.kwargs["retired"], catalogues[45]["native_intake_catalogue"])
        self.assertEqual(configuration.args[:5],
                         (run_factory.ROOT, counts["native_run_configuration_catalogue"],
                          descriptor, bootstrap.sha256, bootstrap.value["cells"]))
        self.assertIs(configuration.kwargs["intake"], False)
        self.assertEqual(configuration.kwargs["retired"],
                         catalogues[45]["native_run_configuration_catalogue"])
        bank.assert_called_once_with("/active-bank", successor)

    def test_schema45_current_catalogue_rejects_a_directory_added_after_origin_read(self):
        retired = "a" * 64
        current = "b" * 64
        drift = "c" * 64
        receipt = {"retirement": {"catalogues": {
            "native_run_configuration_catalogue": {retired: "d" * 64},
        }}}
        descriptor = {"schema": 45}
        bootstrap = SimpleNamespace(value={}, sha256="e" * 64)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / retired).mkdir()
            (root / current).mkdir()
            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                calls = 0

                def origin(*_):
                    nonlocal calls
                    calls += 1
                    if calls == 2:
                        (root / drift).mkdir()

                with (mock.patch.object(run_factory, "ROOT", str(root)),
                      mock.patch.object(run_factory, "_continuation_receipt",
                                        return_value=(descriptor, receipt, {}, None)),
                      mock.patch.object(run_factory, "_continuation_origin_absent", side_effect=origin),
                      mock.patch.object(run_factory.run_intake, "_directory_identity",
                                        return_value=(1, 2, 0, 0, 0o40700)),
                      mock.patch.object(run_factory.installation, "_open_directory",
                                        side_effect=lambda _: os.open(root, os.O_RDONLY | os.O_DIRECTORY)),
                      mock.patch.object(run_factory, "_read_complete",
                                        return_value=("current", {"invocation": {}}))):
                    with self.assertRaisesRegex(Denied, "run-config-catalogue-drift"):
                        run_factory._current_configuration_catalogue(bootstrap, directory)
                self.assertEqual(calls, 2)
            finally:
                os.close(directory)

    def test_final_provider_projection_does_not_recreate_the_sealed_c44_snapshot(self):
        projected = {"final": "graph"}
        with mock.patch.object(operating_cells, "_terminal_native_projection",
                               return_value=projected) as projection:
            self.assertIs(operating_cells.forty_fifth_native_projection({}, {}, []), projected)
        projection.assert_called_once_with(
            {}, {}, [], operating_cells.FORTY_FOURTH_SUCCESSOR_REUSABLE,
            operating_cells.FORTY_FIFTH_FINAL_GRAPH, operating_cells.FORTY_FIFTH_CHECKS,
            operating_cells.FORTY_FIFTH_MAIN,
        )


class Schema45ObserverTests(unittest.TestCase):
    def _invoke(self, who, origin):
        bootstrap = SimpleNamespace(value={
            "runtime": {"authentication_timeout_seconds": 5},
            "operating_continuation": {"schema": 45},
        })
        proof = SimpleNamespace(policy=object())
        configuration = SimpleNamespace(runtime_config_path="/private/configuration",
                                        runtime_config_sha256="f" * 64)
        observer = mock.Mock(return_value=(None, who, 60))
        native = mock.Mock()

        class PastObserverRouting(Exception):
            pass

        with (mock.patch.object(run_factory, "challenge_bootstrap",
                                return_value={"nonce": "1" * 64, "audience": "synthetic"}),
              mock.patch.object(runtime_rpc, "_authentication", return_value={
                  "nonce": "1" * 64, "token": "token", "api_token": "api-token"}),
              mock.patch.object(run_factory, "verify_bootstrap_native", return_value=proof),
              mock.patch.object(run_factory, "find_existing_configuration", return_value=configuration),
              mock.patch.object(run_factory, "require_bootstrap_observer_reader", observer),
              mock.patch.object(run_factory, "require_bootstrap_native", native),
              mock.patch.object(run_factory, "read_configuration_origin", return_value=origin),
              mock.patch.object(runtime_rpc, "_write"),
              mock.patch.object(runtime_rpc, "RuntimeRPC", side_effect=PastObserverRouting)):
            broker = runtime_rpc.BootstrapRuntimeRPC("/private/bootstrap", "2" * 64)
            with self.assertRaises(PastObserverRouting):
                broker._observe(object(), bootstrap, "heavy/keycloak-heavy/ubuntu-24.04",
                                "observe-profile")
        return observer, native

    def test_schema45_uses_private_observer_reader_for_the_exact_original_tuple(self):
        who = SimpleNamespace(run_id=46869592573, caller_sha="3" * 40,
                              reusable_sha="8" * 40, job_id=9002, check_run_id=9003)
        origin = {"run_id": who.run_id, "source_sha": who.caller_sha,
                  "reusable_sha": who.reusable_sha, "job_id": 9000, "check_run_id": 9001}
        observer, native = self._invoke(who, origin)
        observer.assert_called_once()
        native.assert_not_called()

    def test_schema45_rejects_original_native_tuple_or_job_drift_before_runtime_open(self):
        exact = SimpleNamespace(run_id=46869592573, caller_sha="3" * 40,
                                reusable_sha="8" * 40, job_id=9002, check_run_id=9003)
        origin = {"run_id": exact.run_id, "source_sha": exact.caller_sha,
                  "reusable_sha": exact.reusable_sha, "job_id": 9000, "check_run_id": 9001}
        for field, value in (("run_id", exact.run_id + 1), ("caller_sha", "4" * 40),
                             ("reusable_sha", "9" * 40), ("job_id", origin["job_id"]),
                             ("check_run_id", origin["check_run_id"])):
            who = SimpleNamespace(**vars(exact))
            setattr(who, field, value)
            with self.subTest(field=field):
                with self.assertRaisesRegex(Denied, "runtime-observer-original-invocation"):
                    self._invoke(who, origin)


if __name__ == "__main__":
    unittest.main()
