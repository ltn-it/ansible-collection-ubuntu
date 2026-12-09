"""Schema-56 continuation for the exact terminal C57 no-effect run."""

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


WORKFLOW = "d454604aae77b21de92c3dd0222dc7b3cc76a941e308cd7249439328be28f46d"
SUCCESSOR = "a" * 40
BANK_STATE = "0883ef48b6266aba348d45e12d3e0226cc150f781b823b8821a255548f6df97c"


def _previous():
    return {
        "schema": 54,
        "retirement": {
            "catalogues": {
                "native_intake_catalogue": {"1" * 64: "2" * 64},
                "native_run_configuration_catalogue": {"3" * 64: "4" * 64},
            },
        },
    }


def _failed(previous):
    return {
        "schema": 1,
        "previous_qualification_sha256": ledger.digest(previous),
        "origin": {
            "entries": {
                "intake": {"name": "5" * 64, "inventory_sha256": "6" * 64},
                "configuration": {"name": "7" * 64, "inventory_sha256": "8" * 64},
            },
        },
        "native_fifty_fifth": {"fixture": "fifty-fifth"},
    }


def _qualification():
    previous = _previous()
    failed = _failed(previous)
    catalogues = {
        "native_intake_catalogue": (
            previous["retirement"]["catalogues"]["native_intake_catalogue"]
            | {failed["origin"]["entries"]["intake"]["name"]:
               failed["origin"]["entries"]["intake"]["inventory_sha256"]}
        ),
        "native_run_configuration_catalogue": (
            previous["retirement"]["catalogues"]["native_run_configuration_catalogue"]
            | {failed["origin"]["entries"]["configuration"]["name"]:
               failed["origin"]["entries"]["configuration"]["inventory_sha256"]}
        ),
    }
    return {
        "schema": 56,
        "purpose": operating_cells.FIFTY_SIXTH_REASON,
        "native_fifty_sixth": {"fixture": "fifty-sixth"},
        "previous_qualification": previous,
        "previous_failed_delivery": failed,
        "retirement": {
            "original_bootstrap": {
                "path": "/private/c57/bootstrap.json",
                "sha256": operating_cells.FIFTY_SIXTH_BOOTSTRAP,
                "device": 41,
                "inode": 42,
            },
            "original_bank": {
                "path": "/private/c57/ledger",
                "device": 41,
                "inode": 43,
                "state_file_sha256": BANK_STATE,
            },
            "catalogues": catalogues,
        },
    }


def _descriptor():
    return {
        "schema": 56,
        "reason": operating_cells.FIFTY_SIXTH_REASON,
        "qualification": {
            "path": "/private/c57-schema56-qualification.json",
            "sha256": operating_cells.FIFTY_SIXTH_QUALIFICATION,
        },
        "successor": {
            "source_sha": SUCCESSOR,
            "run_id": operating_cells.FIFTY_SIXTH_RUN + 1,
            "run_attempt": 1,
            "first_parent": operating_cells.FIFTY_SIXTH_DELIVERY_MAIN,
            "source_workflow_sha256": WORKFLOW,
            "reusable_sha": operating_cells.FIFTY_SIXTH_SUCCESSOR_REUSABLE,
        },
    }


class Schema56PreIntakeTests(unittest.TestCase):
    def test_exact_c57_and_c58_publication_pins_and_evidence(self):
        self.assertEqual(operating_cells.FIFTY_SIXTH_MAIN,
                         "b123877d87bcb46341f807055181f12ccd02fec2")
        self.assertEqual(operating_cells.FIFTY_SIXTH_DELIVERY_MAIN,
                         "b123877d87bcb46341f807055181f12ccd02fec2")
        self.assertEqual(operating_cells.FIFTY_SIXTH_RUN, 48208815275)
        self.assertEqual(operating_cells.FIFTY_SIXTH_CHECKS,
                         (147982785735, 148065788284))
        self.assertEqual(operating_cells.FIFTY_SIXTH_GRAPH,
                         "1cd8bea80416e23e11466f0ac0877b453c2167b83c60b6cbf828c0feddd6c679")
        self.assertEqual(operating_cells.FIFTY_SIXTH_QUALIFICATION,
                         "f460b867c72e4fc3fb661fd92a1f205f54541a53ad51b98400751d2b98fd22fd")
        self.assertEqual(operating_cells.FIFTY_SIXTH_SUCCESSOR_WORKFLOW, WORKFLOW)

        evidence = json.loads((Path(__file__).parent / "fixtures"
            / "g06-c57-schema56-qualification-evidence.json").read_bytes())
        self.assertEqual(evidence["state"],
                         "C57_SCHEMA56_QUALIFICATION_OFFLINE_MATERIALIZED")
        self.assertEqual(evidence["qualification_sha256"],
                         operating_cells.FIFTY_SIXTH_QUALIFICATION)
        self.assertEqual(evidence["qualification_bytes"], 971032)
        self.assertEqual(evidence["native_graph_sha256"],
                         operating_cells.FIFTY_SIXTH_GRAPH)
        self.assertEqual(evidence["native_graph_bytes"], 10815)
        self.assertEqual((evidence["run"], evidence["run_attempt"]),
                         (operating_cells.FIFTY_SIXTH_RUN, 1))
        self.assertEqual(tuple(evidence["check_run_ids"]),
                         operating_cells.FIFTY_SIXTH_CHECKS)
        self.assertEqual(evidence["catalogue_counts"],
                         {"configuration": 33, "intake": 43})
        self.assertEqual(evidence["current_run_entries"],
                         {"configuration": 0, "intake": 0})
        self.assertEqual((evidence["bank"]["leases"], evidence["bank"]["tokens"]),
                         (0, 0))
        self.assertEqual(evidence["bank"]["state_sha256"], BANK_STATE)
        self.assertEqual(evidence["bootstrap"]["sha256"],
                         operating_cells.FIFTY_SIXTH_BOOTSTRAP)
        self.assertEqual(evidence["previous_qualification_sha256"],
                         operating_cells.FIFTY_FOURTH_QUALIFICATION)
        self.assertEqual(evidence["previous_failed_delivery_sha256"],
                         operating_cells.FIFTY_FIFTH_FAILED_DELIVERY)
        self.assertEqual(evidence["source_evidence_sha256"], {
            "c57-ledger-48208815275.json":
                "4befddd037ecc55d0a03c464218bfe8df957ccab3792dcf6fec13228f64398d3",
            "c57-runtime-diagnostic-48208815275.json":
                "4eb55422317c6cfc9ea5c2ca5fca8985dd99a9d59a94d0592d698d381a7e35be",
            "c57-schema56-native-fifty-sixth-graph.json":
                "211690f3ca097f7bac08de094c5873a28aac2a9f76c54cec5f6362c4ecb44cc6",
            "stage-existing.packet.json":
                "e7c3ff839c28d6c1a9725672601da5fdae8304c41fd637a33e66bf81d907db78",
        })
        self.assertEqual((evidence["github_writes"], evidence["host_writes"],
                          evidence["host_effects"]), (0, 0, 0))

    def test_descriptor_separates_historical_source_from_delivery_parent(self):
        descriptor = _descriptor()
        self.assertIs(operating_cells.validate_continuation_descriptor(
            descriptor, WORKFLOW, operating_cells.FIFTY_SIXTH_SUCCESSOR_REUSABLE),
            descriptor)
        operating_cells.validate_continuation_commit(
            {"sha": SUCCESSOR,
             "parents": [{"sha": operating_cells.FIFTY_SIXTH_DELIVERY_MAIN}]},
            descriptor, SUCCESSOR, operating_cells.FIFTY_SIXTH_RUN + 1,
            operating_cells.FIFTY_SIXTH_SUCCESSOR_REUSABLE)

        delivery = "d" * 40
        separated = deepcopy(descriptor)
        separated["successor"]["first_parent"] = delivery
        with mock.patch.object(operating_cells, "FIFTY_SIXTH_DELIVERY_MAIN", delivery):
            self.assertIs(operating_cells.validate_continuation_descriptor(
                separated, WORKFLOW, operating_cells.FIFTY_SIXTH_SUCCESSOR_REUSABLE),
                separated)
            operating_cells.validate_continuation_commit(
                {"sha": SUCCESSOR, "parents": [{"sha": delivery}]}, separated,
                SUCCESSOR, operating_cells.FIFTY_SIXTH_RUN + 1,
                operating_cells.FIFTY_SIXTH_SUCCESSOR_REUSABLE)
            self.assertNotEqual(operating_cells.FIFTY_SIXTH_MAIN, delivery)

    def test_descriptor_rejects_stale_parent_workflow_and_replay(self):
        for field, value, reason in (
            ("first_parent", "b" * 40, "continuation-fifty-sixth-successor"),
            ("source_workflow_sha256", "c" * 64,
             "continuation-fifty-sixth-successor"),
            ("run_id", operating_cells.FIFTY_SIXTH_RUN,
             "continuation-fifty-sixth-replay"),
        ):
            changed = deepcopy(_descriptor())
            changed["successor"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(Denied, reason):
                operating_cells.validate_continuation_descriptor(
                    changed, changed["successor"]["source_workflow_sha256"],
                    changed["successor"]["reusable_sha"])

    def test_qualification_projects_only_exact_c55_entries(self):
        qualification = _qualification()
        identities = {"runtime_lease_count": 0}

        def validate(value):
            with (
                mock.patch.object(operating_cells, "FIFTY_SIXTH_QUALIFICATION",
                                  ledger.digest(value)),
                mock.patch.object(operating_cells, "FIFTY_SIXTH_GRAPH",
                                  ledger.digest(value["native_fifty_sixth"])),
                mock.patch.object(operating_cells, "_validate_fifty_fourth_qualification",
                                  return_value=identities),
                mock.patch.object(operating_cells,
                                  "validate_fifty_fifth_failed_delivery"),
            ):
                return operating_cells.validate_continuation_qualification(value)

        self.assertEqual(validate(qualification), identities)
        for kind in ("native_intake_catalogue",
                     "native_run_configuration_catalogue"):
            changed = deepcopy(qualification)
            changed["retirement"]["catalogues"][kind]["9" * 64] = "a" * 64
            with self.subTest(kind=kind), self.assertRaisesRegex(
                    Denied, "continuation-fifty-sixth-no-native-intake"):
                validate(changed)

        previous = _previous()
        failed = _failed(previous)
        previous["retirement"]["catalogues"]["native_intake_catalogue"][
            failed["origin"]["entries"]["intake"]["name"]] = "f" * 64
        failed["previous_qualification_sha256"] = ledger.digest(previous)
        with (
            mock.patch.object(operating_cells,
                              "validate_fifty_fifth_failed_delivery"),
            self.assertRaisesRegex(
                Denied, "continuation-fifty-sixth-previous-entry-replay"),
        ):
            operating_cells.fifty_sixth_previous_catalogues(previous, failed)

    def test_prelease_authenticates_c57_and_binds_current_c58_successor(self):
        receipt = _qualification()
        historical_successor = {
            "source_sha": operating_cells.FIFTY_SIXTH_MAIN,
            "run_id": operating_cells.FIFTY_SIXTH_RUN,
            "reusable_sha": operating_cells.FIFTY_SIXTH_REUSABLE,
        }
        current_successor = _descriptor()["successor"]
        descriptor = {"schema": 55, "successor": historical_successor}
        original = SimpleNamespace(
            path=receipt["retirement"]["original_bootstrap"]["path"],
            sha256=receipt["retirement"]["original_bootstrap"]["sha256"],
            value={"operating_continuation": descriptor},
        )
        current = run_factory._BoundSuccessor(
            ledger.canonical(current_successor), object())
        with (
            mock.patch.object(run_factory, "_revalidate_prelease_origin") as prelease,
            mock.patch.object(run_factory, "load_bootstrap", return_value=original),
            mock.patch.object(run_factory, "_continuation_receipt",
                              return_value=(descriptor,
                                            receipt["previous_qualification"], {}, None)),
            mock.patch.object(run_factory, "_failed_delivery_receipt",
                              return_value=(receipt["previous_failed_delivery"],
                                            object(), object())),
            mock.patch.object(run_factory, "_revalidate_fifty_fifth_failed_delivery",
                              return_value=current) as failed,
        ):
            self.assertIs(run_factory._revalidate_fifty_sixth_prelease(
                receipt, "/new/c58/ledger", current_successor), current)
        self.assertEqual(prelease.call_args.args[1:5],
                         ("/new/c58/ledger", 55,
                          operating_cells.FIFTY_SIXTH_RUN,
                          operating_cells.FIFTY_SIXTH_MAIN))
        failed.assert_called_once_with(
            receipt["previous_failed_delivery"], receipt["previous_qualification"],
            "/new/c58/ledger", current_successor)

    def test_origin_chain_preserves_current_successor_binding(self):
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
        successor = _descriptor()["successor"]
        current = run_factory._BoundSuccessor(ledger.canonical(successor), object())

        class EndOfRelevantChain(Exception):
            pass

        with (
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
                SimpleNamespace(value={"ledger_path": "/new/c58/ledger"}),
                ({"schema": 56, "successor": successor}, receipt56, {}, None))
        c56.assert_called_once_with(receipt56, "/new/c58/ledger", successor)
        c50.assert_called_once_with(
            receipt50, "/new/c58/ledger", successor, current_successor=current)
        c48.assert_called_once_with(
            receipt48, "/new/c58/ledger", successor, current_successor=current)

    def test_native_family_uses_exact_c57_tuple(self):
        projected = object()
        with mock.patch.object(operating_cells, "_terminal_native_projection",
                               return_value=projected) as projection:
            self.assertIs(operating_cells.fifty_sixth_native_projection(
                {}, {}, []), projected)
        projection.assert_called_once_with(
            {}, {}, [], operating_cells.FIFTY_SIXTH_REUSABLE,
            operating_cells.FIFTY_SIXTH_GRAPH,
            operating_cells.FIFTY_SIXTH_CHECKS,
            operating_cells.FIFTY_SIXTH_MAIN)

        get = object()
        expected = object()
        with mock.patch.object(run_factory, "_terminal_family",
                               return_value=expected) as family:
            self.assertIs(run_factory._continuation_fifty_sixth_native(get), expected)
        family.assert_called_once_with(
            get, operating_cells.FIFTY_SIXTH_RUN,
            operating_cells.FIFTY_SIXTH_CHECKS,
            operating_cells.fifty_sixth_native_projection)

    def test_current_catalogue_uses_schema56_retired_catalogue(self):
        retired = {"d" * 64: "e" * 64}
        qualified = (
            {"schema": 56},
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

    def test_schema56_observer_uses_current_lightweight_reader(self):
        who = SimpleNamespace(
            run_id=500, caller_sha="1" * 40, reusable_sha="3" * 40,
            job_id=502, check_run_id=503)
        origin = {
            "run_id": 500, "source_sha": "1" * 40,
            "reusable_sha": "3" * 40, "job_id": 500, "check_run_id": 501,
        }
        bootstrap = SimpleNamespace(value={
            "runtime": {"authentication_timeout_seconds": 90},
            "operating_continuation": {"schema": 56},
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


if __name__ == "__main__":
    unittest.main()
