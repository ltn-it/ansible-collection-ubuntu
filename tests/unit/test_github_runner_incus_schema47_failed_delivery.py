"""Schema-47 cleaned failed-delivery continuation without old-run finalization."""

from contextlib import ExitStack, nullcontext
from copy import deepcopy
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock


UNIT = Path(__file__).resolve().parent
FILES = UNIT.parents[1] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))
sys.path.insert(0, str(UNIT))

from incus_lease_issuer import (cleanup_storage, engine_executor, host_api_fence, incus_admin, incus_mutation,
                                ledger, network_fence, operating_cells, operating_custody,
                                run_factory, runtime_rpc)
from incus_lease_issuer.identity import Denied
import test_github_runner_incus_schema46_runtime as schema46


FIXTURE = UNIT / "fixtures/g06-c47-failed-delivery-before-upload.json"


def failure():
    raw = FIXTURE.read_bytes()
    value = json.loads(raw)
    if raw != ledger.canonical(value):
        raise AssertionError("the C47 failed-delivery fixture is not byte-canonical")
    return value


def descriptor():
    return {
        "schema": 47,
        "reason": operating_cells.FORTY_SEVENTH_REASON,
        "qualification": {"path": "/private/c46-qualification.json",
                          "sha256": operating_cells.FORTY_SIXTH_QUALIFICATION},
        "failed_delivery": {"path": "/private/c47-failed-delivery.json",
                            "sha256": operating_cells.FORTY_SEVENTH_FAILED_DELIVERY},
        "successor": {
            "source_sha": "1" * 40,
            "run_id": operating_cells.FORTY_SEVENTH_RUN + 1,
            "run_attempt": 1,
            "first_parent": operating_cells.FORTY_SEVENTH_MAIN,
            "source_workflow_sha256": operating_cells.FORTY_SEVENTH_SUCCESSOR_WORKFLOW,
            "reusable_sha": operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE,
        },
    }


class Schema47DocumentTests(unittest.TestCase):
    def _validate_changed(self, value):
        with mock.patch.object(operating_cells, "FORTY_SEVENTH_FAILED_DELIVERY", ledger.digest(value)):
            return operating_cells.validate_forty_seventh_failed_delivery(value)

    def test_exact_official_document_is_canonical_and_not_a_qualification(self):
        value = failure()
        raw = FIXTURE.read_bytes()
        self.assertEqual(len(raw), 13454)
        self.assertEqual(ledger.digest(value), "502eb01da320f7b38e88a086e49ce216c73ad350191d6bfe17e9d026110b230d")
        self.assertEqual(ledger.digest(value), operating_cells.FORTY_SEVENTH_FAILED_DELIVERY)
        self.assertEqual(ledger.digest(value["native_forty_seventh"]), operating_cells.FORTY_SEVENTH_GRAPH)
        self.assertIs(operating_cells.validate_forty_seventh_failed_delivery(value), value)
        self.assertEqual(value["raw_capture"]["root_finalization"], "pending")
        self.assertFalse(value["raw_capture"]["release_eligible"])
        self.assertTrue(value["origin"]["lease"]["upload_state"]["custody_present"])
        self.assertEqual(set(value["origin"]["lease"]["upload_state"]), {
            "custody_present", "capture_receipt_sha256", "upload_verification",
            "uploaded_evidence", "upload_transport"})

    def test_graph_record_upload_entry_and_capture_tampering_are_rejected(self):
        original = failure()
        cases = []
        changed = deepcopy(original)
        changed["native_forty_seventh"]["jobs"][0]["conclusion"] = "failure"
        cases.append(("graph", changed, "continuation-forty-seventh-failed-delivery"))
        changed = deepcopy(original)
        changed["origin"]["lease"]["closed_record_sha256"] = "0" * 64
        cases.append(("record", changed, "continuation-forty-seventh-closed-record-binding"))
        changed = deepcopy(original)
        changed["origin"]["lease"]["upload_state"]["capture_receipt_sha256"] = "1" * 64
        cases.append(("upload", changed, "continuation-forty-seventh-closed-record-binding"))
        changed = deepcopy(original)
        changed["origin"]["lease"]["upload_state"]["custody_present"] = False
        cases.append(("custody", changed, "continuation-forty-seventh-closed-record-binding"))
        changed = deepcopy(original)
        changed["origin"]["entries"]["configuration"]["inode"] = 0
        cases.append(("entry-inode", changed, "continuation-forty-seventh-original-entry"))
        changed = deepcopy(original)
        changed["raw_capture"]["release_eligible"] = True
        cases.append(("capture", changed, "continuation-forty-seventh-raw-capture"))
        for name, value, reason in cases:
            with self.subTest(name=name), self.assertRaisesRegex(Denied, reason):
                self._validate_changed(value)
        changed = deepcopy(original)
        changed["origin"]["entries"]["intake"]["receipt_sha256"] = "2" * 64
        with self.assertRaisesRegex(Denied, "continuation-forty-seventh-failed-delivery"):
            operating_cells.validate_forty_seventh_failed_delivery(changed)

    def test_missing_field_is_rejected(self):
        changed = failure()
        del changed["origin"]["lease"]["upload_state"]["upload_transport"]
        with (mock.patch.object(operating_cells, "FORTY_SEVENTH_FAILED_DELIVERY", ledger.digest(changed)),
              self.assertRaises(Denied)):
            operating_cells.validate_forty_seventh_failed_delivery(changed)

    def test_descriptor_binds_new_delivery_without_reclassifying_c47(self):
        value = descriptor()
        workflow = operating_cells.FORTY_SEVENTH_SUCCESSOR_WORKFLOW
        controller = operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE
        operating_cells.validate_continuation_descriptor(value, workflow, controller)
        operating_cells.validate_continuation_commit(
            {"sha": "1" * 40, "parents": [{"sha": operating_cells.FORTY_SEVENTH_MAIN}]},
            value, "1" * 40, value["successor"]["run_id"], controller)
        for name, mutate, reason in (
            ("workflow", lambda row: row["successor"].update(source_workflow_sha256="9" * 64),
             "continuation-forty-seventh-successor"),
            ("parent", lambda row: row["successor"].update(first_parent="8" * 40),
             "continuation-forty-seventh-successor"),
            ("failure", lambda row: row["failed_delivery"].update(sha256="7" * 64),
             "continuation-forty-seventh-delivery-binding"),
        ):
            changed = deepcopy(value); mutate(changed)
            with self.subTest(name=name), self.assertRaisesRegex(Denied, reason):
                operating_cells.validate_continuation_descriptor(
                    changed, changed["successor"]["source_workflow_sha256"], controller)
        with (mock.patch.object(operating_cells, "FORTY_SEVENTH_SUCCESSOR_WORKFLOW", None),
              self.assertRaisesRegex(Denied, "continuation-forty-seventh-successor-unpublished")):
            operating_cells.validate_continuation_descriptor(value, workflow, controller)

    def test_native_helper_is_a_separate_exact_c47_family(self):
        projected = failure()["native_forty_seventh"]
        with mock.patch.object(operating_cells, "_terminal_native_projection",
                               return_value=projected) as projection:
            self.assertIs(operating_cells.forty_seventh_native_projection({}, {}, []), projected)
        projection.assert_called_once_with(
            {}, {}, [], operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE,
            operating_cells.FORTY_SEVENTH_GRAPH, operating_cells.FORTY_SEVENTH_CHECKS,
            operating_cells.FORTY_SEVENTH_MAIN)
        with mock.patch.object(run_factory, "_terminal_family", return_value=projected) as family:
            self.assertIs(run_factory._continuation_forty_seventh_native(object()), projected)
        family.assert_called_once_with(
            mock.ANY, operating_cells.FORTY_SEVENTH_RUN, operating_cells.FORTY_SEVENTH_CHECKS,
            operating_cells.forty_seventh_native_projection)


class Schema47CatalogueTests(unittest.TestCase):
    def test_only_the_two_exact_c47_entries_extend_c46_history(self):
        value = failure()
        receipt = {"catalogues": {
            "native_intake_catalogue": {"a" * 64: "b" * 64},
            "native_run_configuration_catalogue": {"c" * 64: "d" * 64},
        }}
        rows = run_factory._forty_seventh_retired_catalogues(value, receipt)
        entries = value["origin"]["entries"]
        self.assertEqual(rows["native_intake_catalogue"], {
            **receipt["catalogues"]["native_intake_catalogue"],
            entries["intake"]["name"]: entries["intake"]["inventory_sha256"]})
        self.assertEqual(rows["native_run_configuration_catalogue"], {
            **receipt["catalogues"]["native_run_configuration_catalogue"],
            entries["configuration"]["name"]: entries["configuration"]["inventory_sha256"]})
        replay = deepcopy(receipt)
        replay["catalogues"]["native_intake_catalogue"][entries["intake"]["name"]] = "e" * 64
        with self.assertRaisesRegex(Denied, "continuation-forty-seventh-entry-replay"):
            run_factory._forty_seventh_retired_catalogues(value, replay)

    def test_direct_revalidator_uses_exact_entry_pins_not_the_current_catalogue(self):
        value = failure()
        previous = {"schema": 46}
        old = SimpleNamespace(
            path=value["origin"]["bootstrap"]["path"],
            sha256=operating_cells.FORTY_SEVENTH_BOOTSTRAP,
            file_stamp=(64517, 2127800),
            value={"ledger_path": value["origin"]["bank"]["path"]},
        )
        prior_descriptor = {"schema": 46, "successor": {
            "source_sha": operating_cells.FORTY_SEVENTH_MAIN,
            "run_id": operating_cells.FORTY_SEVENTH_RUN,
            "reusable_sha": operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE,
        }}
        configuration = SimpleNamespace(registry_path="/registry", registry_sha256="3" * 64)
        sealed = {"invocation": {"selector": "heavy/keycloak-heavy/ubuntu-24.04"}}

        class PastEntries(Exception):
            pass

        with (mock.patch.object(run_factory, "load_bootstrap", return_value=old),
              mock.patch.object(run_factory, "_continuation_receipt",
                                return_value=(prior_descriptor, previous, {}, None)),
              mock.patch.object(run_factory.installation, "_open_directory", return_value=99),
              mock.patch.object(run_factory.os, "fstat", return_value=SimpleNamespace(st_dev=1, st_ino=2)),
              mock.patch.object(run_factory.os, "close"),
              mock.patch.object(run_factory, "_retired_original_entries",
                                return_value=(value["origin"]["entries"], configuration, sealed)) as entries,
              mock.patch.object(run_factory, "_current_configuration_catalogue") as current,
              mock.patch.object(run_factory.policy_registry, "load_registry", side_effect=PastEntries)):
            with self.assertRaises(PastEntries):
                run_factory._revalidate_forty_seventh_failed_delivery(
                    value, previous, "/new/ledger", descriptor()["successor"])
        entries.assert_called_once_with(
            old, value["origin"]["entries"], operating_cells.FORTY_SEVENTH_MAIN,
            operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE,
            operating_cells.FORTY_SEVENTH_RUN, operating_cells.FORTY_SEVENTH_CHECKS[0],
            revalidating=True)
        current.assert_not_called()

    def test_origin_retires_c46_plus_c47_before_accepting_the_new_successor(self):
        previous, catalogues, ninth = schema46._closed_history()
        c46 = {"previous_qualification": previous, "catalogues": {
            "native_intake_catalogue": catalogues[45]["native_intake_catalogue"].copy(),
            "native_run_configuration_catalogue":
                catalogues[45]["native_run_configuration_catalogue"].copy(),
        }}
        value = failure()
        wanted = run_factory._forty_seventh_retired_catalogues(value, c46)
        route = descriptor()
        counts = {"native_intake_catalogue": {}, "native_run_configuration_catalogue": {}}
        bootstrap = SimpleNamespace(sha256="f" * 64, value={"ledger_path": "/active-bank", "cells": {}})
        revalidators = (
            "_revalidate_forty_seventh_failed_delivery", "_revalidate_forty_sixth_prelease",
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
            for name in revalidators:
                stack.enter_context(mock.patch.object(run_factory, name))
            stack.enter_context(mock.patch.object(run_factory, "_failed_delivery_receipt",
                                                  return_value=(value, None, None)))
            stack.enter_context(mock.patch.object(run_factory, "_ninth_retired_partial_projection",
                                                  return_value=ninth["retirement"]))
            catalogue = stack.enter_context(mock.patch.object(run_factory, "_continuation_catalogue"))
            stack.enter_context(mock.patch.object(run_factory, "_require_continuation_bank"))
            run_factory._continuation_origin_observations(bootstrap, (route, c46, counts, None))
        intake_call, configuration_call = catalogue.call_args_list
        self.assertEqual(intake_call.kwargs["retired"], wanted["native_intake_catalogue"])
        self.assertEqual(configuration_call.kwargs["retired"],
                         wanted["native_run_configuration_catalogue"])

    def test_current_catalogue_skips_c47_and_reads_only_the_new_successor(self):
        value = failure()
        receipt = {"catalogues": {
            "native_intake_catalogue": {"a" * 64: "b" * 64},
            "native_run_configuration_catalogue": {"c" * 64: "d" * 64},
        }}
        route = descriptor()
        retired = run_factory._forty_seventh_retired_catalogues(
            value, receipt)["native_run_configuration_catalogue"]
        new_name = "f" * 64
        root = object()
        row = object()
        with (mock.patch.object(run_factory, "_continuation_receipt",
                                return_value=(route, receipt, {}, None)),
              mock.patch.object(run_factory, "_failed_delivery_receipt",
                                return_value=(value, None, None)),
              mock.patch.object(run_factory, "_continuation_origin_absent"),
              mock.patch.object(run_factory.run_intake, "_directory_identity", return_value=(41, 42)),
              mock.patch.object(run_factory.run_intake, "_entries",
                                side_effect=[set(retired) | {new_name}, set(retired) | {new_name}]),
              mock.patch.object(run_factory, "_read_complete", return_value=row) as read,
              mock.patch.object(run_factory.installation, "_open_directory", return_value=77),
              mock.patch.object(run_factory.os, "close")):
            self.assertEqual(run_factory._current_configuration_catalogue(
                SimpleNamespace(value={}), root), [row])
        read.assert_called_once_with(Path(run_factory.ROOT) / new_name)


class Schema47BoundaryTests(unittest.TestCase):
    def _old_bootstrap(self, value):
        return SimpleNamespace(
            path=value["origin"]["bootstrap"]["path"],
            sha256=operating_cells.FORTY_SEVENTH_BOOTSTRAP,
            file_stamp=(64517, 2127800),
            value={"ledger_path": value["origin"]["bank"]["path"]},
        )

    def _prior_descriptor(self):
        return {"schema": 46, "successor": {
            "source_sha": operating_cells.FORTY_SEVENTH_MAIN,
            "run_id": operating_cells.FORTY_SEVENTH_RUN,
            "reusable_sha": operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE,
        }}

    def test_successor_bank_may_not_alias_the_closed_c47_bank(self):
        value = failure()
        previous = {"schema": 46}
        old = self._old_bootstrap(value)
        bank = value["origin"]["bank"]
        with (mock.patch.object(run_factory, "load_bootstrap", return_value=old),
              mock.patch.object(run_factory, "_continuation_receipt",
                                return_value=(self._prior_descriptor(), previous, {}, None)),
              mock.patch.object(run_factory.installation, "_open_directory", return_value=99),
              mock.patch.object(run_factory.os, "fstat",
                                return_value=SimpleNamespace(st_dev=bank["device"], st_ino=bank["inode"])),
              mock.patch.object(run_factory.os, "close"),
              self.assertRaisesRegex(Denied, "continuation-forty-seventh-bank-alias")):
            run_factory._revalidate_forty_seventh_failed_delivery(
                value, previous, "/new/ledger", descriptor()["successor"])

    def test_empty_successor_bank_binds_retained_deadline_to_exact_c47_record(self):
        lease_id = operating_cells.FORTY_SEVENTH_LEASE
        successor = descriptor()["successor"]
        identity = (operating_cells.FORTY_SEVENTH_RUN, operating_cells.FORTY_SEVENTH_MAIN,
                    operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE)
        policy = SimpleNamespace(sha256="e" * 64)
        config = SimpleNamespace(host_api_fence_policy_path="/unit/policy",
                                 host_api_fence_policy_sha256=policy.sha256)
        baseline = {"baseline_sha256": "f" * 64, "policy_sha256": policy.sha256,
                    "nft_table_handle": 111}
        deadline = 1800000000
        source = {"audience": "urn:unit:c47", "token_id_sha256": "a" * 64,
                  "valid_until": deadline}
        target = "fence:" + lease_id
        record = {
            "state": "closed",
            "identity": {"run_id": identity[0], "caller_sha": identity[1], "reusable_sha": identity[2]},
            "authorizations": [source],
            "effects": {
                "create": {"operation": "fence-create", "state": "verified", "target": target, "at": 10,
                           "host_api": baseline, "fence": {"host_ifindex": 41}},
                "grant": {"operation": "fence-renew", "state": "verified",
                          "target": target + ":" + source["token_id_sha256"], "at": 11,
                          "host_api_authorization": {
                              "baseline_sha256": baseline["baseline_sha256"], "host_ifindex": 41,
                              "peer_ipv4": "10.250.23.2", "issued_boot_ns": 1000000000,
                              "authorization_sha256": ledger.digest(source), "allow_expires_at": deadline}},
                "withdraw": {"operation": "fence-disable", "state": "verified", "target": target, "at": 12,
                             "host_api_withdrawal": {
                                 "baseline_sha256": baseline["baseline_sha256"]}},
                "remove": {"operation": "fence-remove", "state": "verified", "target": target, "at": 13},
            },
        }
        store = mock.Mock()
        store.lease_ids.return_value = ()
        store.host_api_claimants.return_value = ()
        def verify(candidate, *, observed_deadline=deadline, lease_ids=()):
            store.lease_ids.return_value = lease_ids
            store.read.return_value = candidate
            with (mock.patch.object(host_api_fence, "_bound", return_value=policy),
                  mock.patch.object(host_api_fence, "_host", return_value=nullcontext()),
                  mock.patch.object(host_api_fence, "_baseline", return_value=baseline),
                  mock.patch.object(host_api_fence, "_readback",
                                    return_value=(baseline["nft_table_handle"], 99, 0, observed_deadline)),
                  mock.patch.object(ledger, "Ledger", return_value=nullcontext(store))):
                return run_factory._twelfth_host_fence(
                    config, 41, "/unit/successor-bank", successor,
                    original_lease=lease_id, retained_record=candidate, retained_identity=identity)

        self.assertIsNone(verify(record))
        with (mock.patch.object(host_api_fence, "_bound", return_value=policy),
              mock.patch.object(host_api_fence, "_host", return_value=nullcontext()),
              mock.patch.object(host_api_fence, "_baseline", return_value=baseline),
              mock.patch.object(host_api_fence, "_readback",
                                return_value=(baseline["nft_table_handle"], 99, 0, deadline)),
              mock.patch.object(ledger, "Ledger", return_value=nullcontext(store)),
              self.assertRaisesRegex(Denied, "continuation-twelfth-host-fence-withdrawn")):
            run_factory._twelfth_host_fence(
                config, 41, "/unit/successor-bank", successor, original_lease=lease_id)

        variants = []
        changed = deepcopy(record); changed["identity"]["caller_sha"] = "0" * 40
        variants.append(("identity", changed, deadline, ()))
        changed = deepcopy(record); changed["effects"]["grant"]["host_api_authorization"]["allow_expires_at"] += 1
        variants.append(("deadline", changed, deadline, ()))
        changed = deepcopy(record); changed["effects"]["create"]["host_api"] = {**baseline, "nft_table_handle": 112}
        variants.append(("baseline", changed, deadline, ()))
        changed = deepcopy(record); changed["effects"]["create"]["fence"]["host_ifindex"] = 42
        variants.append(("ifindex", changed, deadline, ()))
        changed = deepcopy(record); changed["effects"]["grant"]["target"] = target + ":" + "b" * 64
        variants.append(("target", changed, deadline, ()))
        changed = deepcopy(record)
        changed["effects"]["grant"]["host_api_authorization"]["authorization_sha256"] = "c" * 64
        variants.append(("authorization", changed, deadline, ()))
        changed = deepcopy(record); changed["effects"]["withdraw"]["at"] = 9
        variants.append(("order", changed, deadline, ()))
        changed = deepcopy(record); changed["state"] = "retained"
        variants.append(("state", changed, deadline, ()))
        variants.append(("successor-not-empty", record, deadline, (lease_id,)))
        for name, candidate, observed_deadline, lease_ids in variants:
            with self.subTest(name=name), self.assertRaisesRegex(
                    Denied, "continuation-twelfth-host-fence-withdrawn"):
                verify(candidate, observed_deadline=observed_deadline, lease_ids=lease_ids)

    def test_live_revalidator_binds_raw_record_and_rejects_upload_return(self):
        value = failure()
        previous = {"schema": 46}
        old = self._old_bootstrap(value)
        configuration = SimpleNamespace(
            registry_path="/registry", registry_sha256="3" * 64,
            preparation_config_path="/preparation", preparation_config_sha256="4" * 64)
        sealed = {"invocation": {"selector": "heavy/keycloak-heavy/ubuntu-24.04"}}
        terminal = {
            "run_id": operating_cells.FORTY_SEVENTH_RUN, "run_attempt": 1,
            "job_id": operating_cells.FORTY_SEVENTH_CHECKS[0],
            "check_run_id": operating_cells.FORTY_SEVENTH_CHECKS[0],
            "source_sha": operating_cells.FORTY_SEVENTH_MAIN,
            "controller_sha": operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE,
            "conclusion": "failure", "native_sha256": value["origin"]["lease"]["native_sha256"],
            "observed_at": 1796523091,
        }
        effects = {}
        for index, (created, removed) in enumerate(tuple(ledger.CREATES.items())[:9]):
            target = f"target-{index}"
            effects[f"create-{index}"] = {"operation": created, "target": target, "state": "verified"}
            effects[f"remove-{index}"] = {"operation": removed, "target": target, "state": "verified"}
        engine_start = next(row for row in effects.values() if row["operation"] == "engine-start")
        engine_start.update(
            engine_capture={"exact": "capture"}, engine_exit={"exit_code": 0, "signal": None},
            evidence_sha256=value["origin"]["lease"]["engine_start"]["evidence_sha256"])
        for index in range(10):
            effects[f"supplement-{index}"] = {
                "operation": "fence-disable", "target": f"supplement-{index}", "state": "verified"}
        base_record = {
            "state": "closed", "cell_sha256": value["origin"]["lease"]["cell_sha256"],
            "native_terminal": terminal, "effects": effects, "custody": {"state": "returned"},
        }
        real_digest = ledger.digest
        terminal_projection = {key: terminal[key] for key in (
            "run_id", "job_id", "check_run_id", "conclusion", "native_sha256", "observed_at")}

        class Store:
            def __init__(self, record):
                self.path = Path(value["origin"]["bank"]["path"])
                self.record = record

            def __enter__(self):
                return self

            def __exit__(self, *unused):
                return False

            def lease_ids(self):
                return (operating_cells.FORTY_SEVENTH_LEASE,)

            def read(self, lease_id):
                self.asserted = lease_id
                return self.record

        proof = SimpleNamespace(sha256=value["origin"]["bank"]["state_file_sha256"])
        stamp = (value["origin"]["bank"]["state_file_device"],
                 value["origin"]["bank"]["state_file_inode"], 0, 0, 0, 0, 0)

        def execute(record, record_digest=operating_cells.FORTY_SEVENTH_CLOSED_RECORD):
            store = Store(record)

            def digest(row):
                if row is record:
                    return record_digest
                if row == terminal_projection:
                    return value["origin"]["lease"]["native_terminal_sha256"]
                if row == engine_start["engine_capture"]:
                    return value["origin"]["lease"]["engine_start"]["capture_sha256"]
                if row == engine_start["engine_exit"]:
                    return value["origin"]["lease"]["engine_start"]["exit_sha256"]
                return real_digest(row)

            with (mock.patch.object(run_factory, "load_bootstrap", return_value=old),
                  mock.patch.object(run_factory, "_continuation_receipt",
                                    return_value=(self._prior_descriptor(), previous, {}, None)),
                  mock.patch.object(run_factory.installation, "_open_directory", return_value=99),
                  mock.patch.object(run_factory.os, "fstat", return_value=SimpleNamespace(st_dev=1, st_ino=2)),
                  mock.patch.object(run_factory.os, "close"),
                  mock.patch.object(run_factory, "_retired_original_entries",
                                    return_value=(value["origin"]["entries"], configuration, sealed)),
                  mock.patch.object(run_factory.policy_registry, "load_registry", return_value=object()),
                  mock.patch.object(run_factory.preparation, "_config",
                                    return_value=(SimpleNamespace(), object(), object())),
                  mock.patch.object(run_factory.ledger, "_observe_historical_bank",
                                    return_value=nullcontext()),
                  mock.patch.object(run_factory.ledger, "Ledger", return_value=store),
                  mock.patch.object(run_factory.installation, "_file",
                                    return_value=(proof, b"", stamp)),
                  mock.patch.object(run_factory.ledger, "digest", side_effect=digest),
                  mock.patch.object(operating_custody, "_terminal_record"),
                  mock.patch.object(ledger.Ledger, "_cleanup_complete"),
                  mock.patch.object(ledger.Ledger, "_owned_instance_deleted"),
                  mock.patch.object(run_factory, "_revalidate_forty_seventh_absence")):
                return run_factory._revalidate_forty_seventh_failed_delivery(
                    value, previous, "/new/ledger", descriptor()["successor"])

        self.assertIsNone(execute(base_record))
        returned_upload = deepcopy(base_record)
        returned_upload["upload_transport"] = None
        with self.assertRaisesRegex(Denied, "continuation-forty-seventh-before-upload"):
            execute(returned_upload)
        with self.assertRaisesRegex(Denied, "continuation-forty-seventh-original-terminal"):
            execute(base_record, "0" * 64)

    def test_controls_bind_both_c46_qualification_and_c47_failure_stamp(self):
        value = failure()
        route = descriptor()
        bootstrap = SimpleNamespace(
            path="/private/bootstrap.json", sha256="4" * 64, file_stamp=(1, 2, 3),
            collector=object(), value={})
        with (mock.patch.object(run_factory, "load_bootstrap", return_value=bootstrap),
              mock.patch.object(run_factory.collector, "_controls", return_value={}),
              mock.patch.object(run_factory, "_continuation_receipt",
                                return_value=(route, {"schema": 46}, {}, (4, 5, 6))),
              mock.patch.object(run_factory, "_failed_delivery_receipt",
                                return_value=(value, object(), (7, 8, 9)))):
            actual = run_factory._controls(bootstrap)
        expected = ledger.digest({
            "bootstrap_sha256": bootstrap.sha256,
            "stamp": [1, 2, 3],
            "collector": {},
            "operating_continuation": {
                "qualification_sha256": operating_cells.FORTY_SIXTH_QUALIFICATION,
                "file_stamp": [4, 5, 6],
                "failed_delivery_sha256": operating_cells.FORTY_SEVENTH_FAILED_DELIVERY,
                "failed_delivery_file_stamp": [7, 8, 9],
            },
        })
        self.assertEqual(actual, expected)

    def test_receipt_keeps_c46_qualification_separate_from_c47_failure(self):
        route = descriptor()
        c46 = {"schema": 46, "qualification": "last-success"}
        raw = ledger.canonical(c46)
        proof = SimpleNamespace(sha256=operating_cells.FORTY_SIXTH_QUALIFICATION)
        bootstrap = {
            "operating_continuation": route,
            "source_workflow_sha256": operating_cells.FORTY_SEVENTH_SUCCESSOR_WORKFLOW,
            "source_identity": {"reusable_sha": operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE},
        }
        counts = {"native_intake_catalogue": {}, "native_run_configuration_catalogue": {}}
        with (mock.patch.object(operating_cells, "validate_continuation_descriptor"),
              mock.patch.object(run_factory.installation, "_file",
                                return_value=(proof, raw, (1, 2, 3))),
              mock.patch.object(run_factory, "_failed_delivery_receipt",
                                return_value=(failure(), object(), (4, 5, 6))) as failed,
              mock.patch.object(operating_cells, "validate_continuation_qualification",
                                return_value=counts)):
            actual = run_factory._continuation_receipt(bootstrap)
        self.assertEqual(actual, (route, c46, counts, (1, 2, 3)))
        failed.assert_called_once_with(route)

        wrong = ledger.canonical({"schema": 47})
        with (mock.patch.object(operating_cells, "validate_continuation_descriptor"),
              mock.patch.object(run_factory.installation, "_file",
                                return_value=(proof, wrong, (1, 2, 3))),
              self.assertRaisesRegex(Denied, "continuation-forty-seventh-base-qualification-kind")):
            run_factory._continuation_receipt(bootstrap)

    def test_any_returned_owned_resource_blocks_the_successor(self):
        owner = SimpleNamespace(
            incus={"project": "owned-project", "network": "owned-network",
                   "pool": "owned-pool", "instance": "owned-instance"},
            creator_targets={"certificate-create": "certificate:abc"},
            engine_descriptor_bytes=ledger.canonical({
                "engine": {"storage_root": "/private/storage", "runroot": "/private/runroot"},
                "output_path": "/private/output", "context_path": "/private/context"}),
        )
        config = SimpleNamespace(
            incus_socket_path="/private/incus.sock",
            network_fence_policy_path="/private/fence.json",
            network_fence_policy_sha256="5" * 64,
        )
        admin = mock.Mock()
        admin.pool_volumes.return_value = []
        cleanup = mock.Mock()
        cleanup.readback.side_effect = lambda kind: {
            "state": "present" if kind == "project" else "absent_observed"}
        cleanup.certificates_absent.return_value = True
        with (mock.patch.object(run_factory.cell_contract, "owned_cell_for_cleanup", return_value=owner),
              mock.patch.object(incus_admin, "RootIncusAdmin", return_value=admin),
              mock.patch.object(incus_mutation, "RootIncusCleanup", return_value=cleanup),
              mock.patch.object(network_fence, "_bound_policy", return_value=object()),
              self.assertRaisesRegex(Denied, "continuation-forty-seventh-incus-absence")):
            run_factory._revalidate_forty_seventh_absence(
                config, object(), "selector", object(), {}, "/new/ledger", descriptor()["successor"])

    def test_double_absence_keeps_fence_storage_and_slice_guards(self):
        owner = SimpleNamespace(
            incus={"project": "owned-project", "network": "owned-network",
                   "pool": "owned-pool", "instance": "owned-instance"},
            creator_targets={"certificate-create": "certificate:abc"},
            engine_descriptor_bytes=ledger.canonical({
                "engine": {"storage_root": "/private/storage", "runroot": "/private/runroot"},
                "output_path": "/private/output", "context_path": "/private/context"}),
        )
        config = SimpleNamespace(
            incus_socket_path="/private/incus.sock",
            network_fence_policy_path="/private/fence.json",
            network_fence_policy_sha256="5" * 64,
        )
        admin = mock.Mock(); admin.pool_volumes.return_value = []
        cleanup = mock.Mock()
        cleanup.readback.return_value = {"state": "absent_observed"}
        cleanup.certificates_absent.return_value = True
        retained = {}
        with (mock.patch.object(run_factory.cell_contract, "owned_cell_for_cleanup", return_value=owner),
              mock.patch.object(incus_admin, "RootIncusAdmin", return_value=admin),
              mock.patch.object(incus_mutation, "RootIncusCleanup", return_value=cleanup),
              mock.patch.object(network_fence, "_bound_policy", return_value=object()),
              mock.patch.object(network_fence, "_removed_observed",
                                return_value={"host_ifindex": 41}) as removed,
              mock.patch.object(run_factory, "_twelfth_host_fence") as fence,
              mock.patch.object(cleanup_storage, "_absent") as storage,
              mock.patch.object(engine_executor, "_slice_inactive") as inactive):
            run_factory._revalidate_forty_seventh_absence(
                config, object(), "selector", object(), retained, "/new/ledger", descriptor()["successor"])
        self.assertEqual(cleanup.readback.call_count, 6)
        self.assertEqual(removed.call_count, 2)
        self.assertEqual(fence.call_count, 2)
        for call in fence.call_args_list:
            self.assertIs(call.kwargs["retained_record"], retained)
            self.assertEqual(call.kwargs["retained_identity"], (
                operating_cells.FORTY_SEVENTH_RUN, operating_cells.FORTY_SEVENTH_MAIN,
                operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE))
        self.assertEqual(storage.call_count, 2)
        self.assertEqual(inactive.call_count, 2)

    def test_schema47_uses_private_observer_reader(self):
        who = SimpleNamespace(run_id=500, caller_sha="1" * 40, reusable_sha="3" * 40,
                              job_id=502, check_run_id=503)
        origin = {"run_id": 500, "source_sha": "1" * 40, "reusable_sha": "3" * 40,
                  "job_id": 500, "check_run_id": 501}
        bootstrap = SimpleNamespace(value={"runtime": {"authentication_timeout_seconds": 5},
                                           "operating_continuation": {"schema": 47}})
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
