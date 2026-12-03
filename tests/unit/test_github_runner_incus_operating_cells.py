"""Pure operating-cell semantics; no native commit/image/capacity authority."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))
from incus_lease_issuer import cell_contract, engine_policy, identity, ledger, operating_cells as cells
from incus_lease_issuer.identity import Denied


def fixture(case="failure"):
    native = identity.Policy("ltn-it/ansible-collection-supplementary", 1103407173, 54334171, "a" * 40,
        214182490, ".github/workflows/collection-ci.yml", "ltn-it/modulix-validation",
        ".github/workflows/collection-quality-profile-isolated.yml", "b" * 40, 78, "incus-runner-01", 996,
        frozenset({76040632, 247824904}), "repo:ltn-it/ansible-collection-supplementary:environment:heavy-isolated-pilot",
        required_native_job_name="Source / Operating custody / " + case)
    value = {"schema": 1, "kind": "operating",
        "candidate": {"repository": native.repository, "source_sha": native.caller_sha,
            "artifact": "collection-candidate-" + native.caller_sha, "archive_sha256": "c" * 64},
        "controller": {"repository": native.reusable_repository, "source_sha": "d" * 40,
            "archive_sha256": "e" * 64, "files": {"controller.py": "f" * 64}},
        "operating": {"case": case, "target": cells.TARGET, "image": cells.IMAGE},
        "github": {"job": "operating-cells", "workflow": "Collection CI"}, "engine": {"template": "inert"},
        "incus": {"project_limits": {"cpu": 1, "memory_bytes": cells.MEMORY, "disk_bytes": cells.PROJECT_RESERVATION,
                                    "instances": 1, "virtual_machines": 1, "containers": 0}}}
    return value, native, {"run_id": 501}


class OperatingCellTests(unittest.TestCase):
    def test_private_cached_image_is_only_requested_for_the_two_bound_business_vm_cases(self):
        for profile, scenario in (("heavy", "keycloak-heavy"),
                                  ("application_acceptance", "keycloak-application-acceptance")):
            env = {"QUALITY_INPUT_PROFILE": profile, "QUALITY_INPUT_SCENARIO": scenario,
                   "QUALITY_INPUT_TARGET": "ubuntu-24.04", "QUALITY_INPUT_INSTANCE_TYPE": "vm",
                   "QUALITY_INPUT_IMAGE": cells.IMAGE}
            self.assertTrue(cells.uses_cached_vm_image(env))
            for key, bad in (("PROFILE", "tiny"), ("SCENARIO", "keycloak-tiny"), ("TARGET", "rhel-9"),
                             ("INSTANCE_TYPE", "container"), ("IMAGE", "images:ubuntu/24.04"),
                             ("IMAGE", "0" * 64)):
                with self.subTest(profile=profile, key=key, bad=bad):
                    self.assertFalse(cells.uses_cached_vm_image(env | {"QUALITY_INPUT_" + key: bad}))
        self.assertTrue(cells.uses_cached_vm_image({"QUALITY_INPUT_PROFILE": "operating"}))

    def test_private_cache_adds_disk_quota_only_for_the_two_business_profiles(self):
        certificate = "a" * 64
        template = {
            "server": "https://192.0.2.11:8443",
            "server_certificate": {"path": "/unit/server.pem", "sha256": certificate},
            "pool": "test-pool", "project_prefix": "test-", "ipv4_address": "10.0.0.1/24",
            "dns_domain": "unit.test",
            "project_limits": {"cpu": 1, "memory_bytes": 2 * 1024**3, "disk_bytes": 0,
                               "instances": 1, "virtual_machines": 1, "containers": 0},
        }
        env = {"QUALITY_INPUT_TARGET": cells.TARGET, "QUALITY_INPUT_INSTANCE_TYPE": "vm",
               "QUALITY_INPUT_IMAGE": cells.IMAGE, "QUALITY_INPUT_DISK_LIMIT": "24GiB",
               "QUALITY_INPUT_CPU_LIMIT": "1", "QUALITY_INPUT_MEMORY_LIMIT": "2GiB"}
        guest = 24 * 1024**3
        with patch.object(cell_contract.installation, "_file",
                          return_value=(SimpleNamespace(sha256=certificate), b"", ())):
            for profile, scenario in sorted(cells.BUSINESS_VM_PROFILES):
                env.update(QUALITY_INPUT_PROFILE=profile, QUALITY_INPUT_SCENARIO=scenario)
                with self.subTest(profile=profile):
                    template["project_limits"]["disk_bytes"] = guest
                    with self.assertRaisesRegex(Denied, "cell-project-quota"):
                        cell_contract._validate_incus_template(template, env)
                    template["project_limits"]["disk_bytes"] = guest + cells.IMAGE_RESERVATION
                    self.assertEqual(cell_contract._validate_incus_template(template, env), template)
            template["project_limits"]["disk_bytes"] = guest
            self.assertEqual(cell_contract._validate_incus_template(template, env | {
                "QUALITY_INPUT_PROFILE": "heavy", "QUALITY_INPUT_SCENARIO": "other-heavy",
            }), template)
            value, native, who = fixture()
            operating = cells.environment(value, native, who)
            template["project_limits"] = value["incus"]["project_limits"]
            self.assertEqual(cell_contract._validate_incus_template(template, operating), template)
            self.assertEqual(template["project_limits"]["disk_bytes"], cells.PROJECT_RESERVATION)

    def test_all_three_closed_cases_exact_environment_and_sizes(self):
        for case in cells.CASES:
            value, native, who = fixture(case)
            selected = cells.validate(value, native, who)
            env = cells.environment(value, native, who)
            self.assertEqual(set(env), engine_policy.ENV_KEYS | {"QUALITY_OPERATING_CASE", "QUALITY_OPERATING_SPEC"})
            self.assertEqual(env["QUALITY_INPUT_ROLES"], "")
            self.assertEqual(env["QUALITY_INPUT_PROFILE"], "operating")
            self.assertEqual(env["QUALITY_INPUT_DISK_LIMIT"], "6GiB")
            self.assertEqual(env["QUALITY_INPUT_JUNIT_REQUIRED"], "false")
            self.assertEqual(env["QUALITY_INPUT_ALLURE_REQUIRED"], "false")
            self.assertEqual(selected.spec["root_disk_bytes"], 5368709120)
            self.assertEqual(selected.spec["state_disk_bytes"], 524288000)
            self.assertEqual(selected.spec["image_reservation_bytes"], 4294967296)
            self.assertEqual(selected.spec["project_reservation_bytes"], 10737418240)
            self.assertEqual(selected.spec["cpu"], 1)
            self.assertEqual(selected.spec["memory_bytes"], 2147483648)
            self.assertEqual(selected.spec["total_disk_bytes"], 6442450944)
            self.assertEqual(len(selected.spec), 12)
            self.assertEqual(cells.selector(case), "operating-" + case)
            self.assertEqual(selected.instance_name, cell_contract._bounded("g06-operating-" + case + "-501-1-ubuntu-24.04", 63))
            self.assertEqual(env["QUALITY_OPERATING_SPEC"].encode(), selected.spec_bytes)
            changed = selected.spec; changed["cpu"] = 99
            self.assertEqual(selected.spec["cpu"], 1)

    def test_unknown_case_business_kind_matrix_or_job_mismatch_cannot_use_empty_roles(self):
        original, native, who = fixture()
        for change in ({"kind": "business"}, {"matrix": {"roles": []}}, {"kind": True}):
            value = {**original, **change}
            with self.subTest(change=change), self.assertRaises(Denied): cells.validate(value, native, who)
        for case in ("heavy", "success", "failure/../heavy", True):
            value = deepcopy(original); value["operating"]["case"] = case
            with self.assertRaises(Denied): cells.validate(value, native, who)
        with self.assertRaises(Denied):
            cells.validate(original, replace(native, required_native_job_name="heavy / application / ubuntu-24.04"), who)

    def test_source_controller_candidate_and_native_domain_are_independent_exact_refs(self):
        original, native, who = fixture()
        self.assertNotEqual(original["controller"]["source_sha"], native.reusable_sha)
        cells.validate(original, native, who)
        for section, key, value in (("candidate", "source_sha", "9" * 40),
                                   ("candidate", "artifact", "other-candidate"),
                                   ("controller", "repository", "ltn-it/foreign")):
            bad = deepcopy(original); bad[section][key] = value
            with self.assertRaises(Denied): cells.validate(bad, native, who)
        with self.assertRaises(Denied): cells.validate(original, replace(native, repository_id=1269461997), who)
        with self.assertRaises(Denied): cells.validate(original, native, {"run_id": True})

    def test_fixed_operating_domain_is_separate_and_binds_the_admitted_run(self):
        value, legacy, who = fixture()
        path = ".github/workflows/g06-runner01.yml"
        fixed = identity.FixedRunner01Policy(**(vars(legacy) | {
            "workflow_id": 321,
            "workflow_path": path,
            "reusable_path": path,
            "required_native_job_name": "Runner01 suite / Operating custody / failure",
            "fixed_runner01_run_id": who["run_id"],
        }))
        self.assertEqual(cells.environment(value, fixed, who)["GITHUB_RUN_ID"], "501")
        with self.assertRaisesRegex(Denied, "operating-fixed-run-binding"):
            cells.validate(value, fixed, {"run_id": 502})
        with self.assertRaisesRegex(Denied, "operating-source-domain"):
            cells.validate(value, replace(legacy, workflow_path=path), who)
        with self.assertRaisesRegex(Denied, "operating-source-domain"):
            cells.validate(value, replace(legacy, workflow_id=fixed.workflow_id), who)
        with self.assertRaisesRegex(Denied, "invalid-policy-fixed-runner01"):
            cells.validate(value, replace(fixed, workflow_path=legacy.workflow_path), who)

    def test_plain_fixed_image_and_vm_vs_project_reservations_cannot_be_overridden(self):
        original, native, who = fixture()
        for image in ("quality:" + cells.IMAGE, "images:ubuntu/24.04", "9" * 64, ""):
            bad = deepcopy(original); bad["operating"]["image"] = image
            with self.assertRaises(Denied): cells.validate(bad, native, who)
        for key, number in (("cpu", True), ("cpu", 2), ("memory_bytes", 1),
                            ("disk_bytes", cells.TOTAL_DISK), ("virtual_machines", 2), ("containers", 1)):
            bad = deepcopy(original); bad["incus"]["project_limits"][key] = number
            with self.assertRaises(Denied): cells.validate(bad, native, who)
        bad = deepcopy(original); bad["operating"]["cpu"] = 1
        with self.assertRaises(Denied): cells.validate(bad, native, who)

    def test_initial_main_checks_actual_tuple_shape_not_an_approval_boolean(self):
        sha = "a" * 40
        cells.validate_initial_main({"sha": sha, "parents": [{"sha": cells.INITIAL_MAIN}, {"sha": "b" * 40}]}, sha)
        for commit in ({"sha": sha, "parents": [{"sha": "b" * 40}, {"sha": cells.INITIAL_MAIN}]},
                       {"sha": "b" * 40, "parents": [{"sha": cells.INITIAL_MAIN}]},
                       {"sha": sha, "parents": []}, {"approved": True},
                       {"sha": sha, "parents": [{"sha": cells.INITIAL_MAIN}] * 2}):
            with self.assertRaises(Denied): cells.validate_initial_main(commit, sha)

    def test_closed_native_failure_accepts_only_a_new_exact_successor(self):
        self.assertNotEqual(cells.TWENTY_THIRD_SUCCESSOR_WORKFLOW, cells.TWENTY_SECOND_SUCCESSOR_WORKFLOW)
        self.assertNotEqual(cells.TWENTY_THIRD_SUCCESSOR_REUSABLE, cells.TWENTY_SECOND_SUCCESSOR_REUSABLE)
        original = {
            "schema": 23, "reason": cells.TWENTY_THIRD_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.TWENTY_THIRD_QUALIFICATION},
            "successor": {"source_sha": "8" * 40, "run_id": 50000000000, "run_attempt": 1,
                          "first_parent": cells.TWENTY_THIRD_MAIN,
                          "source_workflow_sha256": cells.TWENTY_THIRD_SUCCESSOR_WORKFLOW,
                          "reusable_sha": cells.TWENTY_THIRD_SUCCESSOR_REUSABLE},
        }
        caller = original["successor"]["source_sha"]
        commit = {"sha": caller, "parents": [{"sha": cells.TWENTY_THIRD_MAIN}]}
        run = original["successor"]["run_id"]
        controller = original["successor"]["reusable_sha"]
        cells.validate_continuation_commit(commit, original, caller, run, controller)
        for field, bad in (("run_id", cells.TWENTY_THIRD_RUN), ("run_attempt", 2),
                           ("first_parent", cells.TWENTY_SECOND_MAIN), ("source_sha", cells.TWENTY_THIRD_MAIN),
                           ("source_workflow_sha256", cells.TWENTY_SECOND_SUCCESSOR_WORKFLOW),
                           ("reusable_sha", cells.TWENTY_SECOND_SUCCESSOR_REUSABLE)):
            changed = deepcopy(original)
            changed["successor"][field] = bad
            with self.subTest(field=field), self.assertRaises(Denied):
                cells.validate_continuation_commit(commit, changed, caller, run, controller)
        changed = deepcopy(original)
        changed["qualification"]["sha256"] = "9" * 64
        with self.assertRaisesRegex(Denied, "continuation-twenty-third-qualification"):
            cells.validate_continuation_commit(commit, changed, caller, run, controller)

        previous = deepcopy(original)
        previous.update(schema=22, reason=cells.TWENTY_SECOND_REASON)
        previous["successor"].update(source_sha=cells.TWENTY_THIRD_MAIN, run_id=cells.TWENTY_THIRD_RUN,
                                     first_parent=cells.TWENTY_SECOND_MAIN,
                                     source_workflow_sha256=cells.TWENTY_SECOND_SUCCESSOR_WORKFLOW,
                                     reusable_sha=cells.TWENTY_SECOND_SUCCESSOR_REUSABLE)
        previous_commit = {"sha": cells.TWENTY_THIRD_MAIN, "parents": [{"sha": cells.TWENTY_SECOND_MAIN}]}
        cells.validate_continuation_commit(previous_commit, previous, cells.TWENTY_THIRD_MAIN,
                                           cells.TWENTY_THIRD_RUN, cells.TWENTY_SECOND_SUCCESSOR_REUSABLE)
        with self.assertRaisesRegex(Denied, "continuation-closed-vm-successor"):
            cells.validate_continuation_commit(previous_commit, previous, cells.TWENTY_THIRD_MAIN,
                                               cells.TWENTY_THIRD_RUN, controller)

    def test_sealed_prelease_failure_accepts_only_the_bound_c24_successor(self):
        caller = "8" * 40
        run = cells.TWENTY_FOURTH_RUN + 1
        controller = cells.TWENTY_FOURTH_SUCCESSOR_REUSABLE
        original = {
            "schema": 24,
            "reason": cells.TWENTY_FOURTH_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.TWENTY_FOURTH_QUALIFICATION},
            "successor": {
                "source_sha": caller,
                "run_id": run,
                "run_attempt": 1,
                "first_parent": cells.TWENTY_FOURTH_MAIN,
                "source_workflow_sha256": cells.TWENTY_FOURTH_SUCCESSOR_WORKFLOW,
                "reusable_sha": controller,
            },
        }
        commit = {"sha": caller, "parents": [{"sha": cells.TWENTY_FOURTH_MAIN}]}
        cells.validate_continuation_commit(commit, original, caller, run, controller)

        for field, bad in (
            ("first_parent", cells.TWENTY_THIRD_MAIN),
            ("source_workflow_sha256", cells.TWENTY_THIRD_SUCCESSOR_WORKFLOW),
            ("reusable_sha", cells.TWENTY_THIRD_SUCCESSOR_REUSABLE),
            ("run_attempt", 2),
            ("source_sha", cells.TWENTY_FOURTH_MAIN),
            ("run_id", cells.TWENTY_FOURTH_RUN),
        ):
            changed = deepcopy(original)
            changed["successor"][field] = bad
            with self.subTest(field=field), self.assertRaises(Denied):
                cells.validate_continuation_commit(commit, changed, caller, run, controller)
        changed = deepcopy(original)
        changed["qualification"]["sha256"] = cells.TWENTY_THIRD_QUALIFICATION
        with self.assertRaisesRegex(Denied, "continuation-twenty-fourth-qualification"):
            cells.validate_continuation_commit(commit, changed, caller, run, controller)

    def test_closed_c24_accepts_only_the_bound_c25_successor(self):
        caller = "9" * 40
        run = cells.TWENTY_FIFTH_RUN + 1
        controller = cells.TWENTY_FIFTH_SUCCESSOR_REUSABLE
        original = {
            "schema": 25,
            "reason": cells.TWENTY_FIFTH_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.TWENTY_FIFTH_QUALIFICATION},
            "successor": {
                "source_sha": caller,
                "run_id": run,
                "run_attempt": 1,
                "first_parent": cells.TWENTY_FIFTH_MAIN,
                "source_workflow_sha256": cells.TWENTY_FIFTH_SUCCESSOR_WORKFLOW,
                "reusable_sha": controller,
            },
        }
        commit = {"sha": caller, "parents": [{"sha": cells.TWENTY_FIFTH_MAIN}]}
        cells.validate_continuation_commit(commit, original, caller, run, controller)

        for field, value in (
            ("first_parent", cells.TWENTY_FOURTH_MAIN),
            ("source_workflow_sha256", cells.TWENTY_FOURTH_SUCCESSOR_WORKFLOW),
            ("reusable_sha", cells.TWENTY_FOURTH_SUCCESSOR_REUSABLE),
            ("run_attempt", 2),
            ("source_sha", cells.TWENTY_FIFTH_MAIN),
            ("run_id", cells.TWENTY_FIFTH_RUN),
        ):
            changed = deepcopy(original)
            changed["successor"][field] = value
            with self.subTest(field=field), self.assertRaises(Denied):
                cells.validate_continuation_commit(commit, changed, caller, run, controller)

        changed = deepcopy(original)
        changed["qualification"]["sha256"] = cells.TWENTY_FOURTH_QUALIFICATION
        with self.assertRaisesRegex(Denied, "continuation-twenty-fifth-qualification"):
            cells.validate_continuation_commit(commit, changed, caller, run, controller)
        changed_commit = {"sha": caller, "parents": [{"sha": cells.TWENTY_FOURTH_MAIN}]}
        with self.assertRaises(Denied):
            cells.validate_continuation_commit(changed_commit, original, caller, run, controller)

    def test_c26_prelease_successor_binds_attempt_controller_and_first_parent(self):
        source = "a" * 40
        workflow_sha = "b" * 64
        reusable = "c" * 40
        successor = {
            "source_sha": source, "run_id": cells.TWENTY_SEVENTH_RUN + 1, "run_attempt": 1,
            "first_parent": cells.TWENTY_SEVENTH_MAIN, "source_workflow_sha256": workflow_sha,
            "reusable_sha": reusable,
        }
        descriptor = {
            "schema": 27, "reason": cells.TWENTY_SEVENTH_REASON,
            "qualification": {"path": "/private/prelease-proof.json", "sha256": cells.TWENTY_SEVENTH_QUALIFICATION},
            "successor": successor,
        }
        commit = {"sha": source, "parents": [{"sha": cells.TWENTY_SEVENTH_MAIN}]}
        with patch.object(cells, "TWENTY_SEVENTH_SUCCESSOR_WORKFLOW", workflow_sha), \
             patch.object(cells, "TWENTY_SEVENTH_SUCCESSOR_REUSABLE", reusable):
            cells.validate_continuation_commit(commit, descriptor, source, successor["run_id"], reusable)
            for field, value in (
                ("run_attempt", 2), ("source_sha", cells.TWENTY_SEVENTH_MAIN),
                ("run_id", cells.TWENTY_SEVENTH_RUN), ("reusable_sha", "d" * 40),
                ("first_parent", cells.TWENTY_SIXTH_MAIN), ("source_workflow_sha256", "d" * 64),
            ):
                wrong = descriptor | {"successor": successor | {field: value}}
                with self.subTest(field=field), self.assertRaises(Denied):
                    cells.validate_continuation_descriptor(wrong, workflow_sha, reusable)
            wrong_parent = commit | {"parents": [{"sha": cells.TWENTY_SIXTH_MAIN}]}
            with self.assertRaisesRegex(Denied, "continuation-first-parent"):
                cells.validate_continuation_commit(wrong_parent, descriptor, source, successor["run_id"], reusable)

    def test_c27_sealed_prelease_successor_binds_attempt_controller_and_first_parent(self):
        source = "a" * 40
        workflow_sha = "b" * 64
        reusable = "c" * 40
        successor = {
            "source_sha": source, "run_id": cells.TWENTY_EIGHTH_RUN + 1, "run_attempt": 1,
            "first_parent": cells.TWENTY_EIGHTH_MAIN, "source_workflow_sha256": workflow_sha,
            "reusable_sha": reusable,
        }
        descriptor = {
            "schema": 28, "reason": cells.TWENTY_EIGHTH_REASON,
            "qualification": {"path": "/private/prelease-proof.json", "sha256": cells.TWENTY_EIGHTH_QUALIFICATION},
            "successor": successor,
        }
        commit = {"sha": source, "parents": [{"sha": cells.TWENTY_EIGHTH_MAIN}]}
        with patch.object(cells, "TWENTY_EIGHTH_SUCCESSOR_WORKFLOW", workflow_sha), \
             patch.object(cells, "TWENTY_EIGHTH_SUCCESSOR_REUSABLE", reusable):
            cells.validate_continuation_commit(commit, descriptor, source, successor["run_id"], reusable)
            for field, value in (
                ("run_attempt", 2), ("source_sha", cells.TWENTY_EIGHTH_MAIN),
                ("run_id", cells.TWENTY_EIGHTH_RUN), ("reusable_sha", "d" * 40),
                ("first_parent", cells.TWENTY_SIXTH_MAIN), ("source_workflow_sha256", "d" * 64),
            ):
                wrong = descriptor | {"successor": successor | {field: value}}
                with self.subTest(field=field), self.assertRaises(Denied):
                    cells.validate_continuation_descriptor(wrong, workflow_sha, reusable)
            wrong_parent = commit | {"parents": [{"sha": cells.TWENTY_SIXTH_MAIN}]}
            with self.assertRaisesRegex(Denied, "continuation-first-parent"):
                cells.validate_continuation_commit(wrong_parent, descriptor, source, successor["run_id"], reusable)

    def test_closed_c25_accepts_only_the_bound_c26_successor(self):
        caller = "a" * 40
        run = cells.TWENTY_SIXTH_RUN + 1
        controller = cells.TWENTY_SIXTH_SUCCESSOR_REUSABLE
        workflow = cells.TWENTY_SIXTH_SUCCESSOR_WORKFLOW
        original = {
            "schema": 26,
            "reason": cells.TWENTY_SIXTH_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.TWENTY_SIXTH_QUALIFICATION},
            "successor": {
                "source_sha": caller,
                "run_id": run,
                "run_attempt": 1,
                "first_parent": cells.TWENTY_SIXTH_MAIN,
                "source_workflow_sha256": workflow,
                "reusable_sha": controller,
            },
        }
        commit = {"sha": caller, "parents": [{"sha": cells.TWENTY_SIXTH_MAIN}]}
        cells.validate_continuation_descriptor(original, workflow, controller)
        cells.validate_continuation_commit(commit, original, caller, run, controller)

        for field, value, reason in (
            ("first_parent", cells.TWENTY_FIFTH_MAIN, "continuation-twenty-sixth-successor"),
            ("source_workflow_sha256", cells.TWENTY_FIFTH_SUCCESSOR_WORKFLOW, "continuation-twenty-sixth-successor"),
            ("reusable_sha", cells.TWENTY_FIFTH_SUCCESSOR_REUSABLE, "continuation-twenty-sixth-successor"),
            ("run_attempt", 2, "continuation-twenty-sixth-successor"),
            ("source_sha", cells.TWENTY_SIXTH_MAIN, "continuation-twenty-sixth-replay"),
            ("run_id", cells.TWENTY_SIXTH_RUN, "continuation-twenty-sixth-replay"),
        ):
            changed = deepcopy(original)
            changed["successor"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(Denied, reason):
                cells.validate_continuation_descriptor(changed, workflow, controller)

        altered = deepcopy(original)
        altered["qualification"]["sha256"] = cells.TWENTY_FIFTH_QUALIFICATION
        with self.assertRaisesRegex(Denied, "continuation-twenty-sixth-qualification"):
            cells.validate_continuation_descriptor(altered, workflow, controller)
        changed_commit = {"sha": caller, "parents": [{"sha": cells.TWENTY_FIFTH_MAIN}]}
        with self.assertRaises(Denied):
            cells.validate_continuation_commit(changed_commit, original, caller, run, controller)

    def test_unsealed_c29_requires_the_exact_c30_native_successor(self):
        caller = "a" * 40
        run = cells.THIRTIETH_RUN + 1
        workflow = cells.THIRTIETH_SUCCESSOR_WORKFLOW
        controller = cells.THIRTIETH_SUCCESSOR_REUSABLE
        successor = {
            "source_sha": caller, "run_id": run, "run_attempt": 1,
            "first_parent": cells.THIRTIETH_MAIN, "source_workflow_sha256": workflow,
            "reusable_sha": controller,
        }
        descriptor = {
            "schema": 30, "reason": cells.THIRTIETH_REASON,
            "qualification": {"path": "/private/c29-qualification.json", "sha256": cells.THIRTIETH_QUALIFICATION},
            "successor": successor,
        }
        commit = {"sha": caller, "parents": [{"sha": cells.THIRTIETH_MAIN}]}
        self.assertEqual(cells.validate_continuation_descriptor(descriptor, workflow, controller), descriptor)
        cells.validate_continuation_commit(commit, descriptor, caller, run, controller)

        for field, value in (
            ("first_parent", cells.TWENTY_NINTH_MAIN), ("source_workflow_sha256", "c" * 64),
            ("reusable_sha", "c" * 40), ("run_attempt", 2), ("source_sha", cells.THIRTIETH_MAIN),
            ("run_id", cells.THIRTIETH_RUN),
        ):
            changed = descriptor | {"successor": successor | {field: value}}
            with self.subTest(field=field), self.assertRaises(Denied):
                cells.validate_continuation_descriptor(changed, workflow, controller)
        for workflow_arg, controller_arg in ((workflow, "c" * 40), ("c" * 64, controller)):
            with self.assertRaisesRegex(Denied, "continuation-thirtieth-successor"):
                cells.validate_continuation_descriptor(descriptor, workflow_arg, controller_arg)

        changed = descriptor | {"qualification": descriptor["qualification"] | {"sha256": "c" * 64}}
        with self.assertRaisesRegex(Denied, "continuation-thirtieth-qualification"):
            cells.validate_continuation_descriptor(changed, workflow, controller)
        wrong_parent = commit | {"parents": [{"sha": cells.TWENTY_NINTH_MAIN}]}
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            cells.validate_continuation_commit(wrong_parent, descriptor, caller, run, controller)
        with self.assertRaisesRegex(Denied, "continuation-exact-native-tuple"):
            cells.validate_continuation_commit(commit, descriptor, caller, cells.THIRTIETH_RUN, controller)

    def test_c30_qualification_retains_the_c29_intake_and_every_older_entry(self):
        native = {"test_projection": True}
        old_catalogues = {
            "native_intake_catalogue": {"a" * 64: "b" * 64},
            "native_run_configuration_catalogue": {"c" * 64: "d" * 64},
        }
        previous = {"schema": 29, "retirement": {"catalogues": old_catalogues}}
        name, inventory = "e" * 64, "f" * 64
        qualification = {
            "schema": 30, "purpose": cells.THIRTIETH_REASON,
            "native_thirtieth": native, "previous_qualification": previous,
            "retirement": {
                "original_bootstrap": {
                    "path": "/private/old/bootstrap.json", "sha256": cells.THIRTIETH_BOOTSTRAP,
                    "device": 1, "inode": 2,
                },
                "original_bank": {
                    "path": "/private/old/bank", "state_file_sha256": "1" * 64,
                    "device": 1, "inode": 3,
                },
                "intake_prefix": {
                    "name": name, "inventory_sha256": inventory, "intent_sha256": "2" * 64,
                    "device": 1, "inode": 4,
                },
                "catalogues": {
                    **old_catalogues,
                    "native_intake_catalogue": {**old_catalogues["native_intake_catalogue"], name: inventory},
                },
            },
        }
        with patch.object(cells, "THIRTIETH_GRAPH", ledger.digest(native)), \
             patch.object(cells, "THIRTIETH_QUALIFICATION", ledger.digest(qualification)), \
             patch.object(cells, "_validate_twenty_ninth_qualification", return_value=(1, 2)) as prior:
            self.assertEqual(cells.validate_continuation_qualification(qualification), (1, 2))
            prior.assert_called_once_with(previous)
            wrong = deepcopy(qualification)
            wrong["retirement"]["catalogues"]["native_intake_catalogue"][name] = "3" * 64
            with self.assertRaisesRegex(Denied, "continuation-thirtieth-history"):
                cells.validate_continuation_qualification(wrong)
            with patch.object(cells, "THIRTIETH_QUALIFICATION", ledger.digest(wrong)), \
                 self.assertRaisesRegex(Denied, "continuation-thirtieth-exact-prefix-extension"):
                cells.validate_continuation_qualification(wrong)

    def test_closed_c30_requires_the_exact_c31_native_successor(self):
        caller = "a" * 40
        run = cells.THIRTY_FIRST_RUN + 1
        workflow = cells.THIRTY_FIRST_SUCCESSOR_WORKFLOW
        controller = cells.THIRTY_FIRST_SUCCESSOR_REUSABLE
        successor = {
            "source_sha": caller, "run_id": run, "run_attempt": 1,
            "first_parent": cells.THIRTY_FIRST_MAIN, "source_workflow_sha256": workflow,
            "reusable_sha": controller,
        }
        descriptor = {
            "schema": 31, "reason": cells.THIRTY_FIRST_REASON,
            "qualification": {"path": "/private/c30-qualification.json", "sha256": cells.THIRTY_FIRST_QUALIFICATION},
            "successor": successor,
        }
        commit = {"sha": caller, "parents": [{"sha": cells.THIRTY_FIRST_MAIN}]}
        self.assertEqual(cells.validate_continuation_descriptor(descriptor, workflow, controller), descriptor)
        cells.validate_continuation_commit(commit, descriptor, caller, run, controller)

        for field, value in (
            ("first_parent", cells.THIRTIETH_MAIN), ("source_workflow_sha256", "c" * 64),
            ("reusable_sha", "c" * 40), ("run_attempt", 2), ("source_sha", cells.THIRTY_FIRST_MAIN),
            ("run_id", cells.THIRTY_FIRST_RUN),
        ):
            changed = descriptor | {"successor": successor | {field: value}}
            with self.subTest(field=field), self.assertRaises(Denied):
                cells.validate_continuation_descriptor(changed, workflow, controller)
        for workflow_arg, controller_arg in ((workflow, "c" * 40), ("c" * 64, controller)):
            with self.assertRaisesRegex(Denied, "continuation-thirty-first-successor"):
                cells.validate_continuation_descriptor(descriptor, workflow_arg, controller_arg)

        changed = descriptor | {"qualification": descriptor["qualification"] | {"sha256": "c" * 64}}
        with self.assertRaisesRegex(Denied, "continuation-thirty-first-qualification"):
            cells.validate_continuation_descriptor(changed, workflow, controller)
        wrong_parent = commit | {"parents": [{"sha": cells.THIRTIETH_MAIN}]}
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            cells.validate_continuation_commit(wrong_parent, descriptor, caller, run, controller)
        with self.assertRaisesRegex(Denied, "continuation-exact-native-tuple"):
            cells.validate_continuation_commit(commit, descriptor, caller, cells.THIRTY_FIRST_RUN, controller)

    def test_sealed_c31_requires_the_exact_c32_native_successor(self):
        caller = "a" * 40
        run = cells.THIRTY_SECOND_RUN + 1
        workflow = "b" * 64
        controller = "b" * 40
        workflow_pin = patch.object(cells, "THIRTY_SECOND_SUCCESSOR_WORKFLOW", workflow)
        controller_pin = patch.object(cells, "THIRTY_SECOND_SUCCESSOR_REUSABLE", controller)
        for pin in (workflow_pin, controller_pin):
            pin.start()
            self.addCleanup(pin.stop)
        successor = {
            "source_sha": caller, "run_id": run, "run_attempt": 1,
            "first_parent": cells.THIRTY_SECOND_MAIN, "source_workflow_sha256": workflow,
            "reusable_sha": controller,
        }
        descriptor = {
            "schema": 32, "reason": cells.THIRTY_SECOND_REASON,
            "qualification": {"path": "/private/c31-qualification.json", "sha256": cells.THIRTY_SECOND_QUALIFICATION},
            "successor": successor,
        }
        commit = {"sha": caller, "parents": [{"sha": cells.THIRTY_SECOND_MAIN}]}
        self.assertEqual(cells.validate_continuation_descriptor(descriptor, workflow, controller), descriptor)
        cells.validate_continuation_commit(commit, descriptor, caller, run, controller)

        for field, value in (
            ("first_parent", cells.THIRTY_FIRST_MAIN), ("source_workflow_sha256", "c" * 64),
            ("reusable_sha", "c" * 40), ("run_attempt", 2), ("source_sha", cells.THIRTY_SECOND_MAIN),
            ("run_id", cells.THIRTY_SECOND_RUN),
        ):
            changed = descriptor | {"successor": successor | {field: value}}
            with self.subTest(field=field), self.assertRaises(Denied):
                cells.validate_continuation_descriptor(changed, workflow, controller)
        for workflow_arg, controller_arg in ((workflow, "c" * 40), ("c" * 64, controller)):
            with self.assertRaisesRegex(Denied, "continuation-thirty-second-successor"):
                cells.validate_continuation_descriptor(descriptor, workflow_arg, controller_arg)

        changed = descriptor | {"qualification": descriptor["qualification"] | {"sha256": "c" * 64}}
        with self.assertRaisesRegex(Denied, "continuation-thirty-second-qualification"):
            cells.validate_continuation_descriptor(changed, workflow, controller)
        wrong_parent = commit | {"parents": [{"sha": cells.THIRTY_FIRST_MAIN}]}
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            cells.validate_continuation_commit(wrong_parent, descriptor, caller, run, controller)
        with self.assertRaisesRegex(Denied, "continuation-exact-native-tuple"):
            cells.validate_continuation_commit(commit, descriptor, caller, cells.THIRTY_SECOND_RUN, controller)

    def test_c31_retirement_extends_both_catalogues_and_keeps_the_original_closure(self):
        native = {"test_projection": True}
        catalogue_keys = {"configuration": "native_run_configuration_catalogue", "intake": "native_intake_catalogue"}
        old_catalogues = {name: {"a" * 64: "b" * 64} for name in catalogue_keys.values()}
        previous = {"schema": 30, "retirement": {"catalogues": old_catalogues}}
        configuration = {"name": "c" * 64, "device": 1, "inode": 4,
                         "receipt_sha256": "d" * 64, "inventory_sha256": "e" * 64}
        intake = configuration | {"name": "f" * 64, "inode": 5}
        entries = {"configuration": configuration, "intake": intake}
        qualification = {
            "schema": 31, "purpose": cells.THIRTY_FIRST_REASON,
            "native_thirty_first": native, "previous_qualification": previous,
            "retirement": {
                "original_bootstrap": {
                    "path": "/private/old/bootstrap.json", "sha256": cells.THIRTY_FIRST_BOOTSTRAP,
                    "device": 1, "inode": 2,
                },
                "original_bank": {
                    "path": "/private/old/bank", "state_file_sha256": "1" * 64,
                    "device": 1, "inode": 3,
                },
                "closed_record_sha256": cells.THIRTY_FIRST_CLOSED_RECORD,
                "entries": entries,
                "catalogues": {name: old_catalogues[name] | {entries[kind]["name"]: entries[kind]["inventory_sha256"]}
                               for kind, name in catalogue_keys.items()},
            },
        }
        with patch.object(cells, "THIRTY_FIRST_GRAPH", ledger.digest(native)), \
             patch.object(cells, "_validate_thirtieth_qualification", return_value=(1, 2)) as prior:
            with patch.object(cells, "THIRTY_FIRST_QUALIFICATION", ledger.digest(qualification)):
                self.assertEqual(cells.validate_continuation_qualification(qualification), (1, 2))
            prior.assert_called_once_with(previous)
            for kind, name in catalogue_keys.items():
                for altered_name in ("a" * 64, entries[kind]["name"]):
                    wrong = deepcopy(qualification)
                    wrong["retirement"]["catalogues"][name][altered_name] = "3" * 64
                    with self.subTest(kind=kind, altered=altered_name), \
                         patch.object(cells, "THIRTY_FIRST_QUALIFICATION", ledger.digest(wrong)), \
                         self.assertRaisesRegex(Denied, "continuation-twenty-second-catalogue-extension"):
                        cells.validate_continuation_qualification(wrong)
            wrong = deepcopy(qualification)
            wrong["retirement"]["closed_record_sha256"] = "4" * 64
            with patch.object(cells, "THIRTY_FIRST_QUALIFICATION", ledger.digest(wrong)), \
                 self.assertRaisesRegex(Denied, "continuation-thirty-first-original-locators"):
                cells.validate_continuation_qualification(wrong)

    def test_c32_keeps_one_sealed_intake_and_no_new_configuration(self):
        native = {"test_projection": True}
        intake_key = "native_intake_catalogue"
        config_key = "native_run_configuration_catalogue"
        old = {name: {"a" * 64: "b" * 64} for name in (intake_key, config_key)}
        previous = {"schema": 31, "retirement": {"catalogues": old}}
        intake = {"name": "c" * 64, "device": 1, "inode": 4, "seal_sha256": "d" * 64,
                  "intent_sha256": "e" * 64, "catalogue_sha256": "f" * 64}
        qualification = {
            "schema": 32, "purpose": cells.THIRTY_SECOND_REASON,
            "native_thirty_second": native, "previous_qualification": previous,
            "previous_bootstrap": {
                "path": "/private/old/bootstrap.json", "sha256": cells.THIRTY_SECOND_BOOTSTRAP,
                "device": 1, "inode": 2,
            },
            "previous_bank": {
                "path": "/private/old/bank", "state_file_sha256": "1" * 64, "device": 1, "inode": 3,
            },
            "sealed_intake": intake,
            "catalogues": {intake_key: old[intake_key] | {intake["name"]: intake["catalogue_sha256"]},
                           config_key: dict(old[config_key])},
        }
        with patch.object(cells, "THIRTY_SECOND_GRAPH", ledger.digest(native)), \
             patch.object(cells, "_validate_thirty_first_qualification", return_value=(1, 2)) as prior:
            with patch.object(cells, "THIRTY_SECOND_QUALIFICATION", ledger.digest(qualification)):
                self.assertEqual(cells.validate_continuation_qualification(qualification), (1, 2))
            prior.assert_called_once_with(previous)
            for key in (intake_key, config_key):
                changed = deepcopy(qualification)
                changed["catalogues"][key]["9" * 64] = "8" * 64
                with self.subTest(catalogue=key), \
                     patch.object(cells, "THIRTY_SECOND_QUALIFICATION", ledger.digest(changed)), \
                     self.assertRaisesRegex(Denied, "continuation-thirty-second-catalogue-extension"):
                    cells.validate_continuation_qualification(changed)

    def test_c34_requires_the_closed_c33_predecessor_and_exact_catalogue_extensions(self):
        native = {"test_projection": True}
        catalogue_names = {
            "configuration": "native_run_configuration_catalogue",
            "intake": "native_intake_catalogue",
        }
        old_entry = "a" * 64
        old_catalogues = {name: {old_entry: "b" * 64} for name in catalogue_names.values()}
        previous = {"schema": 33, "retirement": {"catalogues": old_catalogues}}
        entries = {
            kind: {"name": leaf * 64, "device": 1, "inode": inode,
                   "receipt_sha256": "d" * 64, "inventory_sha256": "e" * 64}
            for kind, leaf, inode in (("configuration", "c", 4), ("intake", "f", 5))
        }
        qualification = {
            "schema": 34, "purpose": cells.THIRTY_FOURTH_REASON, "native_thirty_fourth": native,
            "previous_qualification": previous,
            "retirement": {
                "original_bootstrap": {"path": "/private/old/bootstrap.json",
                                       "sha256": cells.THIRTY_FOURTH_BOOTSTRAP, "device": 1, "inode": 2},
                "original_bank": {"path": "/private/old/bank", "state_file_sha256": "1" * 64,
                                  "device": 1, "inode": 3},
                "closed_record_sha256": cells.THIRTY_FOURTH_CLOSED_RECORD,
                "entries": entries,
                "catalogues": {
                    name: old_catalogues[name] | {entries[kind]["name"]: entries[kind]["inventory_sha256"]}
                    for kind, name in catalogue_names.items()
                },
            },
        }

        def validate(candidate):
            # Re-pin the synthetic receipt to exercise the post-digest semantic checks.
            with patch.object(cells, "THIRTY_FOURTH_QUALIFICATION", ledger.digest(candidate)):
                return cells.validate_continuation_qualification(candidate)

        with patch.object(cells, "THIRTY_FOURTH_GRAPH", ledger.digest(native)), \
             patch.object(cells, "_validate_thirty_third_qualification", return_value=(1, 2)) as prior:
            self.assertEqual(validate(qualification), (1, 2))
            prior.assert_called_once_with(previous)

            wrong = qualification | {"previous_qualification": previous | {"schema": 32}}
            with self.assertRaisesRegex(Denied, "continuation-thirty-fourth-previous-schema"):
                validate(wrong)
            wrong = deepcopy(qualification)
            wrong["retirement"]["closed_record_sha256"] = "4" * 64
            with self.assertRaisesRegex(Denied, "continuation-thirty-fourth-original-locators"):
                validate(wrong)

            for kind, name in catalogue_names.items():
                for leaf in (old_entry, entries[kind]["name"]):
                    for alteration in ("missing", "modified"):
                        wrong = deepcopy(qualification)
                        catalogue = wrong["retirement"]["catalogues"][name]
                        if alteration == "missing":
                            del catalogue[leaf]
                        else:
                            catalogue[leaf] = "3" * 64
                        with self.subTest(kind=kind, leaf=leaf, alteration=alteration), \
                             self.assertRaisesRegex(Denied, "continuation-twenty-second-catalogue-extension"):
                            validate(wrong)

    def test_c35_prelease_proof_preserves_the_c34_catalogues_and_bootstrap_identity(self):
        native = {"test_projection": True}
        catalogues = {name: {"a" * 64: "b" * 64} for name in (
            "native_intake_catalogue", "native_run_configuration_catalogue")}
        previous = {"schema": 34, "retirement": {"catalogues": catalogues}}
        qualification = {
            "schema": 35, "purpose": cells.THIRTY_FIFTH_REASON, "native_thirty_fifth": native,
            "previous_qualification": previous,
            "retirement": {
                "original_bootstrap": {"path": "/private/original/bootstrap.json", "device": 1, "inode": 2,
                                       "sha256": cells.THIRTY_FIFTH_BOOTSTRAP},
                "original_bank": {"path": "/private/original/bank", "device": 1, "inode": 3,
                                  "state_file_sha256": "e" * 64},
                "catalogues": deepcopy(catalogues),
            },
        }

        def validate(candidate):
            with patch.object(cells, "THIRTY_FIFTH_QUALIFICATION", ledger.digest(candidate)):
                return cells.validate_continuation_qualification(candidate)

        with (patch.object(cells, "THIRTY_FIFTH_GRAPH", ledger.digest(native)),
              patch.object(cells, "_validate_thirty_fourth_qualification", return_value=(1, 2)) as prior):
            self.assertEqual(validate(qualification), (1, 2))
            prior.assert_called_once_with(previous)
            wrong = qualification | {"previous_qualification": previous | {"schema": 33}}
            with self.assertRaisesRegex(Denied, "continuation-thirty-fifth-previous-schema"):
                validate(wrong)
            for section, key, value in (
                ("original_bootstrap", "sha256", "f" * 64),
                ("original_bank", "path", "/private/unrelated/bank"),
            ):
                changed = deepcopy(qualification)
                changed["retirement"][section][key] = value
                with self.subTest(section=section), self.assertRaisesRegex(Denied, "continuation-thirty-fifth-original-locators"):
                    validate(changed)
            for catalogue in catalogues:
                for changes in ({}, {"a" * 64: "c" * 64}, catalogues[catalogue] | {"d" * 64: "e" * 64}):
                    changed = deepcopy(qualification)
                    changed["retirement"]["catalogues"][catalogue] = changes
                    with self.subTest(catalogue=catalogue, changes=changes), \
                         self.assertRaisesRegex(Denied, "continuation-thirty-fifth-no-native-intake"):
                        validate(changed)

    def test_thirty_sixth_qualification_preserves_both_original_seals(self):
        native = {"test_projection": True}
        owners = {"intake": "native_intake_catalogue", "configuration": "native_run_configuration_catalogue"}
        catalogues = {name: {"a" * 64: "b" * 64} for name in owners.values()}
        previous = {"schema": 35, "retirement": {"catalogues": catalogues}}
        entries = {kind: {"name": key * 64, "device": 1, "inode": index, "receipt_sha256": "c" * 64,
                          "inventory_sha256": "d" * 64}
                   for index, (kind, key) in enumerate((("intake", "e"), ("configuration", "f")), start=4)}
        qualification = {
            "schema": 36, "purpose": cells.THIRTY_SIXTH_REASON, "native_thirty_sixth": native,
            "previous_qualification": previous,
            "retirement": {
                "original_bootstrap": {"path": "/private/original/bootstrap.json", "device": 1, "inode": 2,
                                       "sha256": cells.THIRTY_SIXTH_BOOTSTRAP},
                "original_bank": {"path": "/private/original/bank", "device": 1, "inode": 3,
                                  "state_file_sha256": "e" * 64},
                "entries": entries,
                "catalogues": {name: catalogues[name] | {entries[kind]["name"]: entries[kind]["inventory_sha256"]}
                               for kind, name in owners.items()},
            },
        }

        def validate(candidate):
            with patch.object(cells, "THIRTY_SIXTH_QUALIFICATION", ledger.digest(candidate)):
                return cells.validate_continuation_qualification(candidate)

        with (patch.object(cells, "THIRTY_SIXTH_GRAPH", ledger.digest(native)),
              patch.object(cells, "_validate_thirty_fifth_qualification", return_value=(1, 2)) as prior):
            self.assertEqual(validate(qualification), (1, 2))
            prior.assert_called_once_with(previous)
            for kind, name in owners.items():
                changed = deepcopy(qualification)
                del changed["retirement"]["catalogues"][name][entries[kind]["name"]]
                with self.subTest(kind=kind), self.assertRaisesRegex(Denied, "catalogue-extension"):
                    validate(changed)
                changed = deepcopy(qualification)
                changed["retirement"]["catalogues"][name]["a" * 64] = "0" * 64
                with self.subTest(kind=kind), self.assertRaisesRegex(Denied, "catalogue-extension"):
                    validate(changed)

    def test_thirty_seventh_requires_no_runner01_assignment_after_tiny_failed(self):
        scope = {"id": cells.THIRTY_SEVENTH_RUN, "run_attempt": 1, "head_sha": cells.THIRTY_SEVENTH_MAIN,
                 "event": "push", "head_branch": "main", "status": "completed", "conclusion": "failure"}
        failed_tiny = {"id": cells.THIRTY_SEVENTH_CHECKS[0], "runner_id": 81, "runner_group_id": 5,
                       "status": "completed", "conclusion": "failure"}
        skipped = [{"id": job, "runner_id": None, "runner_group_id": None,
                    "status": "completed", "conclusion": "skipped"} for job in cells.THIRTY_SEVENTH_SKIPPED]
        lint = {"id": 141473351217, "runner_id": 100, "runner_group_id": 0,
                "status": "completed", "conclusion": "success"}
        graph = {"run": scope, "jobs": [failed_tiny, *skipped, lint]}
        with patch.object(cells, "_terminal_native_projection", return_value=graph):
            self.assertIs(cells.thirty_seventh_native_projection({}, {}, []), graph)
            for target, edit in (
                (skipped[0], {"conclusion": "success"}),
                (skipped[1], {"runner_id": 78}),
                (lint, {"runner_group_id": 8}),
            ):
                with self.subTest(edit=edit), patch.dict(target, edit), self.assertRaisesRegex(
                        Denied, "continuation-thirty-seventh-no-runner01-jobs"):
                    cells.thirty_seventh_native_projection({}, {}, [])
            with patch.dict(scope, run_attempt=2), self.assertRaisesRegex(Denied, "continuation-thirty-seventh-native-terminal"):
                cells.thirty_seventh_native_projection({}, {}, [])

    def test_thirty_seventh_qualification_requires_unchanged_catalogues_and_exact_origins(self):
        native = {"test_projection": True}
        catalogues = {name: {"a" * 64: "b" * 64} for name in (
            "native_intake_catalogue", "native_run_configuration_catalogue")}
        previous = {"schema": 36, "retirement": {"catalogues": catalogues}}
        qualification = {
            "schema": 37, "purpose": cells.THIRTY_SEVENTH_REASON, "native_thirty_seventh": native,
            "previous_qualification": previous,
            "retirement": {
                "original_bootstrap": {"path": "/private/original/bootstrap.json", "device": 1, "inode": 2,
                                       "sha256": cells.THIRTY_SEVENTH_BOOTSTRAP},
                "original_bank": {"path": "/private/original/ledger", "device": 1, "inode": 3,
                                  "state_file_sha256": "e" * 64},
                "catalogues": deepcopy(catalogues),
            },
        }

        def validate(value):
            with patch.object(cells, "THIRTY_SEVENTH_QUALIFICATION", ledger.digest(value)):
                return cells.validate_continuation_qualification(value)

        with (patch.object(cells, "THIRTY_SEVENTH_GRAPH", ledger.digest(native)),
              patch.object(cells, "_validate_thirty_sixth_qualification", return_value=(1, 2)) as prior):
            self.assertEqual(validate(qualification), (1, 2))
            prior.assert_called_once_with(previous)
            for catalogue in catalogues:
                changed = deepcopy(qualification)
                changed["retirement"]["catalogues"][catalogue]["c" * 64] = "d" * 64
                with self.subTest(catalogue=catalogue), self.assertRaisesRegex(Denied, "continuation-thirty-seventh-no-native-intake"):
                    validate(changed)

    def test_thirty_seventh_commit_requires_exact_c36_first_parent(self):
        workflow = "1" * 64
        controller = "2" * 40
        caller = "3" * 40
        run = cells.THIRTY_SEVENTH_RUN + 1
        descriptor = {
            "schema": 37, "reason": cells.THIRTY_SEVENTH_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.THIRTY_SEVENTH_QUALIFICATION},
            "successor": {"run_id": run, "run_attempt": 1, "source_sha": caller,
                          "first_parent": cells.THIRTY_SEVENTH_MAIN, "reusable_sha": controller,
                          "source_workflow_sha256": workflow},
        }
        with (patch.object(cells, "THIRTY_SEVENTH_SUCCESSOR_REUSABLE", controller),
              patch.object(cells, "THIRTY_SEVENTH_SUCCESSOR_WORKFLOW", workflow)):
            parents = [{"sha": cells.THIRTY_SEVENTH_MAIN}, {"sha": "4" * 40}]
            native = {"sha": caller, "parents": parents}
            cells.validate_continuation_commit(native, descriptor, caller, run, controller)
            with self.assertRaisesRegex(Denied, "continuation-first-parent"):
                cells.validate_continuation_commit(native | {"parents": parents[::-1]}, descriptor, caller, run, controller)

    def test_thirty_eighth_qualification_preserves_exact_closed_vm_and_catalogues(self):
        native = {"test_projection": True}
        owners = {"intake": "native_intake_catalogue", "configuration": "native_run_configuration_catalogue"}
        historical = "a" * 64
        catalogues = {name: {historical: "b" * 64} for name in owners.values()}
        previous = {"schema": 37, "retirement": {"catalogues": catalogues}}
        entries = {kind: {"name": key * 64, "device": 1, "inode": index, "receipt_sha256": "c" * 64,
                          "inventory_sha256": "d" * 64}
                   for index, (kind, key) in enumerate((("intake", "e"), ("configuration", "f")), start=4)}
        qualification = {
            "schema": 38, "purpose": cells.THIRTY_EIGHTH_REASON, "native_thirty_eighth": native,
            "previous_qualification": previous,
            "retirement": {
                "original_bootstrap": {"path": "/private/original/bootstrap.json", "device": 1, "inode": 2,
                                       "sha256": cells.THIRTY_EIGHTH_BOOTSTRAP},
                "original_bank": {"path": "/private/original/ledger", "device": 1, "inode": 3,
                                  "state_file_sha256": "e" * 64},
                "closed_record_sha256": cells.THIRTY_EIGHTH_CLOSED_RECORD,
                "entries": entries,
                "catalogues": {name: catalogues[name] | {entries[kind]["name"]: entries[kind]["inventory_sha256"]}
                               for kind, name in owners.items()},
            },
        }

        def validate(value):
            # Pin each synthetic envelope so the inner qualification guards run.
            with patch.object(cells, "THIRTY_EIGHTH_QUALIFICATION", ledger.digest(value)):
                return cells.validate_continuation_qualification(value)

        with (patch.object(cells, "THIRTY_EIGHTH_GRAPH", ledger.digest(native)),
              patch.object(cells, "_validate_thirty_seventh_qualification", return_value=(1, 2)) as prior):
            self.assertEqual(validate(qualification), (1, 2))
            prior.assert_called_once_with(previous)
            wrong = qualification | {"previous_qualification": previous | {"schema": 36}}
            with self.assertRaisesRegex(Denied, "continuation-thirty-eighth-previous-schema"):
                validate(wrong)
            for drift in (
                {"original_bootstrap": qualification["retirement"]["original_bootstrap"] | {"sha256": "0" * 64}},
                {"closed_record_sha256": "0" * 64},
            ):
                changed = qualification | {"retirement": qualification["retirement"] | drift}
                with self.subTest(field=next(iter(drift))), self.assertRaisesRegex(
                        Denied, "continuation-thirty-eighth-original-locators"):
                    validate(changed)
            for kind, name in owners.items():
                for missing in (historical, entries[kind]["name"]):
                    changed = deepcopy(qualification)
                    del changed["retirement"]["catalogues"][name][missing]
                    with self.subTest(kind=kind, missing=missing), self.assertRaisesRegex(Denied, "catalogue-extension"):
                        validate(changed)
                changed = deepcopy(qualification)
                changed["retirement"]["catalogues"][name][historical] = "0" * 64
                with self.subTest(kind=kind, replaced=historical), self.assertRaisesRegex(Denied, "catalogue-extension"):
                    validate(changed)

    def test_thirty_eighth_commit_requires_exact_closed_c37_parent_validation_and_attempt(self):
        workflow = "1" * 64
        controller = "2" * 40
        caller = "3" * 40
        run = cells.THIRTY_EIGHTH_RUN + 1
        successor = {"run_id": run, "run_attempt": 1, "source_sha": caller,
                     "first_parent": cells.THIRTY_EIGHTH_MAIN, "reusable_sha": controller,
                     "source_workflow_sha256": workflow}
        descriptor = {
            "schema": 38, "reason": cells.THIRTY_EIGHTH_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.THIRTY_EIGHTH_QUALIFICATION},
            "successor": successor,
        }
        with (patch.object(cells, "THIRTY_EIGHTH_SUCCESSOR_REUSABLE", controller),
              patch.object(cells, "THIRTY_EIGHTH_SUCCESSOR_WORKFLOW", workflow)):
            parents = [{"sha": cells.THIRTY_EIGHTH_MAIN}, {"sha": "4" * 40}]
            native = {"sha": caller, "parents": parents}
            cells.validate_continuation_commit(native, descriptor, caller, run, controller)
            with self.assertRaisesRegex(Denied, "continuation-first-parent"):
                cells.validate_continuation_commit(native | {"parents": parents[::-1]}, descriptor, caller, run, controller)
            old_controller = cells.THIRTY_SEVENTH_SUCCESSOR_REUSABLE
            wrong = descriptor | {"successor": successor | {"reusable_sha": old_controller}}
            with self.assertRaisesRegex(Denied, "continuation-thirty-eighth-successor"):
                cells.validate_continuation_commit(native, wrong, caller, run, old_controller)
            wrong = descriptor | {"successor": successor | {"run_attempt": 2}}
            with self.assertRaisesRegex(Denied, "continuation-thirty-eighth-successor"):
                cells.validate_continuation_commit(native, wrong, caller, run, controller)

    def test_thirty_ninth_qualification_accepts_only_one_added_intake_and_the_same_configuration_catalogue(self):
        native = {"test_projection": True}
        old = {"native_intake_catalogue": {"a" * 64: "b" * 64},
               "native_run_configuration_catalogue": {"c" * 64: "d" * 64}}
        previous = {"schema": 38, "retirement": {"catalogues": old}}
        intake = {"name": "e" * 64, "device": 1, "inode": 4, "seal_sha256": "1" * 64,
                  "intent_sha256": "2" * 64, "catalogue_sha256": "3" * 64}
        value = {
            "schema": 39, "purpose": cells.THIRTY_NINTH_REASON, "native_thirty_ninth": native,
            "previous_qualification": previous,
            "previous_bootstrap": {"path": "/private/original/bootstrap.json", "device": 1, "inode": 2,
                                   "sha256": cells.THIRTY_NINTH_BOOTSTRAP},
            "previous_bank": {"path": "/private/original/ledger", "device": 1, "inode": 3,
                              "state_file_sha256": "4" * 64},
            "sealed_intake": intake,
            "catalogues": {**deepcopy(old), "native_intake_catalogue":
                           old["native_intake_catalogue"] | {intake["name"]: intake["catalogue_sha256"]}},
        }

        def validate(candidate):
            with patch.object(cells, "THIRTY_NINTH_QUALIFICATION", ledger.digest(candidate)):
                return cells.validate_continuation_qualification(candidate)

        with (patch.object(cells, "THIRTY_NINTH_GRAPH", ledger.digest(native)),
              patch.object(cells, "_validate_thirty_eighth_qualification", return_value=(1, 2)) as prior):
            self.assertEqual(validate(value), (1, 2))
            prior.assert_called_once_with(previous)
            for kind in old:
                changed = deepcopy(value)
                changed["catalogues"][kind]["f" * 64] = "3" * 64
                with self.subTest(kind=kind), self.assertRaisesRegex(Denied, "catalogue-extension"):
                    validate(changed)
            with self.assertRaisesRegex(Denied, "continuation-thirty-ninth-previous-schema"):
                validate(value | {"previous_qualification": previous | {"schema": 37}})

    def test_thirty_ninth_commit_requires_the_exact_c38_first_parent_and_attempt_one(self):
        workflow = "1" * 64
        controller = "2" * 40
        caller = "3" * 40
        run = cells.THIRTY_NINTH_RUN + 1
        successor = {"run_id": run, "run_attempt": 1, "source_sha": caller,
                     "first_parent": cells.THIRTY_NINTH_MAIN, "reusable_sha": controller,
                     "source_workflow_sha256": workflow}
        descriptor = {
            "schema": 39, "reason": cells.THIRTY_NINTH_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.THIRTY_NINTH_QUALIFICATION},
            "successor": successor,
        }
        with (patch.object(cells, "THIRTY_NINTH_SUCCESSOR_REUSABLE", controller),
              patch.object(cells, "THIRTY_NINTH_SUCCESSOR_WORKFLOW", workflow)):
            parents = [{"sha": cells.THIRTY_NINTH_MAIN}, {"sha": "4" * 40}]
            native = {"sha": caller, "parents": parents}
            cells.validate_continuation_commit(native, descriptor, caller, run, controller)
            with self.assertRaisesRegex(Denied, "continuation-first-parent"):
                cells.validate_continuation_commit(native | {"parents": parents[::-1]}, descriptor, caller, run, controller)
            wrong = descriptor | {"successor": successor | {"run_attempt": 2}}
            with self.assertRaisesRegex(Denied, "continuation-thirty-ninth-successor"):
                cells.validate_continuation_commit(native, wrong, caller, run, controller)

    def test_fortieth_commit_requires_the_exact_c39_first_parent_and_attempt_one(self):
        controller = cells.FORTIETH_SUCCESSOR_REUSABLE
        workflow = cells.FORTIETH_SUCCESSOR_WORKFLOW
        caller = "3" * 40
        run = cells.FORTIETH_RUN + 1
        successor = {"run_id": run, "run_attempt": 1, "source_sha": caller,
                     "first_parent": cells.FORTIETH_MAIN, "reusable_sha": controller,
                     "source_workflow_sha256": workflow}
        descriptor = {
            "schema": 40, "reason": cells.FORTIETH_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.FORTIETH_QUALIFICATION},
            "successor": successor,
        }
        parents = [{"sha": cells.FORTIETH_MAIN}, {"sha": "4" * 40}]
        native = {"sha": caller, "parents": parents}
        cells.validate_continuation_commit(native, descriptor, caller, run, controller)
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            cells.validate_continuation_commit(native | {"parents": parents[::-1]}, descriptor, caller, run, controller)
        wrong = descriptor | {"successor": successor | {"run_attempt": 2}}
        with self.assertRaisesRegex(Denied, "continuation-fortieth-successor"):
            cells.validate_continuation_commit(native, wrong, caller, run, controller)

    def test_forty_first_commit_binds_c40_parent_attempt_and_published_inputs(self):
        controller = cells.FORTY_FIRST_SUCCESSOR_REUSABLE
        workflow = cells.FORTY_FIRST_SUCCESSOR_WORKFLOW
        caller = "3" * 40
        run = cells.FORTY_FIRST_RUN + 1
        successor = {"run_id": run, "run_attempt": 1, "source_sha": caller,
                     "first_parent": cells.FORTY_FIRST_MAIN, "reusable_sha": controller,
                     "source_workflow_sha256": workflow}
        descriptor = {
            "schema": 41, "reason": cells.FORTY_FIRST_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.FORTY_FIRST_QUALIFICATION},
            "successor": successor,
        }
        parents = [{"sha": cells.FORTY_FIRST_MAIN}, {"sha": "4" * 40}]
        native = {"sha": caller, "parents": parents}
        cells.validate_continuation_commit(native, descriptor, caller, run, controller)
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            cells.validate_continuation_commit(native | {"parents": parents[::-1]}, descriptor, caller, run, controller)
        for field, untrusted in (("run_attempt", 2), ("reusable_sha", "8" * 40),
                                 ("source_workflow_sha256", "9" * 64)):
            with self.subTest(field=field):
                wrong = descriptor | {"successor": successor | {field: untrusted}}
                with self.assertRaisesRegex(Denied, "continuation-forty-first-successor"):
                    cells.validate_continuation_commit(native, wrong, caller, run, controller)

    def test_forty_second_commit_requires_the_verified_preintake_parent(self):
        controller = cells.FORTY_SECOND_SUCCESSOR_REUSABLE
        workflow = cells.FORTY_SECOND_SUCCESSOR_WORKFLOW
        caller = "3" * 40
        run = cells.FORTY_SECOND_RUN + 1
        successor = {"run_id": run, "run_attempt": 1, "source_sha": caller,
                     "first_parent": cells.FORTY_SECOND_MAIN, "reusable_sha": controller,
                     "source_workflow_sha256": workflow}
        descriptor = {"schema": 42, "reason": cells.FORTY_SECOND_REASON, "successor": successor,
                      "qualification": {"path": "/private/qualification.json", "sha256": cells.FORTY_SECOND_QUALIFICATION}}
        native = {"sha": caller, "parents": [{"sha": cells.FORTY_SECOND_MAIN}, {"sha": "4" * 40}]}
        cells.validate_continuation_commit(native, descriptor, caller, run, controller)
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            cells.validate_continuation_commit(native | {"parents": native["parents"][::-1]}, descriptor,
                                               caller, run, controller)
        for field, drift in (("run_attempt", 2), ("reusable_sha", "8" * 40),
                             ("source_workflow_sha256", "9" * 64)):
            with self.subTest(field=field), self.assertRaisesRegex(Denied, "continuation-forty-second-successor"):
                cells.validate_continuation_commit(native, descriptor | {"successor": successor | {field: drift}},
                                                   caller, run, controller)

    def test_forty_third_qualification_preserves_exact_closed_c42_vm_and_catalogues(self):
        native = {"test_projection": True}
        owners = {"intake": "native_intake_catalogue", "configuration": "native_run_configuration_catalogue"}
        historical = "a" * 64
        catalogues = {name: {historical: "b" * 64} for name in owners.values()}
        previous = {"schema": 42, "retirement": {"catalogues": catalogues}}
        entries = {kind: {"name": key * 64, "device": 1, "inode": index, "receipt_sha256": "c" * 64,
                          "inventory_sha256": "d" * 64}
                   for index, (kind, key) in enumerate((("intake", "e"), ("configuration", "f")), start=4)}
        qualification = {
            "schema": 43, "purpose": cells.FORTY_THIRD_REASON, "native_forty_third": native,
            "previous_qualification": previous,
            "retirement": {
                "original_bootstrap": {"path": "/private/original/bootstrap.json", "device": 1, "inode": 2,
                                       "sha256": cells.FORTY_THIRD_BOOTSTRAP},
                "original_bank": {"path": "/private/original/ledger", "device": 1, "inode": 3,
                                  "state_file_sha256": "e" * 64},
                "closed_record_sha256": cells.FORTY_THIRD_CLOSED_RECORD,
                "entries": entries,
                "catalogues": {name: catalogues[name] | {entries[kind]["name"]: entries[kind]["inventory_sha256"]}
                               for kind, name in owners.items()},
            },
        }

        def validate(value):
            with patch.object(cells, "FORTY_THIRD_QUALIFICATION", ledger.digest(value)):
                return cells.validate_continuation_qualification(value)

        with (patch.object(cells, "FORTY_THIRD_GRAPH", ledger.digest(native)),
              patch.object(cells, "_validate_forty_second_qualification", return_value=(1, 2)) as prior):
            self.assertEqual(validate(qualification), (1, 2))
            prior.assert_called_once_with(previous)
            with self.assertRaisesRegex(Denied, "continuation-forty-third-previous-schema"):
                validate(qualification | {"previous_qualification": previous | {"schema": 41}})
            for drift in (
                {"original_bootstrap": qualification["retirement"]["original_bootstrap"] | {"sha256": "0" * 64}},
                {"closed_record_sha256": "0" * 64},
            ):
                changed = qualification | {"retirement": qualification["retirement"] | drift}
                with self.subTest(field=next(iter(drift))), self.assertRaisesRegex(
                        Denied, "continuation-forty-third-original-locators"):
                    validate(changed)
            for kind, name in owners.items():
                for missing in (historical, entries[kind]["name"]):
                    changed = deepcopy(qualification)
                    del changed["retirement"]["catalogues"][name][missing]
                    with self.subTest(kind=kind, missing=missing), self.assertRaisesRegex(Denied, "catalogue-extension"):
                        validate(changed)

    def test_forty_third_commit_binds_closed_c42_parent_attempt_and_published_inputs(self):
        controller = cells.FORTY_THIRD_SUCCESSOR_REUSABLE
        workflow = cells.FORTY_THIRD_SUCCESSOR_WORKFLOW
        caller = "3" * 40
        run = cells.FORTY_THIRD_RUN + 1
        successor = {"run_id": run, "run_attempt": 1, "source_sha": caller,
                     "first_parent": cells.FORTY_THIRD_MAIN, "reusable_sha": controller,
                     "source_workflow_sha256": workflow}
        descriptor = {
            "schema": 43, "reason": cells.FORTY_THIRD_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.FORTY_THIRD_QUALIFICATION},
            "successor": successor,
        }
        parents = [{"sha": cells.FORTY_THIRD_MAIN}, {"sha": "4" * 40}]
        native = {"sha": caller, "parents": parents}
        cells.validate_continuation_commit(native, descriptor, caller, run, controller)
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            cells.validate_continuation_commit(native | {"parents": parents[::-1]}, descriptor, caller, run, controller)
        for field, untrusted in (("run_attempt", 2), ("reusable_sha", "8" * 40),
                                 ("source_workflow_sha256", "9" * 64)):
            with self.subTest(field=field):
                wrong = descriptor | {"successor": successor | {field: untrusted}}
                with self.assertRaisesRegex(Denied, "continuation-forty-third-successor"):
                    cells.validate_continuation_commit(native, wrong, caller, run, controller)

    def test_forty_fourth_qualification_preserves_exact_closed_c43_vm_and_catalogues(self):
        native = {"test_projection": True}
        owners = {"intake": "native_intake_catalogue", "configuration": "native_run_configuration_catalogue"}
        historical = "a" * 64
        catalogues = {name: {historical: "b" * 64} for name in owners.values()}
        previous = {"schema": 43, "retirement": {"catalogues": catalogues}}
        entries = {kind: {"name": key * 64, "device": 1, "inode": index, "receipt_sha256": "c" * 64,
                          "inventory_sha256": "d" * 64}
                   for index, (kind, key) in enumerate((("intake", "e"), ("configuration", "f")), start=4)}
        qualification = {
            "schema": 44, "purpose": cells.FORTY_FOURTH_REASON, "native_forty_fourth": native,
            "previous_qualification": previous,
            "retirement": {
                "original_bootstrap": {"path": "/private/original/bootstrap.json", "device": 1, "inode": 2,
                                       "sha256": cells.FORTY_FOURTH_BOOTSTRAP},
                "original_bank": {"path": "/private/original/ledger", "device": 1, "inode": 3,
                                  "state_file_sha256": "e" * 64},
                "closed_record_sha256": cells.FORTY_FOURTH_CLOSED_RECORD,
                "entries": entries,
                "catalogues": {name: catalogues[name] | {entries[kind]["name"]: entries[kind]["inventory_sha256"]}
                               for kind, name in owners.items()},
            },
        }

        def validate(value):
            with patch.object(cells, "FORTY_FOURTH_QUALIFICATION", ledger.digest(value)):
                return cells.validate_continuation_qualification(value)

        with (patch.object(cells, "FORTY_FOURTH_GRAPH", ledger.digest(native)),
              patch.object(cells, "_validate_forty_third_qualification", return_value=(1, 2)) as prior):
            self.assertEqual(validate(qualification), (1, 2))
            prior.assert_called_once_with(previous)
            with self.assertRaisesRegex(Denied, "continuation-forty-fourth-previous-schema"):
                validate(qualification | {"previous_qualification": previous | {"schema": 42}})
            for drift in (
                {"original_bootstrap": qualification["retirement"]["original_bootstrap"] | {"sha256": "0" * 64}},
                {"closed_record_sha256": "0" * 64},
            ):
                changed = qualification | {"retirement": qualification["retirement"] | drift}
                with self.subTest(field=next(iter(drift))), self.assertRaisesRegex(
                        Denied, "continuation-forty-fourth-original-locators"):
                    validate(changed)
            for kind, name in owners.items():
                for missing in (historical, entries[kind]["name"]):
                    changed = deepcopy(qualification)
                    del changed["retirement"]["catalogues"][name][missing]
                    with self.subTest(kind=kind, missing=missing), self.assertRaisesRegex(Denied, "catalogue-extension"):
                        validate(changed)

    def test_forty_fourth_commit_binds_closed_c43_parent_attempt_and_published_inputs(self):
        controller = cells.FORTY_FOURTH_SUCCESSOR_REUSABLE
        workflow = cells.FORTY_FOURTH_SUCCESSOR_WORKFLOW
        caller = "3" * 40
        run = cells.FORTY_FOURTH_RUN + 1
        successor = {"run_id": run, "run_attempt": 1, "source_sha": caller,
                     "first_parent": cells.FORTY_FOURTH_MAIN, "reusable_sha": controller,
                     "source_workflow_sha256": workflow}
        descriptor = {
            "schema": 44, "reason": cells.FORTY_FOURTH_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.FORTY_FOURTH_QUALIFICATION},
            "successor": successor,
        }
        parents = [{"sha": cells.FORTY_FOURTH_MAIN}, {"sha": "4" * 40}]
        native = {"sha": caller, "parents": parents}
        cells.validate_continuation_commit(native, descriptor, caller, run, controller)
        with self.assertRaisesRegex(Denied, "continuation-first-parent"):
            cells.validate_continuation_commit(native | {"parents": parents[::-1]}, descriptor,
                                               caller, run, controller)
        for field, untrusted in (("run_attempt", 2), ("reusable_sha", "8" * 40),
                                 ("source_workflow_sha256", "9" * 64)):
            with self.subTest(field=field):
                wrong = descriptor | {"successor": successor | {field: untrusted}}
                with self.assertRaisesRegex(Denied, "continuation-forty-fourth-successor"):
                    cells.validate_continuation_commit(native, wrong, caller, run, controller)

    def test_forty_fifth_qualification_keeps_sealed_snapshot_separate_from_final_graph(self):
        sealed_graph = {"state": "sealed-before-final-jobs"}
        final_graph = {"state": "complete-final-provider-graph"}
        terminal = {
            "schema": 1,
            "repository": "ltn-it/ansible-collection-supplementary",
            "repository_id": 1103407173,
            "run_id": cells.FORTY_FIFTH_RUN,
            "run_attempt": 1,
            "job_id": cells.FORTY_FIFTH_CHECKS[0],
            "check_run_id": cells.FORTY_FIFTH_CHECKS[0],
            "source_sha": cells.FORTY_FIFTH_MAIN,
            "controller_sha": cells.FORTY_FOURTH_SUCCESSOR_REUSABLE,
            "cell_sha256": "a" * 64,
            "conclusion": "failure",
            "completed_at": 1,
            "observed_at": 2,
            "native_sha256": ledger.digest(sealed_graph),
        }
        native = {"sealed_terminal": terminal, "final_graph": final_graph}
        owners = {"intake": "native_intake_catalogue", "configuration": "native_run_configuration_catalogue"}
        historical = "b" * 64
        catalogues = {name: {historical: "c" * 64} for name in owners.values()}
        previous = {"schema": 44, "retirement": {"catalogues": catalogues}}
        entries = {kind: {"name": key * 64, "device": 1, "inode": index, "receipt_sha256": "d" * 64,
                          "inventory_sha256": "e" * 64}
                   for index, (kind, key) in enumerate((("intake", "f"), ("configuration", "1")), start=4)}
        qualification = {
            "schema": 45, "purpose": cells.FORTY_FIFTH_REASON, "native_forty_fifth": native,
            "previous_qualification": previous,
            "retirement": {
                "original_bootstrap": {"path": "/private/original/bootstrap.json", "device": 1, "inode": 2,
                                       "sha256": cells.FORTY_FIFTH_BOOTSTRAP},
                "original_bank": {"path": "/private/original/ledger", "device": 1, "inode": 3,
                                  "state_file_sha256": "2" * 64},
                "closed_record_sha256": cells.FORTY_FIFTH_CLOSED_RECORD,
                "entries": entries,
                "catalogues": {name: catalogues[name] | {entries[kind]["name"]: entries[kind]["inventory_sha256"]}
                               for kind, name in owners.items()},
            },
        }

        def validate(value):
            with patch.object(cells, "FORTY_FIFTH_QUALIFICATION", ledger.digest(value)):
                return cells.validate_continuation_qualification(value)

        with (patch.object(cells, "FORTY_FIFTH_SEALED_GRAPH", ledger.digest(sealed_graph)),
              patch.object(cells, "FORTY_FIFTH_FINAL_GRAPH", ledger.digest(final_graph)),
              patch.object(cells, "FORTY_FIFTH_TERMINAL", ledger.digest(terminal)),
              patch.object(cells, "FORTY_FIFTH_NATIVE_EVIDENCE", ledger.digest(native)),
              patch.object(cells, "_validate_forty_fourth_qualification", return_value=(1, 2)) as prior):
            self.assertEqual(validate(qualification), (1, 2))
            prior.assert_called_once_with(previous)
            with self.assertRaisesRegex(Denied, "continuation-forty-fifth-previous-schema"):
                validate(qualification | {"previous_qualification": previous | {"schema": 43}})
            for kind, changed_native in (
                ("sealed", native | {"sealed_terminal": terminal | {"observed_at": 3}}),
                ("final", native | {"final_graph": final_graph | {"drift": True}}),
            ):
                changed = qualification | {"native_forty_fifth": changed_native}
                with self.subTest(kind=kind), self.assertRaisesRegex(
                        Denied, "continuation-forty-fifth-history"):
                    validate(changed)
            for kind, name in owners.items():
                changed = deepcopy(qualification)
                del changed["retirement"]["catalogues"][name][entries[kind]["name"]]
                with self.subTest(catalogue=name), self.assertRaisesRegex(Denied, "catalogue-extension"):
                    validate(changed)

    def test_forty_fifth_descriptor_rejects_missing_or_mismatched_successor_pins(self):
        caller = "3" * 40
        run = cells.FORTY_FIFTH_RUN + 1
        controller = cells.FORTY_FIFTH_SUCCESSOR_REUSABLE
        workflow = cells.FORTY_FIFTH_SUCCESSOR_WORKFLOW
        self.assertEqual(workflow, "976bc16c496e3afef261b727b43534fb5b600ddccb8f69306f9a2ef991275cb6")
        descriptor = {
            "schema": 45, "reason": cells.FORTY_FIFTH_REASON,
            "qualification": {"path": "/private/qualification.json", "sha256": cells.FORTY_FIFTH_QUALIFICATION},
            "successor": {"run_id": run, "run_attempt": 1, "source_sha": caller,
                          "first_parent": cells.FORTY_FIFTH_MAIN, "reusable_sha": controller,
                          "source_workflow_sha256": workflow},
        }
        commit = {"sha": caller, "parents": [{"sha": cells.FORTY_FIFTH_MAIN}]}
        cells.validate_continuation_descriptor(descriptor, workflow, controller)
        cells.validate_continuation_commit(commit, descriptor, caller, run, controller)
        for pin in ("FORTY_FIFTH_SUCCESSOR_REUSABLE", "FORTY_FIFTH_SUCCESSOR_WORKFLOW"):
            with (self.subTest(missing=pin), patch.object(cells, pin, None),
                  self.assertRaisesRegex(Denied, "continuation-forty-fifth-successor-unpublished")):
                cells.validate_continuation_descriptor(descriptor, workflow, controller)
        for mismatched_workflow, mismatched_controller in (("9" * 64, controller), (workflow, "8" * 40)):
            with (self.subTest(workflow=mismatched_workflow, controller=mismatched_controller),
                  self.assertRaisesRegex(Denied, "continuation-forty-fifth-successor")):
                cells.validate_continuation_descriptor(descriptor, mismatched_workflow, mismatched_controller)

    def test_business_roles_guard_remains_required_in_existing_parser(self):
        _, native, who = fixture()
        matrix = {key: "supported" for key in cell_contract.MATRIX_KEYS}
        matrix.update(roles=[], junit=False, allure=False, instance_type="vm", profile="heavy",
                      scenario="keycloak-heavy", target="ubuntu-24.04")
        with self.assertRaisesRegex(Denied, "cell-roles"):
            cell_contract._environment({"matrix": matrix, "github": {"job": "heavy", "workflow": "CI"}}, native, who)
