"""Pure closed operating-drill semantics, separate from business cells.

These checks never authenticate native JSON, establish image availability or
capacity, construct a PreparedCell, or authorize TLS/engine operations. Root
must acquire the native initial-Main commit and job identity independently.
"""
from dataclasses import dataclass
from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
import base64
import hashlib
from pathlib import PurePosixPath
import re

from . import cell_contract, engine_policy, identity, ledger
from .identity import require

CASES = frozenset({"failure", "broker-cancel", "expiry-controller-loss"})
INITIAL_MAIN = "90e7216b5d085ca4ac6238e44dcdbaa51e847d5f"
IMAGE = "38a97063887ebedb3596275e498ee5da4bb0508c28f14d247118d6205fc8cc9c"
TARGET = "ubuntu-24.04"
CPU = 1
MEMORY = 2 * 1024**3
ROOT_DISK = 5 * 1024**3
STATE_DISK = 500 * 1024**2
TOTAL_DISK = 6 * 1024**3
IMAGE_RESERVATION = 4 * 1024**3
PROJECT_RESERVATION = 10 * 1024**3
ENV_KEYS = engine_policy.ENV_KEYS | {"QUALITY_OPERATING_CASE", "QUALITY_OPERATING_SPEC"}

BUSINESS_VM_PROFILES = {
    ("heavy", "keycloak-heavy"),
    ("application_acceptance", "keycloak-application-acceptance"),
}


def uses_cached_vm_image(environment):
    """Apply the Root-only local copy to the sealed image and approved VM cases."""
    profile = environment.get("QUALITY_INPUT_PROFILE")
    if profile == "operating":
        return True
    return ((profile, environment.get("QUALITY_INPUT_SCENARIO")) in BUSINESS_VM_PROFILES
            and environment.get("QUALITY_INPUT_TARGET") == TARGET
            and environment.get("QUALITY_INPUT_INSTANCE_TYPE") == "vm"
            and environment.get("QUALITY_INPUT_IMAGE") == IMAGE)


@dataclass(frozen=True)
class OperatingCell:
    case: str
    target: str
    image: str
    instance_name: str
    spec_bytes: bytes

    @property
    def spec(self):
        return identity.decode_json(self.spec_bytes)


def selector(case):
    require(type(case) is str and case in CASES, "operating-case")
    return "operating-" + case


def instance_name(case, run_id):
    selector(case)
    require(type(run_id) is int and 0 < run_id < 2**63, "operating-run")
    return cell_contract._bounded("g06-operating-" + case + "-" + str(run_id) + "-1-" + TARGET, 63)



def spec(case, image, run_id):
    selector(case)
    require(image == IMAGE, "operating-platform")
    return {"schema": 1, "kind": "operating", "case": case, "image": IMAGE,
        "instance_name": instance_name(case, run_id), "cpu": CPU, "memory_bytes": MEMORY,
        "root_disk_bytes": ROOT_DISK, "state_disk_bytes": STATE_DISK, "total_disk_bytes": TOTAL_DISK,
        "image_reservation_bytes": IMAGE_RESERVATION, "project_reservation_bytes": PROJECT_RESERVATION}


def validate_initial_main(commit_native, caller_sha):
    """Check only this closed ancestry predicate, not native/protected authority."""
    cell_contract._commit(caller_sha)
    require(caller_sha != INITIAL_MAIN and type(commit_native) is dict
            and commit_native.get("sha") == caller_sha, "operating-initial-commit")
    parents = commit_native.get("parents")
    require(type(parents) is list and 1 <= len(parents) <= 2
            and all(type(parent) is dict and type(parent.get("sha")) is str
                    and re.fullmatch("[0-9a-f]{40}", parent["sha"]) for parent in parents)
            and parents[0]["sha"] == INITIAL_MAIN and len({parent["sha"] for parent in parents}) == len(parents)
            and caller_sha not in {parent["sha"] for parent in parents}, "operating-initial-parent")


# One explicitly reviewed follow-up to the unconsumed first physical run.
# These public native identifiers preserve history; they are never retry flags.
ORIGIN_MAIN = "14e3abd5d1fa0cfad14d52ec83483b761de207f0"
ORIGIN_RUN = 43242971437
ORIGIN_REUSABLE = "f6966a9b537e97b2ef5cea68286d60fd7d1a0696"
ORIGIN_WORKFLOW = "756643c79c70411808c29d088e0725e88cde6a9016fbb84fa3d7e9064f1cb3cd"
ORIGIN_CLIENTS = {
    "incus_job_client.py": "0f43367cc87afcc38dbf61a7dfd08cffef6f5bd4ac3bae49f13229ecfa5f51c7",
    "incus_runtime_client.py": "c7aa04bea8ccb0ffdbdd75939622b37f65693b29bf34d69befb8e4a400076d78",
}


def continuation_origin():
    prefix = "Heavy matrix / central protected validation / "
    return {"repository": "ltn-it/ansible-collection-supplementary", "repository_id": 1103407173,
        "workflow_id": 214182490, "workflow_path": ".github/workflows/collection-ci.yml",
        "source_sha": ORIGIN_MAIN, "run_id": ORIGIN_RUN, "run_attempt": 1,
        "first_parent": INITIAL_MAIN, "source_workflow_sha256": ORIGIN_WORKFLOW,
        "reusable_sha": ORIGIN_REUSABLE, "jobs": [
            {"job_id": 131273279158, "check_run_id": 131273279158,
             "name": prefix + "heavy / keycloak-heavy / ubuntu-24.04",
             "started_at": "2026-11-12T17:12:13Z", "completed_at": "2026-11-12T17:12:19Z", "conclusion": "failure"},
            {"job_id": 131352835063, "check_run_id": 131352835063,
             "name": prefix + "Final quality / heavy / keycloak-heavy / ubuntu-24.04",
             "started_at": "2026-11-12T17:12:25Z", "completed_at": "2026-11-12T17:12:31Z", "conclusion": "failure"}]}


def validate_continuation_descriptor(value, workflow_sha256, reusable_sha):
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 57:
        return _validate_fifty_seventh_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 56:
        return _validate_fifty_sixth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 55:
        return _validate_fifty_fifth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 54:
        return _validate_fifty_fourth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 53:
        return _validate_fifty_third_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 52:
        return _validate_fifty_second_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 51:
        return _validate_fifty_first_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 50:
        return _validate_fiftieth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 49:
        return _validate_forty_ninth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 48:
        return _validate_forty_eighth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 47:
        return _validate_forty_seventh_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 46:
        return _validate_forty_sixth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 45:
        return _validate_forty_fifth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 44:
        return _validate_forty_fourth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 43:
        return _validate_forty_third_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 42:
        return _validate_forty_second_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 40:
        return _validate_fortieth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 41:
        return _validate_forty_first_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 39:
        return _validate_thirty_ninth_descriptor(value, workflow_sha256, reusable_sha)
    """Pure exact descriptor shape; Root file/native/absence proofs are separate."""
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 33:
        return _validate_thirty_third_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 34:
        return _validate_thirty_fourth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 38:
        return _validate_thirty_eighth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 37:
        return _validate_thirty_seventh_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 36:
        return _validate_thirty_sixth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 35:
        return _validate_thirty_fifth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 32:
        return _validate_thirty_second_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 31:
        return _validate_thirty_first_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 30:
        return _validate_thirtieth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 29:
        return _validate_twenty_ninth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 28:
        return _validate_twenty_eighth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 27:
        return _validate_twenty_seventh_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 26:
        return _validate_twenty_sixth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 25:
        return _validate_twenty_fifth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 24:
        return _validate_twenty_fourth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 23:
        return _validate_closed_vm_descriptor(value, workflow_sha256, reusable_sha, native_cleanup=True)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 22:
        return _validate_closed_vm_descriptor(value, workflow_sha256, reusable_sha, native_cleanup=False)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 21:
        return _validate_twenty_first_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 20:
        return _validate_twentieth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 19:
        return _validate_nineteenth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 18:
        return _validate_eighteenth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 17:
        return _validate_seventeenth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 16:
        return _validate_sixteenth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 15:
        return _validate_fifteenth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 14:
        return _validate_fourteenth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 13:
        return _validate_thirteenth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 12:
        return _validate_twelfth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 11:
        return _validate_eleventh_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 10:
        return _validate_tenth_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 9:
        return _validate_ninth_retired_partial_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 8:
        return _validate_eighth_prelease_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 7:
        return _validate_seventh_prelease_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 6:
        return _validate_sixth_preparation_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 5:
        return _validate_partial_preparation_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 4:
        return _validate_four_history_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 3:
        return _validate_three_history_descriptor(value, workflow_sha256, reusable_sha)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 2:
        return _validate_two_history_descriptor(value, workflow_sha256, reusable_sha)
    engine_policy._keys(value, {"schema", "reason", "origin", "qualification", "successor"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["reason"] == "original-client-precheck-denied"
            and ledger.canonical(value["origin"]) == ledger.canonical(continuation_origin()), "continuation-origin")
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"]); engine_policy._hash(ref["sha256"])
    row = engine_policy._keys(value["successor"], {"source_sha", "run_id", "run_attempt", "first_parent",
                                                 "source_workflow_sha256", "reusable_sha"})
    cell_contract._commit(row["source_sha"])
    engine_policy._integer(row["run_id"], 1, 2**63 - 1)
    require(row["source_sha"] not in {INITIAL_MAIN, ORIGIN_MAIN} and row["run_id"] != ORIGIN_RUN
            and type(row["run_attempt"]) is int and row["run_attempt"] == 1
            and row["first_parent"] == ORIGIN_MAIN, "continuation-exact-successor")
    engine_policy._hash(row["source_workflow_sha256"]); cell_contract._commit(row["reusable_sha"])
    require(row["source_workflow_sha256"] == workflow_sha256 != ORIGIN_WORKFLOW
            and row["reusable_sha"] == reusable_sha != ORIGIN_REUSABLE, "continuation-successor-contract")
    return value


@identity._diagnostic_step("continuation-commit")
def validate_continuation_commit(commit_native, value, caller_sha, run_id, reusable_sha):
    """Exact new run/commit/first parent; this does not authenticate native JSON."""
    row = value["successor"]
    validate_continuation_descriptor(value, row["source_workflow_sha256"], reusable_sha)
    require(caller_sha == row["source_sha"] and type(run_id) is int and run_id == row["run_id"]
            and type(commit_native) is dict and commit_native.get("sha") == caller_sha,
            "continuation-exact-native-tuple")
    parents = commit_native.get("parents")
    predecessors = {1: ORIGIN_MAIN, 2: PRIOR_MAIN, 3: THIRD_MAIN, 4: FOURTH_MAIN, 5: FIFTH_MAIN,
                    6: SIXTH_MAIN, 7: SEVENTH_MAIN, 8: EIGHTH_MAIN, 9: NINTH_MAIN, 10: TENTH_MAIN,
                    11: ELEVENTH_MAIN, 12: TWELFTH_MAIN, 13: THIRTEENTH_MAIN, 14: FOURTEENTH_MAIN,
                    15: FIFTEENTH_MAIN, 16: SIXTEENTH_MAIN, 17: SEVENTEENTH_MAIN, 18: EIGHTEENTH_MAIN,
                    19: NINETEENTH_MAIN, 20: TWENTIETH_MAIN, 21: TWENTY_FIRST_MAIN, 22: TWENTY_SECOND_MAIN,
                    23: TWENTY_THIRD_MAIN, 24: TWENTY_FOURTH_MAIN, 25: TWENTY_FIFTH_MAIN, 26: TWENTY_SIXTH_MAIN,
                    27: TWENTY_SEVENTH_MAIN, 28: TWENTY_EIGHTH_MAIN, 29: TWENTY_NINTH_MAIN,
                    30: THIRTIETH_MAIN, 31: THIRTY_FIRST_MAIN, 32: THIRTY_SECOND_MAIN, 33: THIRTY_THIRD_MAIN,
                    34: THIRTY_FOURTH_MAIN, 35: THIRTY_FIFTH_MAIN, 36: THIRTY_SIXTH_MAIN,
                    37: THIRTY_SEVENTH_MAIN, 38: THIRTY_EIGHTH_MAIN, 39: THIRTY_NINTH_MAIN,
                    40: FORTIETH_MAIN, 41: FORTY_FIRST_MAIN, 42: FORTY_SECOND_MAIN,
                    43: FORTY_THIRD_MAIN, 44: FORTY_FOURTH_MAIN, 45: FORTY_FIFTH_MAIN,
                    46: FORTY_SIXTH_DELIVERY_MAIN, 47: FORTY_SEVENTH_MAIN,
                    48: FORTY_EIGHTH_DELIVERY_MAIN, 49: FORTY_NINTH_MAIN,
                    50: FIFTIETH_MAIN, 51: FIFTY_FIRST_MAIN, 52: FIFTY_SECOND_MAIN,
                    53: FIFTY_THIRD_MAIN, 54: FIFTY_FOURTH_MAIN,
                    55: FIFTY_FIFTH_MAIN, 56: FIFTY_SIXTH_DELIVERY_MAIN,
                    57: FIFTY_SEVENTH_DELIVERY_MAIN}
    expected_parent = predecessors[value["schema"]]
    if value["schema"] == 57 and "failed_delivery" in value:
        expected_parent = C60_PRE_INTAKE_MAIN if "pre_intake" in value else C60_PRELEASE_MAIN
        if "closed_vm" in value:
            expected_parent = C60_CLOSED_MAIN
        if "closed_renewal" in value:
            expected_parent = row["first_parent"]
    require(type(parents) is list and 1 <= len(parents) <= 2
            and all(type(p) is dict and type(p.get("sha")) is str and re.fullmatch("[0-9a-f]{40}", p["sha"])
                    for p in parents) and parents[0]["sha"] == expected_parent
            and len({p["sha"] for p in parents}) == len(parents)
            and caller_sha not in {p["sha"] for p in parents}, "continuation-first-parent")


def origin_native_projection(run, inventory, checks, commit):
    """Validate original terminal provider data, retaining complete native job inventory."""
    origin = continuation_origin()
    require(type(run) is dict and all(run.get(k) == v and type(run.get(k)) is type(v) for k, v in {
        "id": ORIGIN_RUN, "run_attempt": 1, "head_sha": ORIGIN_MAIN, "event": "push", "head_branch": "main",
        "workflow_id": 214182490, "status": "completed", "conclusion": "failure"}.items()), "continuation-original-run")
    for field in ("repository", "head_repository"):
        require(type(run.get(field)) is dict and run[field].get("id") == 1103407173, "continuation-original-repository")
    actor = {"login": "litroc", "id": 76040632, "type": "User"}
    require(all(type(run.get(field)) is dict and all(run[field].get(k) == v for k, v in actor.items())
                for field in ("actor", "triggering_actor")), "continuation-original-actor")
    refs = run.get("referenced_workflows")
    expected_ref = "ltn-it/modulix-validation/.github/workflows/collection-quality-profile-isolated.yml@" + ORIGIN_REUSABLE
    require(type(refs) is list and any(type(item) is dict and item.get("path") == expected_ref
            and item.get("sha") == ORIGIN_REUSABLE for item in refs), "continuation-original-reusable")
    require(type(commit) is dict and commit.get("sha") == ORIGIN_MAIN, "continuation-original-commit")
    validate_initial_main(commit, ORIGIN_MAIN)
    require(type(inventory) is dict and type(inventory.get("total_count")) is int
            and inventory["total_count"] == 24 and type(inventory.get("jobs")) is list
            and len(inventory["jobs"]) == 24, "continuation-original-complete-inventory")
    rows, ids = [], set()
    for job in inventory["jobs"]:
        require(type(job) is dict and type(job.get("id")) is int and job["id"] > 0 and job["id"] not in ids
                and job.get("run_id") == ORIGIN_RUN and type(job.get("run_attempt")) is int
                and job["run_attempt"] == 1 and job.get("head_sha") == ORIGIN_MAIN
                and job.get("status") == "completed" and type(job.get("conclusion")) is str
                and type(job.get("name")) is str, "continuation-original-job-inventory")
        ids.add(job["id"])
        rows.append({k: job[k] for k in ("id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion")})
    require(type(checks) is list and len(checks) == 2, "continuation-original-checks")
    for expected, check in zip(origin["jobs"], checks):
        job = next((j for j in inventory["jobs"] if j["id"] == expected["job_id"]), None)
        require(job is not None and all(job.get(k) == expected[k] for k in ("name", "started_at", "completed_at", "conclusion"))
                and job.get("runner_id") == 78 and job.get("runner_group_id") == 8
                and job.get("check_run_url") == "https://api.github.com/repos/" + origin["repository"]
                    + "/check-runs/" + str(expected["check_run_id"]), "continuation-original-terminal-job")
        require(type(check) is dict and check.get("id") == expected["check_run_id"]
                and check.get("name") == expected["name"] and check.get("head_sha") == ORIGIN_MAIN
                and check.get("status") == "completed" and check.get("conclusion") == "failure"
                and check.get("started_at") == expected["started_at"] and check.get("completed_at") == expected["completed_at"]
                and type(check.get("app")) is dict and check["app"].get("id") == 15368
                and check["app"].get("slug") == "github-actions", "continuation-original-terminal-check")
    return {"origin": origin, "actor": actor, "jobs": sorted(rows, key=lambda row: row["id"])}


ORIGIN_NO_INTAKE = "6019bd8ca2ee3b2784ed90a9c759a7585170a8e385f259e1f4727b308355b568"
_QUALIFICATION_CHECKS = ContextVar("continuation_qualification_checks", default=None)


@contextmanager
def _pure_qualification_checks():
    """Share structural validation of equal qualification bytes in one read."""
    if _QUALIFICATION_CHECKS.get() is not None:
        yield
        return
    marker = _QUALIFICATION_CHECKS.set({})
    try:
        yield
    finally:
        _QUALIFICATION_CHECKS.reset(marker)


def validate_continuation_qualification(value):
    checked = _QUALIFICATION_CHECKS.get()
    if checked is None:
        return _validate_continuation_qualification(value)
    digest = ledger.digest(value)
    if digest not in checked:
        checked[digest] = _validate_continuation_qualification(value)
    return deepcopy(checked[digest])


def _validate_continuation_qualification(value):
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 57:
        return _validate_fifty_seventh_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 56:
        return _validate_fifty_sixth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 54:
        return _validate_fifty_fourth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 53:
        return _validate_fifty_third_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 52:
        return _validate_fifty_second_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 51:
        return _validate_fifty_first_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 50:
        return _validate_fiftieth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 48:
        return _validate_forty_eighth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 46:
        return _validate_forty_sixth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 45:
        return _validate_forty_fifth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 44:
        return _validate_forty_fourth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 43:
        return _validate_forty_third_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 42:
        return _validate_forty_second_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 40:
        return _validate_fortieth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 41:
        return _validate_forty_first_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 39:
        return _validate_thirty_ninth_qualification(value)
    """Root-private historical evidence only, never current native authority."""
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 33:
        return _validate_thirty_third_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 34:
        return _validate_thirty_fourth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 38:
        return _validate_thirty_eighth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 37:
        return _validate_thirty_seventh_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 36:
        return _validate_thirty_sixth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 35:
        return _validate_thirty_fifth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 32:
        return _validate_thirty_second_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 31:
        return _validate_thirty_first_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 29:
        return _validate_twenty_ninth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 30:
        return _validate_thirtieth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 28:
        return _validate_twenty_eighth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 27:
        return _validate_twenty_seventh_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 26:
        return _validate_twenty_sixth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 25:
        return _validate_twenty_fifth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 24:
        return _validate_twenty_fourth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 23:
        return _validate_twenty_third_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 22:
        return _validate_twenty_second_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 21:
        return _validate_twenty_first_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 20:
        return _validate_twentieth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 19:
        return _validate_nineteenth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 18:
        return _validate_eighteenth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 17:
        return _validate_seventeenth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 16:
        return _validate_sixteenth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 15:
        return _validate_fifteenth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 14:
        return _validate_fourteenth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 13:
        return _validate_thirteenth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 12:
        return _validate_twelfth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 11:
        return _validate_eleventh_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 10:
        return _validate_tenth_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 9:
        return _validate_ninth_retired_partial_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 8:
        return _validate_eighth_prelease_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 7:
        return _validate_seventh_prelease_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 6:
        return _validate_sixth_preparation_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 5:
        return _validate_partial_preparation_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 4:
        return _validate_four_history_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 3:
        return _validate_three_history_qualification(value)
    if type(value) is dict and type(value.get("schema")) is int and value["schema"] == 2:
        return _validate_two_history_qualification(value)
    engine_policy._keys(value, {"schema", "purpose", "origin", "native_origin", "no_intake_receipt_b64", "old_public_clients"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["purpose"] == "g06-original-client-precheck-no-intake"
            and ledger.canonical(value["origin"]) == ledger.canonical(continuation_origin())
            and value["old_public_clients"] == ORIGIN_CLIENTS, "continuation-qualification-domain")
    encoded = value["no_intake_receipt_b64"]
    require(type(encoded) is str and len(encoded) <= 16384, "continuation-no-intake-bound")
    raw = base64.b64decode(encoded, validate=True)
    require(hashlib.sha256(raw).hexdigest() == ORIGIN_NO_INTAKE, "continuation-original-no-intake-receipt")
    observed = identity.decode_json(raw)
    engine_policy._keys(observed, {"rc", "observed", "stderr_bytes"})
    require(type(observed["rc"]) is int and observed["rc"] == 0
            and type(observed["stderr_bytes"]) is int and observed["stderr_bytes"] == 0, "continuation-no-intake-native")
    row = engine_policy._keys(observed["observed"], {"schema", "state", "at", "original_run", "original_attempt",
        "original_head", "counts", "no_challenge_or_job_request", "no_state_reset_or_cleanup",
        "operator_raw_ledger_or_signing_key_read_export_or_hash", "product_store_validation_and_lease_ids_only"})
    require(type(row["schema"]) is int and row["schema"] == 1
            and row["state"] == "ACTUAL_EXISTING_PRODUCT_STORE_AND_CATALOGUES_EMPTY_NO_INTAKE_OR_LEASE"
            and type(row["original_run"]) is int and row["original_run"] == ORIGIN_RUN
            and type(row["original_attempt"]) is int and row["original_attempt"] == 1
            and row["original_head"] == ORIGIN_MAIN and type(row["at"]) in (int, float)
            and 1794503551 <= row["at"] < 2**63
            and row["no_challenge_or_job_request"] is True and row["no_state_reset_or_cleanup"] is True
            and row["operator_raw_ledger_or_signing_key_read_export_or_hash"] is False
            and row["product_store_validation_and_lease_ids_only"] is True, "continuation-no-intake-observation")
    counts = engine_policy._keys(row["counts"], {"native_intake_catalogue", "native_run_configuration_catalogue", "runtime_lease_count"})
    require(type(counts["runtime_lease_count"]) is int and counts["runtime_lease_count"] == 0, "continuation-original-leases")
    for name in ("native_intake_catalogue", "native_run_configuration_catalogue"):
        item = engine_policy._keys(counts[name], {"directory_device", "directory_inode", "entries"})
        require(all(type(item[k]) is int and item[k] > 0 for k in ("directory_device", "directory_inode"))
                and type(item["entries"]) is int and item["entries"] == 0, "continuation-original-catalogues")
    native = engine_policy._keys(value["native_origin"], {"origin", "actor", "jobs"})
    require(native["origin"] == continuation_origin() and native["actor"] == {"login": "litroc", "id": 76040632, "type": "User"}
            and type(native["jobs"]) is list and len(native["jobs"]) == 24, "continuation-qualified-native-origin")
    ids = set()
    for job in native["jobs"]:
        engine_policy._keys(job, {"id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion"})
        require(type(job["id"]) is int and job["id"] > 0 and job["id"] not in ids
                and type(job["run_id"]) is int and job["run_id"] == ORIGIN_RUN
                and type(job["run_attempt"]) is int and job["run_attempt"] == 1 and job["head_sha"] == ORIGIN_MAIN
                and job["status"] == "completed" and type(job["name"]) is str and type(job["conclusion"]) is str,
                "continuation-qualified-native-jobs")
        ids.add(job["id"])
    require(ids >= {item["job_id"] for item in continuation_origin()["jobs"]}, "continuation-original-jobs-missing")
    return counts



def continuation_qualification(run, inventory, checks, commit, no_intake_raw, old_public_clients):
    """Pure receipt producer; Root must authenticate and privately seal inputs."""
    require(type(no_intake_raw) is bytes and len(no_intake_raw) <= 12288, "continuation-no-intake-bound")
    value = {"schema": 1, "purpose": "g06-original-client-precheck-no-intake", "origin": continuation_origin(),
        "native_origin": origin_native_projection(run, inventory, checks, commit),
        "no_intake_receipt_b64": base64.b64encode(no_intake_raw).decode("ascii"),
        "old_public_clients": old_public_clients}
    validate_continuation_qualification(value)
    return value


# Closed second-history contract. These identifiers are historical evidence,
# never permission to replay either failed run or extend a running lease.
PRIOR_MAIN = "f27c1d4edff75377f285275cec9bfec6bc3081f6"
PRIOR_RUN = 43317193171
PRIOR_REUSABLE = "1d88e96e9dd6fb5ccdb052b3e76685e538bf5c66"
PRIOR_WORKFLOW = "92b6c14a01972f9dcf2cb15b5f9d07ac128803931c960e128e92b16142fbfb49"
PRIOR_CLIENTS = {
    "incus_job_client.py": "01d70ce938ede0e6a7f5cbb094650c9d6560b350bab37a4a3e9d261322ccfb9e",
    "incus_runtime_client.py": "80ecc1883318e488b3f9d919cce70aaa94dad3488333194c64141e7358d2f3d9",
}
LEGACY_QUALIFICATION = "3ff4bbd29b74d14a92bb2be7cfd03faa15d688ca9da7ea24a0f52bfc0f8220ea"
PRIOR_NO_WORK = "a89d08dfa2c9992026750e24998ef4ffdd4eb2794424c797a4ede10b347f56af"
TWO_HISTORY_REUSABLE = "c6d9445151c2e3e3312949f27eb624964a7b644d"
TWO_HISTORY_WORKFLOW = "c1f44472b712ad72df4b49c448bf0aba31ecb2234682f394d5f72b6cb7af16fe"


def continuation_prior_origin():
    """Fixed second failed native run, distinct from the immutable first origin."""
    prefix = "Heavy matrix / central protected validation / "
    return {"repository": "ltn-it/ansible-collection-supplementary", "repository_id": 1103407173,
        "workflow_id": 214182490, "workflow_path": ".github/workflows/collection-ci.yml",
        "source_sha": PRIOR_MAIN, "run_id": PRIOR_RUN, "run_attempt": 1,
        "first_parent": ORIGIN_MAIN, "source_workflow_sha256": PRIOR_WORKFLOW,
        "reusable_sha": PRIOR_REUSABLE, "jobs": [
            {"job_id": 131529364095, "check_run_id": 131529364095,
             "name": prefix + "heavy / keycloak-heavy / ubuntu-24.04",
             "started_at": "2026-11-12T22:14:27Z", "completed_at": "2026-11-12T22:14:38Z", "conclusion": "failure"},
            {"job_id": 131531244775, "check_run_id": 131531244775,
             "name": prefix + "Final quality / heavy / keycloak-heavy / ubuntu-24.04",
             "started_at": "2026-11-12T22:14:43Z", "completed_at": "2026-11-12T22:14:53Z", "conclusion": "failure"}]}


def _validate_two_history_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "origin", "prior", "qualification", "successor"})
    require(value["reason"] == "prior-initial-preauth-denied"
            and ledger.canonical(value["origin"]) == ledger.canonical(continuation_origin())
            and ledger.canonical(value["prior"]) == ledger.canonical(continuation_prior_origin()),
            "continuation-two-history-origin")
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"]); engine_policy._hash(ref["sha256"])
    row = engine_policy._keys(value["successor"], {"source_sha", "run_id", "run_attempt", "first_parent",
                                                 "source_workflow_sha256", "reusable_sha"})
    cell_contract._commit(row["source_sha"])
    engine_policy._integer(row["run_id"], 1, 2**63 - 1)
    require(row["source_sha"] not in {INITIAL_MAIN, ORIGIN_MAIN, PRIOR_MAIN}
            and row["run_id"] not in {ORIGIN_RUN, PRIOR_RUN}
            and type(row["run_attempt"]) is int and row["run_attempt"] == 1
            and row["first_parent"] == PRIOR_MAIN, "continuation-two-history-successor")
    require(row["source_workflow_sha256"] == workflow_sha256 == TWO_HISTORY_WORKFLOW
            and row["reusable_sha"] == reusable_sha == TWO_HISTORY_REUSABLE,
            "continuation-two-history-contract")
    return value


def prior_native_projection(run, inventory, checks, commit):
    """Validate prior terminal provider data, retaining complete native job inventory."""
    origin = continuation_prior_origin()
    require(type(run) is dict and all(run.get(k) == v and type(run.get(k)) is type(v) for k, v in {
        "id": PRIOR_RUN, "run_attempt": 1, "head_sha": PRIOR_MAIN, "event": "push", "head_branch": "main",
        "workflow_id": 214182490, "status": "completed", "conclusion": "failure"}.items()), "continuation-prior-run")
    for field in ("repository", "head_repository"):
        require(type(run.get(field)) is dict and run[field].get("id") == 1103407173, "continuation-prior-repository")
    actor = {"login": "litroc", "id": 76040632, "type": "User"}
    require(all(type(run.get(field)) is dict and all(run[field].get(k) == v for k, v in actor.items())
                for field in ("actor", "triggering_actor")), "continuation-prior-actor")
    refs = run.get("referenced_workflows")
    expected_ref = "ltn-it/modulix-validation/.github/workflows/collection-quality-profile-isolated.yml@" + PRIOR_REUSABLE
    require(type(refs) is list and any(type(item) is dict and item.get("path") == expected_ref
            and item.get("sha") == PRIOR_REUSABLE for item in refs), "continuation-prior-reusable")
    require(type(commit) is dict and commit.get("sha") == PRIOR_MAIN, "continuation-prior-commit")
    parents = commit.get("parents")
    require(type(parents) is list and 1 <= len(parents) <= 2
            and all(type(p) is dict and type(p.get("sha")) is str
                    and re.fullmatch("[0-9a-f]{40}", p["sha"]) for p in parents)
            and parents[0]["sha"] == ORIGIN_MAIN
            and len({p["sha"] for p in parents}) == len(parents)
            and PRIOR_MAIN not in {p["sha"] for p in parents}, "continuation-prior-parent")
    require(type(inventory) is dict and type(inventory.get("total_count")) is int
            and inventory["total_count"] == 24 and type(inventory.get("jobs")) is list
            and len(inventory["jobs"]) == 24, "continuation-prior-complete-inventory")
    rows, ids = [], set()
    for job in inventory["jobs"]:
        require(type(job) is dict and type(job.get("id")) is int and job["id"] > 0 and job["id"] not in ids
                and job.get("run_id") == PRIOR_RUN and type(job.get("run_attempt")) is int
                and job["run_attempt"] == 1 and job.get("head_sha") == PRIOR_MAIN
                and job.get("status") == "completed" and type(job.get("conclusion")) is str
                and type(job.get("name")) is str, "continuation-prior-job-inventory")
        ids.add(job["id"])
        rows.append({k: job[k] for k in ("id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion")})
    require(type(checks) is list and len(checks) == 2, "continuation-prior-checks")
    for expected, check in zip(origin["jobs"], checks):
        job = next((j for j in inventory["jobs"] if j["id"] == expected["job_id"]), None)
        require(job is not None and all(job.get(k) == expected[k] for k in ("name", "started_at", "completed_at", "conclusion"))
                and job.get("runner_id") == 78 and job.get("runner_group_id") == 8
                and job.get("check_run_url") == "https://api.github.com/repos/" + origin["repository"]
                    + "/check-runs/" + str(expected["check_run_id"]), "continuation-prior-terminal-job")
        require(type(check) is dict and check.get("id") == expected["check_run_id"]
                and check.get("name") == expected["name"] and check.get("head_sha") == PRIOR_MAIN
                and check.get("status") == "completed" and check.get("conclusion") == "failure"
                and check.get("started_at") == expected["started_at"] and check.get("completed_at") == expected["completed_at"]
                and type(check.get("app")) is dict and check["app"].get("id") == 15368
                and check["app"].get("slug") == "github-actions", "continuation-prior-terminal-check")
    return {"origin": origin, "actor": actor, "jobs": sorted(rows, key=lambda row: row["id"])}



def _validate_two_history_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "legacy_qualification", "prior", "native_prior",
                               "no_work_receipt_b64", "prior_public_clients"})
    require(value["purpose"] == "g06-two-history-preauth-no-work"
            and ledger.canonical(value["prior"]) == ledger.canonical(continuation_prior_origin())
            and value["prior_public_clients"] == PRIOR_CLIENTS, "continuation-two-history-qualification")
    legacy = value["legacy_qualification"]
    require(type(legacy) is dict and type(legacy.get("schema")) is int and legacy["schema"] == 1
            and ledger.digest(legacy) == LEGACY_QUALIFICATION, "continuation-legacy-qualification-seal")
    counts = validate_continuation_qualification(legacy)
    encoded = value["no_work_receipt_b64"]
    require(type(encoded) is str and len(encoded) <= 16384, "continuation-prior-no-work-bound")
    raw = base64.b64decode(encoded, validate=True)
    require(hashlib.sha256(raw).hexdigest() == PRIOR_NO_WORK, "continuation-prior-no-work-seal")
    observed = engine_policy._keys(identity.decode_json(raw), {"rc", "observed", "stderr_bytes"})
    require(type(observed["rc"]) is int and observed["rc"] == 0
            and type(observed["stderr_bytes"]) is int and observed["stderr_bytes"] == 0,
            "continuation-prior-native-no-work")
    row = engine_policy._keys(observed["observed"], {"schema", "state", "at", "boot_id", "machine_id",
        "bootstrap_sha256", "current_core_sha256", "counts", "nonce_history_absence_claimed",
        "operator_raw_ledger_or_signing_key_read_export_or_hash", "prior_attempt", "prior_head",
        "prior_public_clients", "prior_run", "probe_sent_no_challenge_or_job_request",
        "product_store_validation_and_lease_ids_only", "test_state_reset_or_cleanup_performed"})
    require(type(row["schema"]) is int and row["schema"] == 1
            and row["state"] == "ACTUAL_PRIOR_F27_PRODUCT_STORE_AND_CATALOGUES_EMPTY_NO_LEASE"
            and type(row["at"]) in (int, float) and 1794524418 <= row["at"] < 2**63
            and type(row["prior_run"]) is int and row["prior_run"] == PRIOR_RUN
            and type(row["prior_attempt"]) is int and row["prior_attempt"] == 1
            and row["prior_head"] == PRIOR_MAIN and row["prior_public_clients"] == PRIOR_CLIENTS
            and row["nonce_history_absence_claimed"] is False
            and row["operator_raw_ledger_or_signing_key_read_export_or_hash"] is False
            and row["probe_sent_no_challenge_or_job_request"] is True
            and row["product_store_validation_and_lease_ids_only"] is True
            and row["test_state_reset_or_cleanup_performed"] is False,
            "continuation-prior-no-work-observation")
    require(ledger.canonical(row["counts"]) == ledger.canonical(counts), "continuation-same-empty-catalogues")
    native = engine_policy._keys(value["native_prior"], {"origin", "actor", "jobs"})
    require(ledger.canonical(native["origin"]) == ledger.canonical(continuation_prior_origin())
            and native["actor"] == {"login": "litroc", "id": 76040632, "type": "User"}
            and type(native["jobs"]) is list and len(native["jobs"]) == 24, "continuation-qualified-native-prior")
    ids = set()
    expected = {job["job_id"]: job for job in continuation_prior_origin()["jobs"]}
    for job in native["jobs"]:
        engine_policy._keys(job, {"id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion"})
        require(type(job["id"]) is int and job["id"] > 0 and job["id"] not in ids
                and type(job["run_id"]) is int and job["run_id"] == PRIOR_RUN
                and type(job["run_attempt"]) is int and job["run_attempt"] == 1 and job["head_sha"] == PRIOR_MAIN
                and job["status"] == "completed" and type(job["name"]) is str and type(job["conclusion"]) is str,
                "continuation-qualified-prior-jobs")
        if job["id"] in expected:
            require(job["name"] == expected[job["id"]]["name"] and job["conclusion"] == "failure",
                    "continuation-qualified-prior-physical-job")
        ids.add(job["id"])
    require(ids >= expected.keys(), "continuation-prior-jobs-missing")
    return counts


def two_history_continuation_qualification(legacy_qualification, run, inventory, checks, commit,
                                         no_work_raw, prior_public_clients):
    """Pure receipt assembly, not authentication, private sealing or permission."""
    require(type(no_work_raw) is bytes and len(no_work_raw) <= 12288, "continuation-prior-no-work-bound")
    value = {"schema": 2, "purpose": "g06-two-history-preauth-no-work",
        "legacy_qualification": legacy_qualification, "prior": continuation_prior_origin(),
        "native_prior": prior_native_projection(run, inventory, checks, commit),
        "no_work_receipt_b64": base64.b64encode(no_work_raw).decode("ascii"),
        "prior_public_clients": prior_public_clients}
    validate_continuation_qualification(value)
    return value


# Exactly one bounded successor preserving all three original failed deliveries.
# These fixed identifiers never authorize a rerun, dispatch or nonce reset.
THIRD_MAIN = "3d84e26d90cc778fb8c4f462ce481584da57fb5a"
THIRD_RUN = 43351436938
THIRD_REUSABLE = TWO_HISTORY_REUSABLE
THIRD_WORKFLOW = TWO_HISTORY_WORKFLOW
THIRD_CLIENTS = {
    "incus_job_client.py": "01d70ce938ede0e6a7f5cbb094650c9d6560b350bab37a4a3e9d261322ccfb9e",
    "incus_runtime_client.py": "260a190c57ca146ab335ec93aa4e29dd3563003daa85e6b0773a063ed2013346",
}
TWO_HISTORY_QUALIFICATION = "99c1d6fe8b2ac39376af4bf558364b1452c66a0e8990783a4f8e214c330d5deb"
# Authenticated Root typed observation; its hash preserves evidence, not authority.
THIRD_NO_WORK = "c0a2c14336fe263bdebe43352455afb362a1f2f0f09d6b618503e865cfef349c"
THREE_HISTORY_WORKFLOW = "af6adf27e2be7551ff1c12090d06e6ff987cb8a8c456f0d308b84d08567eabe4"
THREE_HISTORY_REUSABLE = TWO_HISTORY_REUSABLE


def continuation_third_origin():
    """Fixed third failed native run, distinct from both earlier origins."""
    prefix = "Heavy matrix / central protected validation / "
    return {"repository": "ltn-it/ansible-collection-supplementary", "repository_id": 1103407173,
        "workflow_id": 214182490, "workflow_path": ".github/workflows/collection-ci.yml",
        "source_sha": THIRD_MAIN, "run_id": THIRD_RUN, "run_attempt": 1,
        "first_parent": PRIOR_MAIN, "source_workflow_sha256": THIRD_WORKFLOW,
        "reusable_sha": THIRD_REUSABLE, "jobs": [
            {"job_id": 131644158626, "check_run_id": 131644158626,
             "name": prefix + "heavy / keycloak-heavy / ubuntu-24.04",
             "started_at": "2026-11-13T02:23:25Z", "completed_at": "2026-11-13T02:24:37Z", "conclusion": "failure"},
            {"job_id": 131644930593, "check_run_id": 131644930593,
             "name": prefix + "Final quality / heavy / keycloak-heavy / ubuntu-24.04",
             "started_at": "2026-11-13T02:24:41Z", "completed_at": "2026-11-13T02:25:26Z", "conclusion": "failure"}]}


def third_native_projection(run, inventory, checks, commit):
    """Validate third terminal provider data, retaining complete native job inventory."""
    origin = continuation_third_origin()
    require(type(run) is dict and all(run.get(k) == v and type(run.get(k)) is type(v) for k, v in {
        "id": THIRD_RUN, "run_attempt": 1, "head_sha": THIRD_MAIN, "event": "push", "head_branch": "main",
        "workflow_id": 214182490, "status": "completed", "conclusion": "failure"}.items()), "continuation-third-run")
    for field in ("repository", "head_repository"):
        require(type(run.get(field)) is dict and run[field].get("id") == 1103407173, "continuation-third-repository")
    actor = {"login": "litroc", "id": 76040632, "type": "User"}
    require(all(type(run.get(field)) is dict and all(run[field].get(k) == v for k, v in actor.items())
                for field in ("actor", "triggering_actor")), "continuation-third-actor")
    refs = run.get("referenced_workflows")
    expected_ref = "ltn-it/modulix-validation/.github/workflows/collection-quality-profile-isolated.yml@" + THIRD_REUSABLE
    require(type(refs) is list and any(type(item) is dict and item.get("path") == expected_ref
            and item.get("sha") == THIRD_REUSABLE for item in refs), "continuation-third-reusable")
    require(type(commit) is dict and commit.get("sha") == THIRD_MAIN, "continuation-third-commit")
    parents = commit.get("parents")
    require(type(parents) is list and 1 <= len(parents) <= 2
            and all(type(p) is dict and type(p.get("sha")) is str
                    and re.fullmatch("[0-9a-f]{40}", p["sha"]) for p in parents)
            and parents[0]["sha"] == PRIOR_MAIN
            and len({p["sha"] for p in parents}) == len(parents)
            and THIRD_MAIN not in {p["sha"] for p in parents}, "continuation-third-parent")
    require(type(inventory) is dict and type(inventory.get("total_count")) is int
            and inventory["total_count"] == 24 and type(inventory.get("jobs")) is list
            and len(inventory["jobs"]) == 24, "continuation-third-complete-inventory")
    rows, ids = [], set()
    for job in inventory["jobs"]:
        require(type(job) is dict and type(job.get("id")) is int and job["id"] > 0 and job["id"] not in ids
                and job.get("run_id") == THIRD_RUN and type(job.get("run_attempt")) is int
                and job["run_attempt"] == 1 and job.get("head_sha") == THIRD_MAIN
                and job.get("status") == "completed" and type(job.get("conclusion")) is str
                and type(job.get("name")) is str, "continuation-third-job-inventory")
        ids.add(job["id"])
        rows.append({k: job[k] for k in ("id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion")})
    require(type(checks) is list and len(checks) == 2, "continuation-third-checks")
    for expected, check in zip(origin["jobs"], checks):
        job = next((j for j in inventory["jobs"] if j["id"] == expected["job_id"]), None)
        require(job is not None and all(job.get(k) == expected[k] for k in ("name", "started_at", "completed_at", "conclusion"))
                and job.get("runner_id") == 78 and job.get("runner_group_id") == 8
                and job.get("check_run_url") == "https://api.github.com/repos/" + origin["repository"]
                    + "/check-runs/" + str(expected["check_run_id"]), "continuation-third-terminal-job")
        require(type(check) is dict and check.get("id") == expected["check_run_id"]
                and check.get("name") == expected["name"] and check.get("head_sha") == THIRD_MAIN
                and check.get("status") == "completed" and check.get("conclusion") == "failure"
                and check.get("started_at") == expected["started_at"] and check.get("completed_at") == expected["completed_at"]
                and type(check.get("app")) is dict and check["app"].get("id") == 15368
                and check["app"].get("slug") == "github-actions", "continuation-third-terminal-check")
    return {"origin": origin, "actor": actor, "jobs": sorted(rows, key=lambda row: row["id"])}



def _validate_three_history_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "origin", "prior", "third", "qualification", "successor"})
    require(value["reason"] == "third-runtime-failed-no-work-observed"
            and ledger.canonical(value["origin"]) == ledger.canonical(continuation_origin())
            and ledger.canonical(value["prior"]) == ledger.canonical(continuation_prior_origin())
            and ledger.canonical(value["third"]) == ledger.canonical(continuation_third_origin()),
            "continuation-three-history-origin")
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"]); engine_policy._hash(ref["sha256"])
    row = engine_policy._keys(value["successor"], {"source_sha", "run_id", "run_attempt", "first_parent",
                                                 "source_workflow_sha256", "reusable_sha"})
    cell_contract._commit(row["source_sha"])
    engine_policy._integer(row["run_id"], 1, 2**63 - 1)
    require(row["source_sha"] not in {INITIAL_MAIN, ORIGIN_MAIN, PRIOR_MAIN, THIRD_MAIN}
            and row["run_id"] not in {ORIGIN_RUN, PRIOR_RUN, THIRD_RUN}
            and type(row["run_attempt"]) is int and row["run_attempt"] == 1
            and row["first_parent"] == THIRD_MAIN, "continuation-three-history-successor")
    require(row["source_workflow_sha256"] == workflow_sha256 == THREE_HISTORY_WORKFLOW
            and row["reusable_sha"] == reusable_sha == THREE_HISTORY_REUSABLE,
            "continuation-three-history-contract")
    return value


def _validate_three_history_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "previous_qualification", "third", "native_third",
                               "no_work_receipt_b64", "third_public_clients"})
    require(value["purpose"] == "g06-three-history-runtime-failure-no-work"
            and ledger.canonical(value["third"]) == ledger.canonical(continuation_third_origin())
            and value["third_public_clients"] == THIRD_CLIENTS, "continuation-three-history-qualification")
    previous = value["previous_qualification"]
    require(type(previous) is dict and type(previous.get("schema")) is int and previous["schema"] == 2
            and ledger.digest(previous) == TWO_HISTORY_QUALIFICATION, "continuation-two-history-seal")
    counts = validate_continuation_qualification(previous)
    encoded = value["no_work_receipt_b64"]
    require(type(encoded) is str and len(encoded) <= 16384, "continuation-third-no-work-bound")
    raw = base64.b64decode(encoded, validate=True)
    require(type(THIRD_NO_WORK) is str and hashlib.sha256(raw).hexdigest() == THIRD_NO_WORK,
            "continuation-third-no-work-seal")
    observed = engine_policy._keys(identity.decode_json(raw), {"rc", "observed", "stderr_bytes"})
    require(type(observed["rc"]) is int and observed["rc"] == 0
            and type(observed["stderr_bytes"]) is int and observed["stderr_bytes"] == 0,
            "continuation-third-native-no-work")
    row = engine_policy._keys(observed["observed"], {"schema", "state", "at", "boot_id", "machine_id",
        "bootstrap_sha256", "current_core_sha256", "counts", "nonce_history_absence_claimed",
        "operator_raw_ledger_or_signing_key_read_export_or_hash", "third_attempt", "third_head",
        "third_public_clients", "third_run", "probe_sent_no_challenge_or_job_request",
        "product_store_validation_and_lease_ids_only", "test_state_reset_or_cleanup_performed"})
    require(type(row["schema"]) is int and row["schema"] == 1
            and row["state"] == "ACTUAL_THIRD_3D84_PRODUCT_STORE_AND_CATALOGUES_EMPTY_NO_LEASE"
            and type(row["at"]) in (int, float) and 1794537761 <= row["at"] < 2**63
            and type(row["third_run"]) is int and row["third_run"] == THIRD_RUN
            and type(row["third_attempt"]) is int and row["third_attempt"] == 1
            and row["third_head"] == THIRD_MAIN and row["third_public_clients"] == THIRD_CLIENTS
            and row["nonce_history_absence_claimed"] is False
            and row["operator_raw_ledger_or_signing_key_read_export_or_hash"] is False
            and row["probe_sent_no_challenge_or_job_request"] is True
            and row["product_store_validation_and_lease_ids_only"] is True
            and row["test_state_reset_or_cleanup_performed"] is False, "continuation-third-no-work-observation")
    require(ledger.canonical(row["counts"]) == ledger.canonical(counts), "continuation-same-empty-catalogues")
    native = engine_policy._keys(value["native_third"], {"origin", "actor", "jobs"})
    require(ledger.canonical(native["origin"]) == ledger.canonical(continuation_third_origin())
            and native["actor"] == {"login": "litroc", "id": 76040632, "type": "User"}
            and type(native["jobs"]) is list and len(native["jobs"]) == 24, "continuation-qualified-native-third")
    ids = set()
    expected = {job["job_id"]: job for job in continuation_third_origin()["jobs"]}
    for job in native["jobs"]:
        engine_policy._keys(job, {"id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion"})
        require(type(job["id"]) is int and job["id"] > 0 and job["id"] not in ids
                and type(job["run_id"]) is int and job["run_id"] == THIRD_RUN
                and type(job["run_attempt"]) is int and job["run_attempt"] == 1 and job["head_sha"] == THIRD_MAIN
                and job["status"] == "completed" and type(job["name"]) is str and type(job["conclusion"]) is str,
                "continuation-qualified-third-jobs")
        if job["id"] in expected:
            require(job["name"] == expected[job["id"]]["name"] and job["conclusion"] == "failure",
                    "continuation-qualified-third-physical-job")
        ids.add(job["id"])
    require(ids >= expected.keys(), "continuation-third-jobs-missing")
    return counts


def three_history_continuation_qualification(previous_qualification, run, inventory, checks, commit,
                                           no_work_raw, third_public_clients):
    """Pure fixed-three assembly; Root sealing and live native proofs remain mandatory."""
    require(type(no_work_raw) is bytes and len(no_work_raw) <= 12288, "continuation-third-no-work-bound")
    value = {"schema": 3, "purpose": "g06-three-history-runtime-failure-no-work",
        "previous_qualification": previous_qualification, "third": continuation_third_origin(),
        "native_third": third_native_projection(run, inventory, checks, commit),
        "no_work_receipt_b64": base64.b64encode(no_work_raw).decode("ascii"),
        "third_public_clients": third_public_clients}
    validate_continuation_qualification(value)
    return value

# One finite successor of the fourth failed native attempt; never a rerun grant.
FOURTH_MAIN = "f138a227d9eee41ea698b1a6f3b9a05f7ae3e18d"
FOURTH_RUN = 43375902417
FOURTH_REUSABLE = THREE_HISTORY_REUSABLE
FOURTH_WORKFLOW = THREE_HISTORY_WORKFLOW
FOURTH_CLIENTS = {
    "incus_job_client.py": "01d70ce938ede0e6a7f5cbb094650c9d6560b350bab37a4a3e9d261322ccfb9e",
    "incus_runtime_client.py": "260a190c57ca146ab335ec93aa4e29dd3563003daa85e6b0773a063ed2013346",
}
THREE_HISTORY_QUALIFICATION = "48d37b9551f8531c91605c151c1597808e7156a242db52f32f4913a909d49e6c"
FOURTH_NO_WORK = "57b2628ef03e87777b93bc66a1874b2c8d868de61d5b7058eea7332a0806b2eb"
FOURTH_RAW_SDK_RECEIPT = "e224135c9699b0bdb6a04cdeb0bcb6a6b6bd6e93d7300c6e3b2703f2139f3086"
FOUR_HISTORY_WORKFLOW = "c11d85264a1e492e1a16b76f78f54309584f649cdfdf64f6a335b38b80966e73"
FOUR_HISTORY_REUSABLE = "a94f4234ee6d14308e341d1c9d0d9ce9d2277e3a"


def continuation_fourth_origin():
    """Fixed fourth failed native run, preserving each of the three earlier histories."""
    prefix = "Heavy matrix / central protected validation / "
    return {"repository": "ltn-it/ansible-collection-supplementary", "repository_id": 1103407173,
        "workflow_id": 214182490, "workflow_path": ".github/workflows/collection-ci.yml",
        "source_sha": FOURTH_MAIN, "run_id": FOURTH_RUN, "run_attempt": 1,
        "first_parent": THIRD_MAIN, "source_workflow_sha256": FOURTH_WORKFLOW,
        "reusable_sha": FOURTH_REUSABLE, "jobs": [
            {"job_id": 131724534486, "check_run_id": 131724534486,
             "name": prefix + "heavy / keycloak-heavy / ubuntu-24.04",
             "started_at": "2026-11-13T11:41:29Z", "completed_at": "2026-11-13T11:42:32Z", "conclusion": "failure"},
            {"job_id": 131864664599, "check_run_id": 131864664599,
             "name": prefix + "Final quality / heavy / keycloak-heavy / ubuntu-24.04",
             "started_at": "2026-11-13T11:42:36Z", "completed_at": "2026-11-13T11:43:16Z", "conclusion": "failure"}]}


def fourth_native_projection(run, inventory, checks, commit):
    """Validate fourth terminal provider data, retaining complete native job inventory."""
    origin = continuation_fourth_origin()
    require(type(run) is dict and all(run.get(k) == v and type(run.get(k)) is type(v) for k, v in {
        "id": FOURTH_RUN, "run_attempt": 1, "head_sha": FOURTH_MAIN, "event": "push", "head_branch": "main",
        "workflow_id": 214182490, "status": "completed", "conclusion": "failure"}.items()), "continuation-fourth-run")
    for field in ("repository", "head_repository"):
        require(type(run.get(field)) is dict and run[field].get("id") == 1103407173, "continuation-fourth-repository")
    actor = {"login": "litroc", "id": 76040632, "type": "User"}
    require(all(type(run.get(field)) is dict and all(run[field].get(k) == v for k, v in actor.items())
                for field in ("actor", "triggering_actor")), "continuation-fourth-actor")
    refs = run.get("referenced_workflows")
    expected_ref = "ltn-it/modulix-validation/.github/workflows/collection-quality-profile-isolated.yml@" + FOURTH_REUSABLE
    require(type(refs) is list and any(type(item) is dict and item.get("path") == expected_ref
            and item.get("sha") == FOURTH_REUSABLE for item in refs), "continuation-fourth-reusable")
    require(type(commit) is dict and commit.get("sha") == FOURTH_MAIN, "continuation-fourth-commit")
    parents = commit.get("parents")
    require(type(parents) is list and 1 <= len(parents) <= 2
            and all(type(p) is dict and type(p.get("sha")) is str
                    and re.fullmatch("[0-9a-f]{40}", p["sha"]) for p in parents)
            and parents[0]["sha"] == THIRD_MAIN
            and len({p["sha"] for p in parents}) == len(parents)
            and FOURTH_MAIN not in {p["sha"] for p in parents}, "continuation-fourth-parent")
    require(type(inventory) is dict and type(inventory.get("total_count")) is int
            and inventory["total_count"] == 24 and type(inventory.get("jobs")) is list
            and len(inventory["jobs"]) == 24, "continuation-fourth-complete-inventory")
    rows, ids = [], set()
    for job in inventory["jobs"]:
        require(type(job) is dict and type(job.get("id")) is int and job["id"] > 0 and job["id"] not in ids
                and job.get("run_id") == FOURTH_RUN and type(job.get("run_attempt")) is int
                and job["run_attempt"] == 1 and job.get("head_sha") == FOURTH_MAIN
                and job.get("status") == "completed" and type(job.get("conclusion")) is str
                and type(job.get("name")) is str, "continuation-fourth-job-inventory")
        ids.add(job["id"])
        rows.append({k: job[k] for k in ("id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion")})
    require(type(checks) is list and len(checks) == 2, "continuation-fourth-checks")
    for expected, check in zip(origin["jobs"], checks):
        job = next((j for j in inventory["jobs"] if j["id"] == expected["job_id"]), None)
        require(job is not None and all(job.get(k) == expected[k] for k in ("name", "started_at", "completed_at", "conclusion"))
                and job.get("runner_id") == 78 and job.get("runner_group_id") == 8
                and job.get("check_run_url") == "https://api.github.com/repos/" + origin["repository"]
                    + "/check-runs/" + str(expected["check_run_id"]), "continuation-fourth-terminal-job")
        require(type(check) is dict and check.get("id") == expected["check_run_id"]
                and check.get("name") == expected["name"] and check.get("head_sha") == FOURTH_MAIN
                and check.get("status") == "completed" and check.get("conclusion") == "failure"
                and check.get("started_at") == expected["started_at"] and check.get("completed_at") == expected["completed_at"]
                and type(check.get("app")) is dict and check["app"].get("id") == 15368
                and check["app"].get("slug") == "github-actions", "continuation-fourth-terminal-check")
    return {"origin": origin, "actor": actor, "jobs": sorted(rows, key=lambda row: row["id"])}



def _validate_four_history_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "origin", "prior", "third", "fourth", "qualification", "successor"})
    require(value["reason"] == "fourth-runtime-failed-no-work-observed"
            and ledger.canonical(value["origin"]) == ledger.canonical(continuation_origin())
            and ledger.canonical(value["prior"]) == ledger.canonical(continuation_prior_origin())
            and ledger.canonical(value["third"]) == ledger.canonical(continuation_third_origin())
            and ledger.canonical(value["fourth"]) == ledger.canonical(continuation_fourth_origin()),
            "continuation-four-history-origin")
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"]); engine_policy._hash(ref["sha256"])
    row = engine_policy._keys(value["successor"], {"source_sha", "run_id", "run_attempt", "first_parent",
                                                 "source_workflow_sha256", "reusable_sha"})
    cell_contract._commit(row["source_sha"])
    engine_policy._integer(row["run_id"], 1, 2**63 - 1)
    require(row["source_sha"] not in {INITIAL_MAIN, ORIGIN_MAIN, PRIOR_MAIN, THIRD_MAIN, FOURTH_MAIN}
            and row["run_id"] not in {ORIGIN_RUN, PRIOR_RUN, THIRD_RUN, FOURTH_RUN}
            and type(row["run_attempt"]) is int and row["run_attempt"] == 1
            and row["first_parent"] == FOURTH_MAIN, "continuation-four-history-successor")
    require(row["source_workflow_sha256"] == workflow_sha256 == FOUR_HISTORY_WORKFLOW
            and row["reusable_sha"] == reusable_sha == FOUR_HISTORY_REUSABLE,
            "continuation-four-history-contract")
    return value


def _validate_four_history_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "previous_qualification", "fourth", "native_fourth",
                               "no_work_receipt_b64", "fourth_public_clients"})
    require(value["purpose"] == "g06-four-history-runtime-failure-no-work"
            and ledger.canonical(value["fourth"]) == ledger.canonical(continuation_fourth_origin())
            and value["fourth_public_clients"] == FOURTH_CLIENTS, "continuation-four-history-qualification")
    previous = value["previous_qualification"]
    require(type(previous) is dict and type(previous.get("schema")) is int and previous["schema"] == 3
            and ledger.digest(previous) == THREE_HISTORY_QUALIFICATION, "continuation-three-history-seal")
    counts = validate_continuation_qualification(previous)
    encoded = value["no_work_receipt_b64"]
    require(type(encoded) is str and len(encoded) <= 16384, "continuation-fourth-no-work-bound")
    raw = base64.b64decode(encoded, validate=True)
    require(type(FOURTH_NO_WORK) is str and hashlib.sha256(raw).hexdigest() == FOURTH_NO_WORK,
            "continuation-fourth-no-work-seal")
    observed = engine_policy._keys(identity.decode_json(raw), {"rc", "observed", "stderr_bytes"})
    require(type(observed["rc"]) is int and observed["rc"] == 0
            and type(observed["stderr_bytes"]) is int and observed["stderr_bytes"] == 0,
            "continuation-fourth-native-no-work")
    row = engine_policy._keys(observed["observed"], {"schema", "state", "at", "boot_id", "machine_id",
        "bootstrap_sha256", "current_core_sha256", "counts", "nonce_history_absence_claimed",
        "operator_raw_ledger_or_signing_key_read_export_or_hash", "fourth_attempt", "fourth_head",
        "fourth_public_clients", "fourth_run", "probe_sent_no_challenge_or_job_request",
        "product_store_validation_and_lease_ids_only", "test_state_reset_or_cleanup_performed", "raw_sdk_receipt_sha256"})
    require(type(row["schema"]) is int and row["schema"] == 1
            and row["state"] == "ACTUAL_FOURTH_F138_PRODUCT_STORE_AND_CATALOGUES_EMPTY_NO_LEASE"
            and type(row["at"]) in (int, float) and 1794537761 <= row["at"] < 2**63
            and type(row["fourth_run"]) is int and row["fourth_run"] == FOURTH_RUN
            and type(row["fourth_attempt"]) is int and row["fourth_attempt"] == 1
            and row["fourth_head"] == FOURTH_MAIN and row["fourth_public_clients"] == FOURTH_CLIENTS
            and row["nonce_history_absence_claimed"] is False
            and row["operator_raw_ledger_or_signing_key_read_export_or_hash"] is False
            and row["probe_sent_no_challenge_or_job_request"] is True
            and row["product_store_validation_and_lease_ids_only"] is True
            and row["test_state_reset_or_cleanup_performed"] is False
            and row["raw_sdk_receipt_sha256"] == FOURTH_RAW_SDK_RECEIPT, "continuation-fourth-no-work-observation")
    require(ledger.canonical(row["counts"]) == ledger.canonical(counts), "continuation-same-empty-catalogues")
    native = engine_policy._keys(value["native_fourth"], {"origin", "actor", "jobs"})
    require(ledger.canonical(native["origin"]) == ledger.canonical(continuation_fourth_origin())
            and native["actor"] == {"login": "litroc", "id": 76040632, "type": "User"}
            and type(native["jobs"]) is list and len(native["jobs"]) == 24, "continuation-qualified-native-fourth")
    ids = set()
    expected = {job["job_id"]: job for job in continuation_fourth_origin()["jobs"]}
    for job in native["jobs"]:
        engine_policy._keys(job, {"id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion"})
        require(type(job["id"]) is int and job["id"] > 0 and job["id"] not in ids
                and type(job["run_id"]) is int and job["run_id"] == FOURTH_RUN
                and type(job["run_attempt"]) is int and job["run_attempt"] == 1 and job["head_sha"] == FOURTH_MAIN
                and job["status"] == "completed" and type(job["name"]) is str and type(job["conclusion"]) is str,
                "continuation-qualified-fourth-jobs")
        if job["id"] in expected:
            require(job["name"] == expected[job["id"]]["name"] and job["conclusion"] == "failure",
                    "continuation-qualified-fourth-physical-job")
        ids.add(job["id"])
    require(ids >= expected.keys(), "continuation-fourth-jobs-missing")
    return counts


def four_history_continuation_qualification(previous_qualification, run, inventory, checks, commit,
                                           no_work_raw, fourth_public_clients):
    """Pure fixed-four assembly; Root sealing and live native proofs remain mandatory."""
    require(type(no_work_raw) is bytes and len(no_work_raw) <= 12288, "continuation-fourth-no-work-bound")
    value = {"schema": 4, "purpose": "g06-four-history-runtime-failure-no-work",
        "previous_qualification": previous_qualification, "fourth": continuation_fourth_origin(),
        "native_fourth": fourth_native_projection(run, inventory, checks, commit),
        "no_work_receipt_b64": base64.b64encode(no_work_raw).decode("ascii"),
        "fourth_public_clients": fourth_public_clients}
    validate_continuation_qualification(value)
    return value


def validate(value, native, who):
    require(type(native) in (identity.Policy, identity.FixedRunner01Policy), "operating-native-policy")
    native.validate()
    fixed = type(native) is identity.FixedRunner01Policy
    require(native.repository == "ltn-it/ansible-collection-supplementary"
            and native.repository_id == 1103407173 and native.reusable_repository == "ltn-it/modulix-validation"
            and (fixed or (native.workflow_id == 214182490
                           and native.workflow_path == ".github/workflows/collection-ci.yml")),
            "operating-source-domain")
    engine_policy._keys(value, {"schema", "kind", "candidate", "controller", "operating", "github", "engine", "incus"})
    require(type(value["schema"]) is int and value["schema"] == 1 and value["kind"] == "operating",
            "operating-cell-schema")
    operating = engine_policy._keys(value["operating"], {"case", "target", "image"})
    case = operating["case"]
    selector(case)
    require(operating["target"] == TARGET and operating["image"] == IMAGE, "operating-platform")
    require(type(who) is dict and type(who.get("run_id")) is int and 0 < who["run_id"] < 2**63,
            "operating-run")
    if fixed:
        require(who["run_id"] == native.fixed_runner01_run_id, "operating-fixed-run-binding")
    expected = native.required_native_job_name
    suffix = "Operating custody / " + case
    require(type(expected) is str and (expected == suffix or expected.endswith(" / " + suffix)),
            "operating-native-job")
    candidate = engine_policy._keys(value["candidate"], {"repository", "source_sha", "artifact", "archive_sha256"})
    require(candidate["repository"] == native.repository and candidate["source_sha"] == native.caller_sha
            and candidate["artifact"] == "collection-candidate-" + native.caller_sha, "operating-candidate-binding")
    engine_policy._hash(candidate["archive_sha256"])
    controller = engine_policy._keys(value["controller"], {"repository", "source_sha", "archive_sha256", "files"})
    require(controller["repository"] == native.reusable_repository, "operating-controller-binding")
    # Root's action/controller commit and reusable workflow commit remain
    # independent bindings, as in the ordinary cell contract.
    cell_contract._commit(controller["source_sha"])
    engine_policy._hash(controller["archive_sha256"])
    require(type(controller["files"]) is dict and 0 < len(controller["files"]) <= 16
            and all(type(name) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", name)
                    for name in controller["files"]), "operating-controller-files")
    for digest in controller["files"].values():
        engine_policy._hash(digest)
    github = engine_policy._keys(value["github"], {"job", "workflow"})
    cell_contract._text(github["job"], 128)
    cell_contract._text(github["workflow"])
    require(type(value["engine"]) is dict and value["engine"] and type(value["incus"]) is dict and value["incus"],
            "operating-template")
    limits = engine_policy._keys(value["incus"].get("project_limits"),
        {"cpu", "memory_bytes", "disk_bytes", "instances", "virtual_machines", "containers"})
    required = {"cpu": CPU, "memory_bytes": MEMORY, "disk_bytes": PROJECT_RESERVATION,
                "instances": 1, "virtual_machines": 1, "containers": 0}
    require(all(type(limits[key]) is int and limits[key] == expected for key, expected in required.items()),
            "operating-project-reservation")
    instance = instance_name(case, who["run_id"])
    spec = {"schema": 1, "kind": "operating", "case": case, "image": IMAGE, "instance_name": instance,
            "cpu": CPU, "memory_bytes": MEMORY, "root_disk_bytes": ROOT_DISK,
            "state_disk_bytes": STATE_DISK, "total_disk_bytes": TOTAL_DISK,
            "image_reservation_bytes": IMAGE_RESERVATION, "project_reservation_bytes": PROJECT_RESERVATION}
    return OperatingCell(case, TARGET, IMAGE, instance, ledger.canonical(spec))


def environment(value, native, who):
    selected = validate(value, native, who)
    env = {"GITHUB_REPOSITORY": native.repository, "GITHUB_REPOSITORY_ID": str(native.repository_id),
           "GITHUB_RUN_ID": str(who["run_id"]), "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": native.caller_sha,
           "GITHUB_JOB": value["github"]["job"], "GITHUB_WORKFLOW": value["github"]["workflow"],
           "QUALITY_INPUT_PROFILE": "operating", "QUALITY_INPUT_SCENARIO": "g06-operating-" + selected.case,
           "QUALITY_INPUT_TARGET": TARGET, "QUALITY_INPUT_TARGET_DISPOSITION": "operating", "QUALITY_INPUT_ROLES": "",
           "QUALITY_INPUT_IMAGE": IMAGE, "QUALITY_INPUT_INSTANCE_TYPE": "vm",
           "QUALITY_INPUT_CANDIDATE_ARTIFACT": value["candidate"]["artifact"], "QUALITY_INPUT_SOURCE_SHA": native.caller_sha,
           "QUALITY_INPUT_JUNIT_REQUIRED": "false", "QUALITY_INPUT_ALLURE_REQUIRED": "false",
           "QUALITY_INPUT_CPU_LIMIT": "1", "QUALITY_INPUT_MEMORY_LIMIT": "2GiB", "QUALITY_INPUT_DISK_LIMIT": "6GiB",
           "QUALITY_OPERATING_CASE": selected.case, "QUALITY_OPERATING_SPEC": selected.spec_bytes.decode("ascii")}
    require(set(env) == ENV_KEYS, "operating-environment-keys")
    return env


# This fifth attempt DID create resources. Never reuse a no-work receipt or
# relabel its failed aggregate/Heavy/Tiny/fault graph as successful.
FIFTH_MAIN = "8926e7f535f158d4af89e4ac68149ff0b8ab740d"
FIFTH_RUN = 43616421593
FIFTH_LEASE = "fe9b6ca3b92fea0f01e0cf39b64b8844"
FIFTH_CELL = "ac1605abfe8d8f161725230142e62eded83f744f4fbbaae82669a9b95bc2424b"
FIFTH_POLICY = "4cc42e8494f27cc758bf859482678e68acc1a7dcfb734a1c5ea79caa24d01d1b"
FIFTH_TERMINAL = 1794675614
FIFTH_RETAIN_UNTIL = 1794690014
FIFTH_GRAPH = "9c80a2ae3c4e5f30d0b43b5a351c6a11acf9519357e83783a7e8a0f381e7ba2d"
FIFTH_CHECKS = (132512594125, 132512850572, 132519235539)
FIFTH_JOB = 132512850572
FIFTH_CHECK = 132512850572
FIFTH_RUNNER = 78
FIFTH_UID = 995



def fifth_native_projection(run, inventory, checks):
    require(type(run) is dict and type(inventory) is dict and type(inventory.get("total_count")) is int
            and inventory["total_count"] == 24 and type(inventory.get("jobs")) is list
            and len(inventory["jobs"]) == 24, "continuation-fifth-complete-inventory")
    repo = run.get("repository", {})
    require(repo.get("id") == 1103407173 and repo.get("full_name") == "ltn-it/ansible-collection-supplementary"
            and repo.get("private") is False and repo.get("owner", {}).get("id") == 54334171,
            "continuation-fifth-native-repository")
    refs = run.get("referenced_workflows")
    require(type(refs) is list and sum(type(v) is dict and v.get("sha") == FOUR_HISTORY_REUSABLE
            and v.get("path") == "ltn-it/modulix-validation/.github/workflows/collection-quality-profile-isolated.yml@" + FOUR_HISTORY_REUSABLE
            for v in refs) == 1, "continuation-fifth-native-controller")
    fields = ("id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion", "runner_id",
              "runner_group_id", "started_at", "completed_at", "check_run_url")
    rows = [{k: row.get(k) for k in fields} for row in inventory["jobs"]]
    require(all(type(row["id"]) is int and row["id"] > 0 for row in rows)
            and len({row["id"] for row in rows}) == 24, "continuation-fifth-native-ids")
    actor = {"login": "litroc", "id": 76040632, "type": "User"}
    require(all(type(run.get(field)) is dict and all(type(run[field].get(k)) is type(v)
                and run[field][k] == v for k, v in actor.items())
                for field in ("actor", "triggering_actor")), "continuation-fifth-actor")
    graph = {"run": {**{k: run.get(k) for k in ("id", "run_attempt", "head_sha", "event", "head_branch",
             "workflow_id", "path", "status", "conclusion")},
             **{field: {k: run[field][k] for k in actor} for field in ("actor", "triggering_actor")}},
             "jobs": sorted(rows, key=lambda row: row["id"])}
    require(ledger.digest(graph) == FIFTH_GRAPH, "continuation-fifth-original-failed-graph")
    require(type(checks) is list and len(checks) == len(FIFTH_CHECKS), "continuation-fifth-native-checks")
    for identifier, check in zip(FIFTH_CHECKS, checks):
        job = next(row for row in rows if row["id"] == identifier)
        require(type(check) is dict and check.get("id") == identifier and check.get("head_sha") == FIFTH_MAIN
                and all(check.get(k) == job[k] for k in ("name", "status", "conclusion", "started_at", "completed_at"))
                and check.get("app", {}).get("id") == 15368 and check.get("app", {}).get("slug") == "github-actions",
                "continuation-fifth-native-check")
    return graph


def _validate_partial_preparation_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    require(value["schema"] == 5 and value["reason"] == "original-partial-preparation-failed-retired",
            "continuation-fifth-purpose")
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"]); engine_policy._hash(ref["sha256"])
    row = engine_policy._keys(value["successor"], {"source_sha", "run_id", "run_attempt", "first_parent",
                                                  "source_workflow_sha256", "reusable_sha"})
    cell_contract._commit(row["source_sha"])
    engine_policy._integer(row["run_id"], 1, 2**63 - 1)
    require(row["source_sha"] not in {INITIAL_MAIN, ORIGIN_MAIN, PRIOR_MAIN, THIRD_MAIN, FOURTH_MAIN, FIFTH_MAIN}
            and row["run_id"] not in {ORIGIN_RUN, PRIOR_RUN, THIRD_RUN, FOURTH_RUN, FIFTH_RUN}
            and type(row["run_attempt"]) is int and row["run_attempt"] == 1 and row["first_parent"] == FIFTH_MAIN
            and row["source_workflow_sha256"] == workflow_sha256
            and row["reusable_sha"] == reusable_sha
            and (workflow_sha256, reusable_sha) in {
                (FOUR_HISTORY_WORKFLOW, FOUR_HISTORY_REUSABLE),
                ("64e3d2ca0bd5e442233ec53b00d6f76fb7ba40064abea36237edeb783089b4ba",
                 "a94199c94fd00226e194613d0fb9d52705baa808"),
            }, "continuation-fifth-successor")
    return value


def _validate_partial_retirement(value):
    engine_policy._keys(value, {"schema", "kind", "lease_id", "record_sha256", "closed_at", "retain_until",
                               "native_absence_sha256", "catalogues", "original_configuration"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["kind"] == "original-fifth-partial-preparation-verified-closed"
            and value["lease_id"] == FIFTH_LEASE and type(value["closed_at"]) is int
            and value["closed_at"] >= value["retain_until"] == FIFTH_RETAIN_UNTIL,
            "continuation-fifth-retirement-not-closed")
    for field in ("record_sha256", "native_absence_sha256"):
        engine_policy._hash(value[field])
    original = engine_policy._keys(value["original_configuration"], {"directory", "manifest_sha256"})
    engine_policy._path(original["directory"])
    engine_policy._hash(original["manifest_sha256"])

    catalogues = engine_policy._keys(value["catalogues"], {"native_intake_catalogue", "native_run_configuration_catalogue"})
    for entries in catalogues.values():
        require(type(entries) is dict and 0 < len(entries) <= 256, "continuation-fifth-retired-catalogue")
        for name, digest in entries.items():
            require(type(name) is str and re.fullmatch("[0-9a-f]{64}", name), "continuation-fifth-retired-entry")
            engine_policy._hash(digest)
    return value


def _validate_partial_preparation_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "previous_qualification", "native_fifth", "retirement"})
    require(type(value["schema"]) is int and value["schema"] == 5
            and value["purpose"] == "g06-fifth-failed-partial-preparation-with-effects",
            "continuation-fifth-qualification")
    previous = value["previous_qualification"]
    require(type(previous) is dict and type(previous.get("schema")) is int and previous["schema"] == 4,
            "continuation-fifth-preserved-four-history")
    counts = _validate_four_history_qualification(previous)
    require(ledger.digest(value["native_fifth"]) == FIFTH_GRAPH, "continuation-fifth-preserved-native-graph")
    _validate_partial_retirement(value["retirement"])
    return counts


def partial_preparation_continuation_qualification(previous, run, inventory, checks, retirement):
    """Root-sealed assembly only; real closed-store/native absence is re-proved at entry."""
    value = {"schema": 5, "purpose": "g06-fifth-failed-partial-preparation-with-effects",
             "previous_qualification": previous, "native_fifth": fifth_native_projection(run, inventory, checks),
             "retirement": retirement}
    validate_continuation_qualification(value)
    return value


# The original sixth push published a context but never journaled a fence/start.
# Preserve its failed native graph and actual closure; no replay or new budget.
SIXTH_MAIN = "086d039c8c58bc91edfeacadf508c207a03a58b5"
SIXTH_RUN = 43778415146
SIXTH_LEASE = "6853b45b11a3bfcc84370c57788258ba"
SIXTH_CELL = "5cba179a81a5d9a8d1aa3004e75a5f8c4dda68e19c05ca9541b7a7db02e8d631"
SIXTH_POLICY = "4cc42e8494f27cc758bf859482678e68acc1a7dcfb734a1c5ea79caa24d01d1b"
SIXTH_TERMINAL = 1794808083
SIXTH_RETAIN_UNTIL = 1794822483
SIXTH_GRAPH = "4a54b41ae5e95acf7703af177e9fa82f7bb29e66df24bb344b8b18601a59b53b"
SIXTH_CHECKS = (133010603431, 133010877404, 133117295957)
SIXTH_JOB = 133010877404
SIXTH_CHECK = 133010877404
SIXTH_RUNNER = 78
SIXTH_UID = 995
SIXTH_WORKFLOW = "64e3d2ca0bd5e442233ec53b00d6f76fb7ba40064abea36237edeb783089b4ba"
SIXTH_REUSABLE = "a94199c94fd00226e194613d0fb9d52705baa808"
SIXTH_PREVIOUS_QUALIFICATION = "3fcc132ce7c8b0e0530df1fc412f861dc2a9a34c5311813cb0fccaaccef5410b"
# Required late binding from the actual newly published callee and caller bytes.
# Neither pending value is a historical identity or an authorization fallback.
SIXTH_SUCCESSOR_WORKFLOW = '90e1bb3b99809605a3bce7258f81d6bf2922315250154ebea0ab4a7c46ab9865'
SIXTH_SUCCESSOR_REUSABLE = 'cb317a6d3b3e7b1b0549c3c62bb581e14de778c3'


def sixth_native_projection(run, inventory, checks):
    require(type(run) is dict and type(inventory) is dict and type(inventory.get("total_count")) is int
            and inventory["total_count"] == 24 and type(inventory.get("jobs")) is list
            and len(inventory["jobs"]) == 24, "continuation-sixth-complete-inventory")
    repo = run.get("repository", {})
    require(repo.get("id") == 1103407173 and repo.get("full_name") == "ltn-it/ansible-collection-supplementary"
            and repo.get("private") is False and repo.get("owner", {}).get("id") == 54334171,
            "continuation-sixth-native-repository")
    refs = run.get("referenced_workflows")
    require(type(refs) is list and sum(type(v) is dict and v.get("sha") == SIXTH_REUSABLE
            and v.get("path") == "ltn-it/modulix-validation/.github/workflows/collection-quality-profile-isolated.yml@" + SIXTH_REUSABLE
            for v in refs) == 1, "continuation-sixth-native-controller")
    fields = ("id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion", "runner_id",
              "runner_group_id", "started_at", "completed_at", "check_run_url")
    rows = [{k: row.get(k) for k in fields} for row in inventory["jobs"]]
    require(all(type(row["id"]) is int and row["id"] > 0 for row in rows)
            and len({row["id"] for row in rows}) == 24, "continuation-sixth-native-ids")
    actor = {"login": "litroc", "id": 76040632, "type": "User"}
    require(all(type(run.get(field)) is dict and all(type(run[field].get(k)) is type(v)
                and run[field][k] == v for k, v in actor.items())
                for field in ("actor", "triggering_actor")), "continuation-sixth-actor")
    graph = {"run": {**{k: run.get(k) for k in ("id", "run_attempt", "head_sha", "event", "head_branch",
             "workflow_id", "path", "status", "conclusion")},
             **{field: {k: run[field][k] for k in actor} for field in ("actor", "triggering_actor")}},
             "jobs": sorted(rows, key=lambda row: row["id"])}
    require(ledger.digest(graph) == SIXTH_GRAPH, "continuation-sixth-original-failed-graph")
    require(type(checks) is list and len(checks) == len(SIXTH_CHECKS), "continuation-sixth-native-checks")
    for identifier, check in zip(SIXTH_CHECKS, checks):
        job = next(row for row in rows if row["id"] == identifier)
        require(type(check) is dict and check.get("id") == identifier and check.get("head_sha") == SIXTH_MAIN
                and all(check.get(k) == job[k] for k in ("name", "status", "conclusion", "started_at", "completed_at"))
                and check.get("app", {}).get("id") == 15368 and check.get("app", {}).get("slug") == "github-actions",
                "continuation-sixth-native-check")
    return graph


def _validate_sixth_retirement(value):
    engine_policy._keys(value, {"schema", "kind", "lease_id", "record_sha256", "closed_at", "retain_until",
                               "native_absence_sha256", "catalogues", "original_configuration"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["kind"] == "original-sixth-post-context-pre-fence-verified-closed"
            and value["lease_id"] == SIXTH_LEASE and type(value["closed_at"]) is int
            and type(value["retain_until"]) is int
            and value["closed_at"] >= value["retain_until"] == SIXTH_RETAIN_UNTIL,
            "continuation-sixth-retirement-not-closed")
    for field in ("record_sha256", "native_absence_sha256"):
        engine_policy._hash(value[field])
    original = engine_policy._keys(value["original_configuration"], {"directory", "manifest_sha256"})
    engine_policy._path(original["directory"])
    engine_policy._hash(original["manifest_sha256"])

    catalogues = engine_policy._keys(value["catalogues"], {"native_intake_catalogue", "native_run_configuration_catalogue"})
    for entries in catalogues.values():
        require(type(entries) is dict and 0 < len(entries) <= 256, "continuation-sixth-retired-catalogue")
        for name, digest in entries.items():
            require(type(name) is str and re.fullmatch("[0-9a-f]{64}", name), "continuation-sixth-retired-entry")
            engine_policy._hash(digest)
    return value


def _validate_sixth_preparation_descriptor(value, workflow_sha256, reusable_sha):
    require(type(SIXTH_SUCCESSOR_WORKFLOW) is str
            and re.fullmatch("[0-9a-f]{64}", SIXTH_SUCCESSOR_WORKFLOW)
            and SIXTH_SUCCESSOR_WORKFLOW not in {SIXTH_WORKFLOW, "0" * 64}
            and type(SIXTH_SUCCESSOR_REUSABLE) is str
            and re.fullmatch("[0-9a-f]{40}", SIXTH_SUCCESSOR_REUSABLE)
            and SIXTH_SUCCESSOR_REUSABLE not in {SIXTH_REUSABLE, "0" * 40},
            "continuation-sixth-successor-pins-unbound")
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    require(type(value["schema"]) is int and value["schema"] == 6
            and value["reason"] == "original-post-context-pre-fence-failed-retired", "continuation-sixth-purpose")
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"]); engine_policy._hash(ref["sha256"])
    row = engine_policy._keys(value["successor"], {"source_sha", "run_id", "run_attempt", "first_parent",
                                                  "source_workflow_sha256", "reusable_sha"})
    cell_contract._commit(row["source_sha"])
    engine_policy._integer(row["run_id"], 1, 2**63 - 1)
    require(row["source_sha"] not in {INITIAL_MAIN, ORIGIN_MAIN, PRIOR_MAIN, THIRD_MAIN, FOURTH_MAIN, FIFTH_MAIN, SIXTH_MAIN}
            and row["run_id"] not in {ORIGIN_RUN, PRIOR_RUN, THIRD_RUN, FOURTH_RUN, FIFTH_RUN, SIXTH_RUN}
            and type(row["run_attempt"]) is int and row["run_attempt"] == 1 and row["first_parent"] == SIXTH_MAIN
            and row["source_workflow_sha256"] == workflow_sha256 == SIXTH_SUCCESSOR_WORKFLOW
            and row["reusable_sha"] == reusable_sha == SIXTH_SUCCESSOR_REUSABLE, "continuation-sixth-successor")
    return value


def _validate_sixth_preparation_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "previous_qualification", "native_sixth", "retirement"})
    require(type(value["schema"]) is int and value["schema"] == 6
            and value["purpose"] == "g06-sixth-failed-post-context-pre-fence-with-effects", "continuation-sixth-qualification")
    previous = value["previous_qualification"]
    require(type(previous) is dict and type(previous.get("schema")) is int and previous["schema"] == 5
            and ledger.digest(previous) == SIXTH_PREVIOUS_QUALIFICATION, "continuation-sixth-preserved-five-history")
    counts = _validate_partial_preparation_qualification(previous)
    require(ledger.digest(value["native_sixth"]) == SIXTH_GRAPH, "continuation-sixth-preserved-native-graph")
    _validate_sixth_retirement(value["retirement"])
    return counts


def sixth_preparation_continuation_qualification(previous, run, inventory, checks, retirement):
    """Root-only assembly; genuine closed original and native absence re-proved at entry."""
    value = {"schema": 6, "purpose": "g06-sixth-failed-post-context-pre-fence-with-effects",
             "previous_qualification": previous, "native_sixth": sixth_native_projection(run, inventory, checks),
             "retirement": retirement}
    validate_continuation_qualification(value)
    return value


# Original seventh run failed after immutable intake/config staging, before any
# lease. Its staged entries remain history; no same-run retry or adoption exists.
SEVENTH_MAIN = "cfd2e8ca4cbcf58a1a22cf37f2a8336bba19cb85"
SEVENTH_RUN = 43947870949
SEVENTH_JOB = 133584862472
SEVENTH_CHECKS = (133584862472, 133689573836, 133690106874)
SEVENTH_REUSABLE = "cb317a6d3b3e7b1b0549c3c62bb581e14de778c3"
SEVENTH_WORKFLOW = "90e1bb3b99809605a3bce7258f81d6bf2922315250154ebea0ab4a7c46ab9865"
SEVENTH_GRAPH = "77922e610222336f0a141a42396fb3fe8279f185677c00fb8256002b04f7bed2"
SEVENTH_PREVIOUS_QUALIFICATION = "ac77310e5f9689c6bc9f4ef9e665b82e1c6718f2e99509d8e1293488ee381108"
SEVENTH_CONFIGURATION = "f2bf2233351f72c25649a6205aa990526d80fd6c44b7deedd24dfb2c3be69012"
SEVENTH_INTAKE = "ecab33dec453b2d3d4b3ecb9e14295567e60612918216dc8dc2fd457758b14a2"
SEVENTH_CONFIG_INTENT = "597492b48ec2d29dd7efa8bad8fa47d3142f1f640cfa68015032e4cdfb1c5bf3"
SEVENTH_INTAKE_RECEIPT = "8cb863ba820105855901f1ad0c93884ad22c7799bcb89d892c39b4cadabeecf5"
SEVENTH_BOOTSTRAP = "f261a7d92eb0d3b393bc704a74689870020c3ce3c4d755d65379fa5a3606eaf9"
# Genuine future published caller/callee bytes are mandatory; unbound denies.
SEVENTH_BANK_IDENTITY = (64517, 1313166)
SEVENTH_CONFIGURATION_IDENTITY = (64517, 1313199)
SEVENTH_INTAKE_IDENTITY = (64517, 1313170)
SEVENTH_CONFIGURATION_INVENTORY = "4c512c7bc6342c378a6eb4e406c2c3c4535b7644937b0a74aa505de7126e604b"
SEVENTH_INTAKE_INVENTORY = "58b55ca43a4aaa5e4195ef59b85dd010551c457cc76a6653428b1129f46a4750"
SEVENTH_SUCCESSOR_WORKFLOW = "9df6727c7c63b996389d138f4478611404d938664e231fe3fd8b26324b4b1cdc"
SEVENTH_SUCCESSOR_REUSABLE = "1be871ceb82d977f9403e87554d2ade9dc9714e9"


def seventh_native_projection(run, inventory, checks):
    require(type(run) is dict and type(inventory) is dict and type(inventory.get("total_count")) is int
            and inventory["total_count"] == 24 and type(inventory.get("jobs")) is list
            and len(inventory["jobs"]) == 24, "continuation-seventh-complete-inventory")
    repo = run.get("repository", {})
    require(repo.get("id") == 1103407173 and repo.get("full_name") == "ltn-it/ansible-collection-supplementary"
            and repo.get("private") is False and repo.get("owner", {}).get("id") == 54334171,
            "continuation-seventh-native-repository")
    refs = run.get("referenced_workflows")
    require(type(refs) is list and sum(type(v) is dict and v.get("sha") == SEVENTH_REUSABLE
            and v.get("path") == "ltn-it/modulix-validation/.github/workflows/collection-quality-profile-isolated.yml@" + SEVENTH_REUSABLE
            for v in refs) == 1, "continuation-seventh-native-controller")
    fields = ("id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion", "runner_id",
              "runner_group_id", "started_at", "completed_at", "check_run_url")
    rows = [{k: row.get(k) for k in fields} for row in inventory["jobs"]]
    require(all(type(row["id"]) is int and row["id"] > 0 for row in rows)
            and len({row["id"] for row in rows}) == 24, "continuation-seventh-native-ids")
    actor = {"login": "litroc", "id": 76040632, "type": "User"}
    require(all(type(run.get(field)) is dict and all(type(run[field].get(k)) is type(v)
                and run[field][k] == v for k, v in actor.items())
                for field in ("actor", "triggering_actor")), "continuation-seventh-actor")
    graph = {"run": {**{k: run.get(k) for k in ("id", "run_attempt", "head_sha", "event", "head_branch",
             "workflow_id", "path", "status", "conclusion")},
             **{field: {k: run[field][k] for k in actor} for field in ("actor", "triggering_actor")}},
             "jobs": sorted(rows, key=lambda row: row["id"])}
    require(ledger.digest(graph) == SEVENTH_GRAPH, "continuation-seventh-original-failed-graph")
    require(type(checks) is list and len(checks) == len(SEVENTH_CHECKS), "continuation-seventh-native-checks")
    for identifier, check in zip(SEVENTH_CHECKS, checks):
        job = next(row for row in rows if row["id"] == identifier)
        require(type(check) is dict and check.get("id") == identifier and check.get("head_sha") == SEVENTH_MAIN
                and all(check.get(k) == job[k] for k in ("name", "status", "conclusion", "started_at", "completed_at"))
                and check.get("app", {}).get("id") == 15368 and check.get("app", {}).get("slug") == "github-actions",
                "continuation-seventh-native-check")
    return graph



def _validate_seventh_failed_prefix(value):
    engine_policy._keys(value, {"schema", "kind", "original_bootstrap", "original_bank", "configuration",
                               "intake", "catalogues"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["kind"] == "original-seventh-staged-prelease-no-lease-preserved",
            "continuation-seventh-prefix-kind")
    bootstrap = engine_policy._keys(value["original_bootstrap"], {"path", "sha256"})
    engine_policy._path(bootstrap["path"])
    require(bootstrap["sha256"] == SEVENTH_BOOTSTRAP, "continuation-seventh-original-bootstrap")
    bank = engine_policy._keys(value["original_bank"], {"path", "device", "inode"})
    engine_policy._path(bank["path"])
    require(bank["path"].endswith("/oidc-config-successor-b260217d0b354c5fa44493c092c45200/ledger"),
            "continuation-seventh-original-bank")
    for key in ("device", "inode"):
        engine_policy._integer(bank[key], 1, 2**63 - 1)
    require((bank["device"], bank["inode"]) == SEVENTH_BANK_IDENTITY, "continuation-seventh-original-bank-identity")
    for kind, name, fixed, inventory in (("configuration", SEVENTH_CONFIGURATION, SEVENTH_CONFIG_INTENT, SEVENTH_CONFIGURATION_INVENTORY),
                                         ("intake", SEVENTH_INTAKE, SEVENTH_INTAKE_RECEIPT, SEVENTH_INTAKE_INVENTORY)):
        row = engine_policy._keys(value[kind], {"name", "device", "inode", "receipt_sha256", "inventory_sha256"})
        require(row["name"] == name and row["receipt_sha256"] == fixed, "continuation-seventh-prefix-identity")
        expected_identity = SEVENTH_CONFIGURATION_IDENTITY if kind == "configuration" else SEVENTH_INTAKE_IDENTITY
        require((row["device"], row["inode"]) == expected_identity, "continuation-seventh-prefix-directory-identity")
        engine_policy._hash(inventory)
        require(row["inventory_sha256"] == inventory, "continuation-seventh-prefix-inventory")
        for key in ("device", "inode"):
            engine_policy._integer(row[key], 1, 2**63 - 1)
    catalogue = engine_policy._keys(value["catalogues"], {"native_intake_catalogue", "native_run_configuration_catalogue"})
    for kind, extra in (("native_intake_catalogue", value["intake"]),
                         ("native_run_configuration_catalogue", value["configuration"])):
        entries = catalogue[kind]
        require(type(entries) is dict and 0 < len(entries) <= 256
                and entries.get(extra["name"]) == extra["inventory_sha256"], "continuation-seventh-catalogue")
        for name, sha in entries.items():
            require(type(name) is str and re.fullmatch("[0-9a-f]{64}", name), "continuation-seventh-catalogue-name")
            engine_policy._hash(sha)
    return value


def _validate_seventh_prelease_descriptor(value, workflow_sha256, reusable_sha):
    require(type(SEVENTH_SUCCESSOR_WORKFLOW) is str and re.fullmatch("[0-9a-f]{64}", SEVENTH_SUCCESSOR_WORKFLOW)
            and SEVENTH_SUCCESSOR_WORKFLOW not in {SEVENTH_WORKFLOW, "0" * 64}
            and type(SEVENTH_SUCCESSOR_REUSABLE) is str and re.fullmatch("[0-9a-f]{40}", SEVENTH_SUCCESSOR_REUSABLE)
            and SEVENTH_SUCCESSOR_REUSABLE not in {SEVENTH_REUSABLE, "0" * 40},
            "continuation-seventh-successor-pins-unbound")
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    require(type(value["schema"]) is int and value["schema"] == 7
            and value["reason"] == "original-staged-prelease-expired-no-lease", "continuation-seventh-purpose")
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"]); engine_policy._hash(ref["sha256"])
    row = engine_policy._keys(value["successor"], {"source_sha", "run_id", "run_attempt", "first_parent",
                                                  "source_workflow_sha256", "reusable_sha"})
    cell_contract._commit(row["source_sha"])
    engine_policy._integer(row["run_id"], 1, 2**63 - 1)
    require(row["source_sha"] not in {INITIAL_MAIN, ORIGIN_MAIN, PRIOR_MAIN, THIRD_MAIN, FOURTH_MAIN, FIFTH_MAIN, SIXTH_MAIN, SEVENTH_MAIN}
            and row["run_id"] not in {ORIGIN_RUN, PRIOR_RUN, THIRD_RUN, FOURTH_RUN, FIFTH_RUN, SIXTH_RUN, SEVENTH_RUN}
            and type(row["run_attempt"]) is int and row["run_attempt"] == 1 and row["first_parent"] == SEVENTH_MAIN
            and row["source_workflow_sha256"] == workflow_sha256 == SEVENTH_SUCCESSOR_WORKFLOW
            and row["reusable_sha"] == reusable_sha == SEVENTH_SUCCESSOR_REUSABLE, "continuation-seventh-successor")
    return value


def _validate_seventh_prelease_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "previous_qualification", "native_seventh", "failed_prefix"})
    require(type(value["schema"]) is int and value["schema"] == 7
            and value["purpose"] == "g06-seventh-failed-prelease-staged-history", "continuation-seventh-qualification")
    previous = value["previous_qualification"]
    require(type(previous) is dict and type(previous.get("schema")) is int and previous["schema"] == 6
            and ledger.digest(previous) == SEVENTH_PREVIOUS_QUALIFICATION, "continuation-seventh-preserved-six-history")
    counts = _validate_sixth_preparation_qualification(previous)
    require(ledger.digest(value["native_seventh"]) == SEVENTH_GRAPH, "continuation-seventh-preserved-native-graph")
    prefix = _validate_seventh_failed_prefix(value["failed_prefix"])
    old = previous["retirement"]["catalogues"]
    for kind, extra in (("native_intake_catalogue", SEVENTH_INTAKE),
                         ("native_run_configuration_catalogue", SEVENTH_CONFIGURATION)):
        require(set(prefix["catalogues"][kind]) == set(old[kind]) | {extra}
                and extra not in old[kind]
                and all(prefix["catalogues"][kind][name] == sha for name, sha in old[kind].items()),
                "continuation-seventh-preserved-catalogues")
    return counts


def seventh_prelease_continuation_qualification(previous, run, inventory, checks, failed_prefix):
    """Root-only historical assembly; no lease or resource grant is created."""
    value = {"schema": 7, "purpose": "g06-seventh-failed-prelease-staged-history",
             "previous_qualification": previous, "native_seventh": seventh_native_projection(run, inventory, checks),
             "failed_prefix": failed_prefix}
    validate_continuation_qualification(value)
    return value


# The eighth original completed before any lease. Both intake and generated
# configuration are complete and remain immutable history, never adopted.
EIGHTH_MAIN = "8345d447e65609e66eac616afbeb3b5d4bc362be"
EIGHTH_RUN = 44153750769
EIGHTH_JOB = 134291739967
EIGHTH_CHECKS = (134291739967, 134338536637, 134339042918)
EIGHTH_REUSABLE = "1be871ceb82d977f9403e87554d2ade9dc9714e9"
EIGHTH_WORKFLOW = "9df6727c7c63b996389d138f4478611404d938664e231fe3fd8b26324b4b1cdc"
EIGHTH_GRAPH = "564c07affa2ff555e27eda5b59312d7759cdfa916b0f224ac6bf01187e69a470"
EIGHTH_PREVIOUS_QUALIFICATION = "ea6dbf15463c3c960b05ab0c07bf946b0edacd23204bcdc3631d8768723e8c71"
EIGHTH_CONFIGURATION = "612ca4d78616159f4765ee5271c54a5a5ca28a16d62473806349a39df5e0e413"
EIGHTH_INTAKE = "2b6415bacdde122ab2999e0b055483f0154b7355849353dd01e85e26bcc2c162"
EIGHTH_CONFIG_RECEIPT = "670794b93bab1d41e2fbf9e863ae440a407f48539c6169e01a116ff9721d60f2"
EIGHTH_INTAKE_RECEIPT = "7a423507892c7641d73dea23bd62b426fbfaca15395f2340ff32bc5645d807bb"
EIGHTH_BOOTSTRAP = "9f12437843c50f2ea050e32e6f4f438160fbb439a7df296dbbefc33581dc667e"
EIGHTH_BOOTSTRAP_IDENTITY = (64517, 1441916)
EIGHTH_BANK_IDENTITY = (64517, 1441904)
EIGHTH_CONFIGURATION_IDENTITY = (64517, 1441934)
EIGHTH_INTAKE_IDENTITY = (64517, 1441908)
EIGHTH_CONFIGURATION_INVENTORY = "5562e6cb46b450ecba6062e1d272c6ad51a6111cd675f407914648e1bd9d8492"
EIGHTH_INTAKE_INVENTORY = "b1438907dd14fc1fb89183276ef19f49e206d83e3d3cfc9707a1f45b5b8b247c"
# Exact local Source candidate bytes and genuinely published Validation Main.
# Installation still requires the accepted Source consumer and native gates.
EIGHTH_SUCCESSOR_WORKFLOW = "6d293f9e8a57942417acd651b35fb11aa5495dba7e0ae2f5e5e386d2ccec315e"
EIGHTH_SUCCESSOR_REUSABLE = "99efac0591dd9cd4df836d7d8d805ccdc3ec808f"


def eighth_native_projection(run, inventory, checks):
    require(type(run) is dict and type(inventory) is dict and type(inventory.get("total_count")) is int
            and inventory["total_count"] == 24 and type(inventory.get("jobs")) is list
            and len(inventory["jobs"]) == 24, "continuation-eighth-complete-inventory")
    repo = run.get("repository", {})
    require(repo.get("id") == 1103407173 and repo.get("full_name") == "ltn-it/ansible-collection-supplementary"
            and repo.get("private") is False and repo.get("owner", {}).get("id") == 54334171,
            "continuation-eighth-native-repository")
    refs = run.get("referenced_workflows")
    require(type(refs) is list and sum(type(v) is dict and v.get("sha") == EIGHTH_REUSABLE
            and v.get("path") == "ltn-it/modulix-validation/.github/workflows/collection-quality-profile-isolated.yml@" + EIGHTH_REUSABLE
            for v in refs) == 1, "continuation-eighth-native-controller")
    fields = ("id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion", "runner_id",
              "runner_group_id", "started_at", "completed_at", "check_run_url")
    rows = [{k: row.get(k) for k in fields} for row in inventory["jobs"]]
    require(all(type(row["id"]) is int and row["id"] > 0 for row in rows)
            and len({row["id"] for row in rows}) == 24, "continuation-eighth-native-ids")
    actor = {"login": "litroc", "id": 76040632, "type": "User"}
    require(all(type(run.get(field)) is dict and all(type(run[field].get(k)) is type(v)
                and run[field][k] == v for k, v in actor.items())
                for field in ("actor", "triggering_actor")), "continuation-eighth-actor")
    graph = {"run": {**{k: run.get(k) for k in ("id", "run_attempt", "head_sha", "event", "head_branch",
             "workflow_id", "path", "status", "conclusion")},
             **{field: {k: run[field][k] for k in actor} for field in ("actor", "triggering_actor")}},
             "jobs": sorted(rows, key=lambda row: row["id"])}
    require(ledger.digest(graph) == EIGHTH_GRAPH, "continuation-eighth-original-failed-graph")
    require(type(checks) is list and len(checks) == len(EIGHTH_CHECKS), "continuation-eighth-native-checks")
    for identifier, check in zip(EIGHTH_CHECKS, checks):
        job = next(row for row in rows if row["id"] == identifier)
        require(type(check) is dict and check.get("id") == identifier and check.get("head_sha") == EIGHTH_MAIN
                and all(check.get(k) == job[k] for k in ("name", "status", "conclusion", "started_at", "completed_at"))
                and check.get("app", {}).get("id") == 15368 and check.get("app", {}).get("slug") == "github-actions",
                "continuation-eighth-native-check")
    return graph


def _validate_eighth_failed_prefix(value):
    engine_policy._keys(value, {"schema", "kind", "original_bootstrap", "original_bank", "configuration",
                               "intake", "catalogues"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["kind"] == "original-eighth-complete-prelease-no-lease-preserved",
            "continuation-eighth-prefix-kind")
    bootstrap = engine_policy._keys(value["original_bootstrap"], {"path", "sha256"})
    engine_policy._path(bootstrap["path"])
    require(bootstrap["sha256"] == EIGHTH_BOOTSTRAP and bootstrap["path"].endswith(
        "/oidc-config-successor-18aec68429f14f8ea94a90217f9ffe70/immutable-bootstrap-locator-repair/candidate-bootstrap.json"),
        "continuation-eighth-original-bootstrap")
    bank = engine_policy._keys(value["original_bank"], {"path", "device", "inode"})
    engine_policy._path(bank["path"])
    require(bank["path"].endswith("/oidc-config-successor-18aec68429f14f8ea94a90217f9ffe70/ledger"),
            "continuation-eighth-original-bank")
    for key in ("device", "inode"):
        engine_policy._integer(bank[key], 1, 2**63 - 1)
    require((bank["device"], bank["inode"]) == EIGHTH_BANK_IDENTITY, "continuation-eighth-original-bank-identity")
    for kind, name, fixed, inventory in (("configuration", EIGHTH_CONFIGURATION, EIGHTH_CONFIG_RECEIPT, EIGHTH_CONFIGURATION_INVENTORY),
                                         ("intake", EIGHTH_INTAKE, EIGHTH_INTAKE_RECEIPT, EIGHTH_INTAKE_INVENTORY)):
        row = engine_policy._keys(value[kind], {"name", "device", "inode", "receipt_sha256", "inventory_sha256"})
        require(row["name"] == name and row["receipt_sha256"] == fixed, "continuation-eighth-prefix-identity")
        expected_identity = EIGHTH_CONFIGURATION_IDENTITY if kind == "configuration" else EIGHTH_INTAKE_IDENTITY
        require((row["device"], row["inode"]) == expected_identity, "continuation-eighth-prefix-directory-identity")
        engine_policy._hash(inventory)
        require(row["inventory_sha256"] == inventory, "continuation-eighth-prefix-inventory")
        for key in ("device", "inode"):
            engine_policy._integer(row[key], 1, 2**63 - 1)
    catalogue = engine_policy._keys(value["catalogues"], {"native_intake_catalogue", "native_run_configuration_catalogue"})
    for kind, extra in (("native_intake_catalogue", value["intake"]),
                         ("native_run_configuration_catalogue", value["configuration"])):
        entries = catalogue[kind]
        require(type(entries) is dict and 0 < len(entries) <= 256
                and entries.get(extra["name"]) == extra["inventory_sha256"], "continuation-eighth-catalogue")
        for name, sha in entries.items():
            require(type(name) is str and re.fullmatch("[0-9a-f]{64}", name), "continuation-eighth-catalogue-name")
            engine_policy._hash(sha)
    return value


def _validate_eighth_prelease_descriptor(value, workflow_sha256, reusable_sha):
    require(type(EIGHTH_SUCCESSOR_WORKFLOW) is str and re.fullmatch("[0-9a-f]{64}", EIGHTH_SUCCESSOR_WORKFLOW)
            and EIGHTH_SUCCESSOR_WORKFLOW not in {EIGHTH_WORKFLOW, "0" * 64}
            and type(EIGHTH_SUCCESSOR_REUSABLE) is str and re.fullmatch("[0-9a-f]{40}", EIGHTH_SUCCESSOR_REUSABLE)
            and EIGHTH_SUCCESSOR_REUSABLE not in {EIGHTH_REUSABLE, "0" * 40},
            "continuation-eighth-successor-pins-unbound")
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    require(type(value["schema"]) is int and value["schema"] == 8
            and value["reason"] == "original-complete-prelease-catalogue-reader-failed", "continuation-eighth-purpose")
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"]); engine_policy._hash(ref["sha256"])
    row = engine_policy._keys(value["successor"], {"source_sha", "run_id", "run_attempt", "first_parent",
                                                  "source_workflow_sha256", "reusable_sha"})
    cell_contract._commit(row["source_sha"])
    engine_policy._integer(row["run_id"], 1, 2**63 - 1)
    require(row["source_sha"] not in {INITIAL_MAIN, ORIGIN_MAIN, PRIOR_MAIN, THIRD_MAIN, FOURTH_MAIN, FIFTH_MAIN, SIXTH_MAIN, SEVENTH_MAIN, EIGHTH_MAIN}
            and row["run_id"] not in {ORIGIN_RUN, PRIOR_RUN, THIRD_RUN, FOURTH_RUN, FIFTH_RUN, SIXTH_RUN, SEVENTH_RUN, EIGHTH_RUN}
            and type(row["run_attempt"]) is int and row["run_attempt"] == 1 and row["first_parent"] == EIGHTH_MAIN
            and row["source_workflow_sha256"] == workflow_sha256 == EIGHTH_SUCCESSOR_WORKFLOW
            and row["reusable_sha"] == reusable_sha == EIGHTH_SUCCESSOR_REUSABLE, "continuation-eighth-successor")
    return value


def _validate_eighth_prelease_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "previous_qualification", "native_eighth", "failed_prefix"})
    require(type(value["schema"]) is int and value["schema"] == 8
            and value["purpose"] == "g06-eighth-failed-prelease-complete-history", "continuation-eighth-qualification")
    previous = value["previous_qualification"]
    require(type(previous) is dict and type(previous.get("schema")) is int and previous["schema"] == 7
            and ledger.digest(previous) == EIGHTH_PREVIOUS_QUALIFICATION, "continuation-eighth-preserved-seven-history")
    counts = _validate_seventh_prelease_qualification(previous)
    require(ledger.digest(value["native_eighth"]) == EIGHTH_GRAPH, "continuation-eighth-preserved-native-graph")
    prefix = _validate_eighth_failed_prefix(value["failed_prefix"])
    old = previous["failed_prefix"]["catalogues"]
    for kind, extra in (("native_intake_catalogue", EIGHTH_INTAKE),
                        ("native_run_configuration_catalogue", EIGHTH_CONFIGURATION)):
        require(set(prefix["catalogues"][kind]) == set(old[kind]) | {extra}
                and extra not in old[kind]
                and all(prefix["catalogues"][kind][name] == sha for name, sha in old[kind].items()),
                "continuation-eighth-preserved-catalogues")
    return counts


def eighth_prelease_continuation_qualification(previous, run, inventory, checks, failed_prefix):
    """Assemble genuine immutable history; never grant a retry or alter old stages."""
    value = {"schema": 8, "purpose": "g06-eighth-failed-prelease-complete-history",
             "previous_qualification": previous, "native_eighth": eighth_native_projection(run, inventory, checks),
             "failed_prefix": failed_prefix}
    validate_continuation_qualification(value)
    return value


# The ninth original stopped in partial preparation. Its immutable native graph
# is history only; a separate Root retirement never resolves its UNKNOWN effect.
NINTH_MAIN = "86f3cb46e5856c4066cac14e73f46c3cefb8453e"
NINTH_RUN = 44427583641
NINTH_JOB = 135238784600
NINTH_CHECKS = (135238784600, 135243414213, 135244015806, 135244063798,
                135248771736, 135249618294, 135249670392)
NINTH_REUSABLE = "99efac0591dd9cd4df836d7d8d805ccdc3ec808f"
NINTH_WORKFLOW = "6d293f9e8a57942417acd651b35fb11aa5495dba7e0ae2f5e5e386d2ccec315e"
NINTH_GRAPH = "6d8a5a1a3198e43bfe9e9712f1edc47fbcbc213991f16fb17948493730b27fc6"
NINTH_PREVIOUS_QUALIFICATION = "cedb33cf2c4914859f272a218f0fc96a8c1d3e48e3e1b8f14b62eb8b83706a2c"


def ninth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, NINTH_REUSABLE, NINTH_GRAPH,
                                       NINTH_CHECKS, NINTH_MAIN)


def tenth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, NINTH_SUCCESSOR_REUSABLE,
                                       TENTH_GRAPH, TENTH_CHECKS, TENTH_MAIN)


def _terminal_native_projection(run, inventory, checks, reusable, graph_digest, check_ids, main, *, job_count=24):
    require(type(run) is dict and type(inventory) is dict and type(inventory.get("total_count")) is int
            and inventory["total_count"] == job_count and type(inventory.get("jobs")) is list
            and len(inventory["jobs"]) == job_count, "continuation-ninth-complete-inventory")
    repo = run.get("repository", {})
    require(repo.get("id") == 1103407173 and repo.get("full_name") == "ltn-it/ansible-collection-supplementary"
            and repo.get("private") is False and repo.get("owner", {}).get("id") == 54334171,
            "continuation-ninth-native-repository")
    refs = run.get("referenced_workflows")
    require(type(refs) is list and sum(type(v) is dict and v.get("sha") == reusable
            and v.get("path") == "ltn-it/modulix-validation/.github/workflows/collection-quality-profile-isolated.yml@" + reusable
            for v in refs) == 1, "continuation-ninth-native-controller")
    fields = ("id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion", "runner_id",
              "runner_group_id", "started_at", "completed_at", "check_run_url")
    rows = [{k: row.get(k) for k in fields} for row in inventory["jobs"]]
    require(all(type(row["id"]) is int and row["id"] > 0 for row in rows)
            and len({row["id"] for row in rows}) == job_count, "continuation-ninth-native-ids")
    actor = {"login": "litroc", "id": 76040632, "type": "User"}
    require(all(type(run.get(field)) is dict and all(type(run[field].get(k)) is type(v)
                and run[field][k] == v for k, v in actor.items())
                for field in ("actor", "triggering_actor")), "continuation-ninth-actor")
    graph = {"run": {**{k: run.get(k) for k in ("id", "run_attempt", "head_sha", "event", "head_branch",
             "workflow_id", "path", "status", "conclusion")},
             **{field: {k: run[field][k] for k in actor} for field in ("actor", "triggering_actor")}},
             "jobs": sorted(rows, key=lambda row: row["id"])}
    require(ledger.digest(graph) == graph_digest, "continuation-ninth-original-failed-graph")
    require(type(checks) is list and len(checks) == len(check_ids), "continuation-ninth-native-checks")
    for identifier, check in zip(check_ids, checks):
        job = next(row for row in rows if row["id"] == identifier)
        require(type(check) is dict and check.get("id") == identifier and check.get("head_sha") == main
                and all(check.get(k) == job[k] for k in ("name", "status", "conclusion", "started_at", "completed_at"))
                and check.get("app", {}).get("id") == 15368 and check.get("app", {}).get("slug") == "github-actions",
                "continuation-ninth-native-check")
    return graph



# Historical projection only. A Root factory must independently re-read these
# private objects and native absence; a matching JSON document grants nothing.
NINTH_RETIRED_PARTIAL = {'original_bootstrap': {'path': '/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/oidc-config-successor-a2828109c3e24c0eac5b477c2e97e635/immutable-original-source86-8a386d83bcb54382a45ec3046a15331b/bootstrap.json',
                        'sha256': '1ba772ed0f7952f060b1cd981371ae8b798a882e72833e0679fd7afb131e101f',
                        'device': 64517,
                        'inode': 1446333},
 'original_bank': {'path': '/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/oidc-config-successor-a2828109c3e24c0eac5b477c2e97e635/ledger',
                   'device': 64517,
                   'inode': 1444142,
                   'state_file_sha256': 'b8139214bba2863ef928872b65f54b4057c3f9a8577327c65b7021ecc9606f43'},
 'original_record': {'lease_id': '3e4a98952211426a1d317fd1757b3e67',
                     'sha256': '7a371958869bae94d251af131e92aaf0516ccbdf7b47ef65a31e78efd98d7878',
                     'state': 'prepared',
                     'unknown_effect_id': '838e147b15567fa3e2daf9f453b955f5',
                     'effects': {'426f0be0c6acad017fa74171628d37d9': {'operation': 'project-create',
                                                                      'state': 'verified',
                                                                      'effect_sha256': '7805f3be1bf4d756092e02008ba8d886f7d5bd44fef26d577c8ec0475de18df9'},
                                 '4e1cf648fc0508a76e153d89f011fdd5': {'operation': 'network-create',
                                                                      'state': 'verified',
                                                                      'effect_sha256': 'a2e42cb0f9556e831fc0b5be8880cd512a2cd0c07d487c3d3dfeb1643f6840d5'},
                                 '542eb06cc371d80180630aa427b48f4b': {'operation': 'context-publish',
                                                                      'state': 'verified',
                                                                      'effect_sha256': '451b7d03fff1b0cd7b3263fa999e8461fffec06f8cbca77dddce09e51e38f400'},
                                 '72a07506c9358ec0a7a0fdfb291b32fc': {'operation': 'context-create',
                                                                      'state': 'verified',
                                                                      'effect_sha256': '61081cffb7052b57205fa131981bff5853cb65d600d8f8e9397d47f58fca2e36'},
                                 '7d4d47e450670b17d89aa8016bd75c17': {'operation': 'engine-prepare',
                                                                      'state': 'verified',
                                                                      'effect_sha256': '19a900de760de1aa7b9634759bba14487481de9de8e9e009d795a11eed67d3d2'},
                                 '838e147b15567fa3e2daf9f453b955f5': {'operation': 'fence-create',
                                                                      'state': 'unknown',
                                                                      'effect_sha256': 'f62b5f5cc322428e3efc629bdfdd88e38dc73653a982485f06d8c77caf274b2b'},
                                 '85ba7dfd855ce9c93ad8fee99195dbca': {'operation': 'certificate-create',
                                                                      'state': 'verified',
                                                                      'effect_sha256': '042fdb0f9b31a47be0ce7994d1965f9888f84eebfa509a7dc1359671e1716f43'},
                                 'bf67f64928035b8b04432368c4bbd911': {'operation': 'profile-configure',
                                                                      'state': 'verified',
                                                                      'effect_sha256': 'e1cc9630b8950f67cb03648f81f7b11d0c4d3f1e6dcb3614eccee8aaa095bf1a'}}},
 'configuration': {'name': '8fc5f1b2a2f13e7379014f42172c4319091bf16946111cc7e786fbe0d72fd4ad',
                   'device': 64517,
                   'inode': 1444159,
                   'receipt_sha256': '0396baf7d45c72ab6d222b6f69819e11d9e0d5f0973371832c9c68e48dd03cd5',
                   'inventory_sha256': 'b2e3b9275ecf757326a7ad712ffb841e02c5d0e565f9351d047f8bc7402c5ae4'},
 'intake': {'name': 'b679e0a749b4f2f867d4b310ac5972349bea313ac58525788a141588681cd277',
            'device': 64517,
            'inode': 1444146,
            'receipt_sha256': '0338723f3b4fb941917bce0ce2bf0682639bd69984c403c732905c894d5f1bab',
            'inventory_sha256': '01e8f03415aab83919388fbd371bd2e0e113ae3a6e84fc4e385b1972366e6e6b'},
 'native_journal': {'path': '/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/partial-retirement-ab89fd156df44bcca52d9be9f697f6fb',
                    'members': {'bridge-delete-intent.json': '665d804fab6fbb29587ccfcdf10440343d584b10a8577cf9dab6b089670cfadd',
                                'bridge-delete-receipt.json': '1206a251c6ae67220d38580fd362621eac8fcb81064f3f693c624fe0003f1150',
                                'complete-receipt.json': 'adfc9324eb25e9ecfd09cb31721e57f25a4df32e871d8c411c5496dfbf69ae94',
                                'descriptor-unlink-intent.json': '2e65522b0777238f4f85336d225c9483dbea46b1c05ee46be34460f4acd38ca0',
                                'descriptor-unlink-receipt.json': 'ee77d5e0940e06f8bbfdf990c0bf776be3eb79306731bd29a9ba729884727ef6',
                                'namespace-alias-unlink-intent.json': '9c971f45a681a0b304819550e35cd0535cff6dcf4b2985bd61e13b590257b682',
                                'namespace-alias-unlink-receipt.json': '584b43417f54e51433755aa8feb6bee0288f98276e00a060fedbe9e077e6f6df',
                                'private-tree-0-intent.json': 'cf4cfdd1e78794222168550393be1da8aa538a1ab86e17f49f7ce196f372f48d',
                                'private-tree-0-receipt.json': '951ad5ed73fcdd01ca7f36eca0b788a7c5422542cd89ec75e63e0b2090cc2c84',
                                'private-tree-1-intent.json': 'e65c6d2ed5e8310facd792c3c26728ba83db7cc9a35989726240d0266898565f',
                                'private-tree-1-receipt.json': '743c877bed83880913407b2b62d91021daf77db4f9865ed26d0fd24e13fee437',
                                'private-tree-2-intent.json': '06c2b87bff2afecdf8f54ae7bdf503309a57fc9284baa44ac8ad8f7f68ed3315',
                                'private-tree-2-receipt.json': '3956208da096c28ee116335ec159eea63a383e5b18cb43cc271168e6d8d64fec',
                                'private-tree-3-intent.json': 'ac4690423bc631a1c737b511f19a337078228d8dcb2f346ade59dc68ec7e0517',
                                'private-tree-3-receipt.json': '72994ae433e34a2230a0af786f31da2edc26144dc35f71b5e97c68d353836203',
                                'project-delete-intent.json': '45d6a916c229e6dd3e6c20528e80acf5d6c219a29e7340a6eb88acd07a6b33ea',
                                'project-delete-receipt.json': '2ab3caa3c03fd3c068df88fae9debadcac7140b7af74f09acefebc79d91a3f58'}},
 'prior_journal': {'path': '/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/partial-retirement-d71dc962a0934be89a935b5fc94060d9',
                   'members': {'namespace-mount88-intent.json': 'c0dd63809ba49059a221a357cd5c5aab32698886c19e7693b5d4bb5f14ba9376',
                               'namespace-mount88-unknown.json': '3195af5cfa9f34d9699dd1efc6cb6b836d7d34fefb45cd3728120c0e60d9e798'}},
 'certificate_receipt': {'path': '/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/certificate-withdrawal-24fdf580f89741efb0eb519cbf2efd37/certificate-withdrawal-receipt.json',
                         'sha256': '7ed820afe5f84b9cfced1453067eb6f108d39751b40282981637046a4c084fad'},
 'veth_receipt': {'path': '/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/veth-withdrawal-efb501261f194cf58e17df7e3d8b9004/veth-withdrawal-receipt.json',
                  'sha256': 'b22fa4eeec89a4a02fac0e42101d7728f502d626b259a6d46ddbeccb45a12e5d'},
 'retain_until': 1795062671}


def _validate_ninth_retirement(value):
    engine_policy._keys(value, {"schema", "kind", *NINTH_RETIRED_PARTIAL, "catalogues"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["kind"] == "original-ninth-partial-separately-retired-unknown-preserved",
            "continuation-ninth-retirement-purpose")
    # Canonical byte equality also rejects bool/int substitutions in fixed
    # device, inode, deadline and record fields. No old UNKNOWN becomes closed.
    for key, expected in NINTH_RETIRED_PARTIAL.items():
        require(ledger.canonical(value[key]) == ledger.canonical(expected),
                "continuation-ninth-retirement-fixed-history")
    catalogues = engine_policy._keys(value["catalogues"],
        {"native_intake_catalogue", "native_run_configuration_catalogue"})
    for kind, entry in (("native_intake_catalogue", value["intake"]),
                        ("native_run_configuration_catalogue", value["configuration"])):
        rows = catalogues[kind]
        require(type(rows) is dict and 0 < len(rows) <= 256
                and rows.get(entry["name"]) == entry["inventory_sha256"],
                "continuation-ninth-retirement-catalogue")
        for name, sha in rows.items():
            require(type(name) is str and re.fullmatch("[0-9a-f]{64}", name),
                    "continuation-ninth-retirement-catalogue-name")
            engine_policy._hash(sha)
    return value


def _validate_ninth_retired_partial_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "previous_qualification", "native_ninth", "retirement"})
    require(type(value["schema"]) is int and value["schema"] == 9
            and value["purpose"] == "g06-ninth-failed-partial-separate-retirement-complete-history",
            "continuation-ninth-qualification")
    previous = value["previous_qualification"]
    require(type(previous) is dict and type(previous.get("schema")) is int and previous["schema"] == 8
            and ledger.digest(previous) == NINTH_PREVIOUS_QUALIFICATION,
            "continuation-ninth-preserved-eight-history")
    counts = _validate_eighth_prelease_qualification(previous)
    require(ledger.digest(value["native_ninth"]) == NINTH_GRAPH,
            "continuation-ninth-preserved-native-graph")
    retirement = _validate_ninth_retirement(value["retirement"])
    old = previous["failed_prefix"]["catalogues"]
    for kind, entry in (("native_intake_catalogue", retirement["intake"]),
                        ("native_run_configuration_catalogue", retirement["configuration"])):
        actual = retirement["catalogues"][kind]
        require(entry["name"] not in old[kind]
                and set(actual) == set(old[kind]) | {entry["name"]}
                and all(actual[name] == sha for name, sha in old[kind].items()),
                "continuation-ninth-preserved-catalogues")
    return counts


# The isolated workflow on Validation Main and its exact Supplementary caller.
NINTH_SUCCESSOR_WORKFLOW = "68eac383ebec4462071398bef54831e7199d1e924482dc9c267809f993684fc3"
NINTH_SUCCESSOR_REUSABLE = "eeb932bf8a2a064a78161925182a3141df489790"


def _validate_ninth_retired_partial_descriptor(value, workflow_sha256, reusable_sha):
    require(type(NINTH_SUCCESSOR_WORKFLOW) is str and re.fullmatch("[0-9a-f]{64}", NINTH_SUCCESSOR_WORKFLOW)
            and NINTH_SUCCESSOR_WORKFLOW not in {NINTH_WORKFLOW, "0" * 64}
            and type(NINTH_SUCCESSOR_REUSABLE) is str and re.fullmatch("[0-9a-f]{40}", NINTH_SUCCESSOR_REUSABLE)
            and NINTH_SUCCESSOR_REUSABLE not in {NINTH_REUSABLE, "0" * 40},
            "continuation-ninth-successor-pins-unbound")
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    require(type(value["schema"]) is int and value["schema"] == 9
            and value["reason"] == "original-partial-preparation-separately-retired-unknown-preserved",
            "continuation-ninth-purpose")
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"]); engine_policy._hash(ref["sha256"])
    row = engine_policy._keys(value["successor"], {"source_sha", "run_id", "run_attempt", "first_parent",
                                                  "source_workflow_sha256", "reusable_sha"})
    cell_contract._commit(row["source_sha"])
    engine_policy._integer(row["run_id"], 1, 2**63 - 1)
    require(row["source_sha"] not in {INITIAL_MAIN, ORIGIN_MAIN, PRIOR_MAIN, THIRD_MAIN, FOURTH_MAIN,
                                    FIFTH_MAIN, SIXTH_MAIN, SEVENTH_MAIN, EIGHTH_MAIN, NINTH_MAIN}
            and row["run_id"] not in {ORIGIN_RUN, PRIOR_RUN, THIRD_RUN, FOURTH_RUN, FIFTH_RUN,
                                    SIXTH_RUN, SEVENTH_RUN, EIGHTH_RUN, NINTH_RUN}
            and type(row["run_attempt"]) is int and row["run_attempt"] == 1
            and row["first_parent"] == NINTH_MAIN
            and row["source_workflow_sha256"] == workflow_sha256 == NINTH_SUCCESSOR_WORKFLOW
            and row["reusable_sha"] == reusable_sha == NINTH_SUCCESSOR_REUSABLE,
            "continuation-ninth-successor")
    return value


def ninth_retired_partial_continuation_qualification(previous, run, inventory, checks, retirement):
    """Preserve all genuine history; never authorize replay of the failed run."""
    value = {"schema": 9, "purpose": "g06-ninth-failed-partial-separate-retirement-complete-history",
             "previous_qualification": previous, "native_ninth": ninth_native_projection(run, inventory, checks),
             "retirement": retirement}
    validate_continuation_qualification(value)
    return value

# A new protected-main push may follow the captured terminal attempt. The private
# qualification includes the exact earlier bootstrap bytes and its original bank.
TENTH_MAIN = "5604f19544f97b572272496fd61f5c4949d45fba"
TENTH_RUN = 44677270629
TENTH_CHECKS = (136092710776, 136093110422, 136092711591, 136092711786,
                136093566695, 136093593473, 136093593880, 136093593863)
TENTH_GRAPH = "b6adbcf86e247018cf8cfa4d323c2d714d67a4aa4cc790facf11856b0bd5bfe8"
TENTH_QUALIFICATION = "e3c4f3698863028ecab61b0566992cb09016d0e1e7945cd17138858adbc767a1"
TENTH_SUCCESSOR_WORKFLOW = "de43f184e7f11e8099176cf91250b2f51ad3d4578a56d431e9dd17d692e76e4a"
TENTH_SUCCESSOR_REUSABLE = "ade2ad12b4b6daa90332f1a7c087ed61ae6bed57"


def _validate_tenth_qualification(value):
    require(ledger.digest(value) == TENTH_QUALIFICATION, "continuation-tenth-history")
    previous = value["previous_qualification"]
    old = value["previous_bootstrap"]
    route = old["operating_continuation"]
    require(value["purpose"] == "terminal-original-push-without-lease-or-catalogue-addition"
            and ledger.digest(value["native_tenth"]) == TENTH_GRAPH
            and old["ledger_path"] == value["previous_bank"]["path"]
            and route["qualification"]["sha256"] == ledger.digest(previous)
            and route["successor"]["source_sha"] == TENTH_MAIN
            and route["successor"]["run_id"] == TENTH_RUN, "continuation-tenth-original")
    _validate_ninth_retired_partial_descriptor(route, old["source_workflow_sha256"],
                                              old["source_identity"]["reusable_sha"])
    return _validate_ninth_retired_partial_qualification(previous)


def _validate_tenth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == "terminal-original-push-without-lease-or-catalogue-addition"
            and ref["sha256"] == TENTH_QUALIFICATION, "continuation-tenth-qualification")
    _validate_pinned_operating_successor(value["successor"], workflow_sha256, reusable_sha,
                                         first_parent=TENTH_MAIN, expected_workflow=TENTH_SUCCESSOR_WORKFLOW,
                                         expected_reusable=TENTH_SUCCESSOR_REUSABLE,
                                         reason="continuation-tenth-successor")
    return value


def _validate_pinned_operating_successor(value, workflow_sha256, reusable_sha, *, first_parent,
                                         expected_workflow, expected_reusable, reason):
    row = engine_policy._keys(value, {"source_sha", "run_id", "run_attempt", "first_parent",
                                     "source_workflow_sha256", "reusable_sha"})
    cell_contract._commit(row["source_sha"])
    engine_policy._integer(row["run_id"], 1, 2**63 - 1)
    require(first_parent != ELEVENTH_MAIN or (row["source_sha"] != ELEVENTH_MAIN and row["run_id"] != ELEVENTH_RUN),
            reason)
    require(row["source_sha"] not in {INITIAL_MAIN, ORIGIN_MAIN, PRIOR_MAIN, THIRD_MAIN, FOURTH_MAIN,
                                      FIFTH_MAIN, SIXTH_MAIN, SEVENTH_MAIN, EIGHTH_MAIN, NINTH_MAIN, TENTH_MAIN}
            and row["run_id"] not in {ORIGIN_RUN, PRIOR_RUN, THIRD_RUN, FOURTH_RUN, FIFTH_RUN,
                                      SIXTH_RUN, SEVENTH_RUN, EIGHTH_RUN, NINTH_RUN, TENTH_RUN}
            and type(row["run_attempt"]) is int and row["run_attempt"] == 1
            and row["first_parent"] == first_parent
            and row["source_workflow_sha256"] == workflow_sha256 == expected_workflow
            and row["reusable_sha"] == reusable_sha == expected_reusable, reason)


# The original push reached Runner01 but failed before creating an Incus VM.
# Its closed record and sealed archives must survive admission of a new push.
ELEVENTH_MAIN = "e403e0fffa9318be82718b29e854ab7a3a6da98c"
ELEVENTH_RUN = 44798038407
ELEVENTH_CHECKS = (136510803073, 136514056559)
ELEVENTH_GRAPH = "c7f0988cb252ff9a7203e9593ea3432502280f161c999700aa2abaf14f7f9b74"
ELEVENTH_QUALIFICATION = "0ceb1f233f79cca0f5f57cfb6a728ab06b6da3857dc724e170209f3dde95e491"
ELEVENTH_REASON = "terminal-original-push-with-verified-partial-cleanup"
ELEVENTH_SUCCESSOR_WORKFLOW = "d388b0bd45674d3034845a569458440edfbcc1e854e9ded7696a6287cd950950"
ELEVENTH_SUCCESSOR_REUSABLE = "45b0b8264d74d56ab9624d009541965e06d7693f"


def eleventh_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, TENTH_SUCCESSOR_REUSABLE,
                                       ELEVENTH_GRAPH, ELEVENTH_CHECKS, ELEVENTH_MAIN)


def _validate_eleventh_qualification(value):
    require(ledger.digest(value) == ELEVENTH_QUALIFICATION, "continuation-eleventh-history")
    engine_policy._keys(value, {"schema", "purpose", "previous_qualification", "native_eleventh", "retirement"})
    require(value["purpose"] == ELEVENTH_REASON and ledger.digest(value["native_eleventh"]) == ELEVENTH_GRAPH,
            "continuation-eleventh-original")
    previous = value["previous_qualification"]
    counts = _validate_tenth_qualification(previous)
    retirement = value["retirement"]
    old = previous["previous_qualification"]["retirement"]["catalogues"]
    for kind, entries in old.items():
        entry = retirement["new_entries"][kind]
        require(entry["name"] not in entries and len(entries) < 256
                and retirement["catalogues"][kind] == {**entries, entry["name"]: entry["inventory_sha256"]},
                "continuation-eleventh-preserved-catalogues")
    return counts


def _validate_eleventh_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == ELEVENTH_REASON and ref["sha256"] == ELEVENTH_QUALIFICATION,
            "continuation-eleventh-qualification")
    _validate_pinned_operating_successor(value["successor"], workflow_sha256, reusable_sha,
                                         first_parent=ELEVENTH_MAIN, expected_workflow=ELEVENTH_SUCCESSOR_WORKFLOW,
                                         expected_reusable=ELEVENTH_SUCCESSOR_REUSABLE,
                                         reason="continuation-eleventh-successor")
    return value


TWELFTH_MAIN = "69d2ccf034dfe5c64c0fda8fc037569fc9b96ff6"
TWELFTH_RUN = 44909796917
TWELFTH_CHECKS = (136864933655, 136866495868)
TWELFTH_GRAPH = "5381057a5ddd222401b10d1cd114d21eed602f2057154b19aa0fcca38acb569c"
TWELFTH_REASON = "terminal-original-push-with-unknown-engine-start-and-separate-retirement"
TWELFTH_LEASE = "7c988015f5e34b5486897abd918e03df"
TWELFTH_RETAIN_UNTIL = 1795283506
# The retired predecessor and exact source/reusable workflow bytes bind this release.
TWELFTH_QUALIFICATION = "c8711049f60a2eb3c5f9d0c7ec5523105599e9f1e7916ffcc4409597126cb322"
TWELFTH_SUCCESSOR_WORKFLOW = "5e0836f7f60a19cfd21ce5e66c709f4351f38a925dc02b639c74ab0194a1b446"
TWELFTH_SUCCESSOR_REUSABLE = "adad3057ede6e12a9a5ff02de8f762467f5fad60"


def twelfth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, ELEVENTH_SUCCESSOR_REUSABLE,
                                       TWELFTH_GRAPH, TWELFTH_CHECKS, TWELFTH_MAIN)


def _validate_twelfth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == TWELFTH_REASON
            and engine_policy._hash(ref["sha256"]) == TWELFTH_QUALIFICATION,
            "continuation-twelfth-qualification")
    _validate_pinned_operating_successor(value["successor"], workflow_sha256, reusable_sha,
                                         first_parent=TWELFTH_MAIN, expected_workflow=TWELFTH_SUCCESSOR_WORKFLOW,
                                         expected_reusable=TWELFTH_SUCCESSOR_REUSABLE,
                                         reason="continuation-twelfth-successor")
    row = value["successor"]
    require(row["source_sha"] not in {ELEVENTH_MAIN, TWELFTH_MAIN}
            and row["run_id"] not in {ELEVENTH_RUN, TWELFTH_RUN},
            "continuation-twelfth-replay")
    return value


def _validate_twelfth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "previous_qualification", "native_twelfth", "retirement"})
    require(ledger.digest(value) == TWELFTH_QUALIFICATION, "continuation-twelfth-history")
    require(value["purpose"] == TWELFTH_REASON and ledger.digest(value["native_twelfth"]) == TWELFTH_GRAPH,
            "continuation-twelfth-original")
    previous = value["previous_qualification"]
    counts = _validate_eleventh_qualification(previous)
    retirement = engine_policy._keys(value["retirement"], {
        "schema", "kind", "original_bootstrap", "original_bank", "original_record",
        "new_entries", "catalogues", "journal", "retain_until",
    })
    require(type(retirement["schema"]) is int and retirement["schema"] == 1
            and retirement["kind"] == "separate-retirement-with-unknown-engine-start-preserved"
            and type(retirement["retain_until"]) is int and retirement["retain_until"] == TWELFTH_RETAIN_UNTIL,
            "continuation-twelfth-retirement")
    original = engine_policy._keys(retirement["original_record"], {"lease_id", "sha256", "unknown_effect_id"})
    require(original["lease_id"] == TWELFTH_LEASE and type(original["unknown_effect_id"]) is str
            and ledger.ID.fullmatch(original["unknown_effect_id"]), "continuation-twelfth-original-record")
    engine_policy._hash(original["sha256"])
    for name, digest_key in (("original_bootstrap", "sha256"), ("original_bank", "state_file_sha256")):
        pinned = engine_policy._keys(retirement[name], {"path", "device", "inode", digest_key})
        engine_policy._path(pinned["path"])
        engine_policy._hash(pinned[digest_key])
        engine_policy._integer(pinned["device"], 1, 2**63 - 1)
        engine_policy._integer(pinned["inode"], 1, 2**63 - 1)
    journal = retirement["journal"]
    has_continuation = type(journal) is dict and "continuation" in journal
    engine_policy._keys(journal, {"path", "members", "continuation"} if has_continuation else {"path", "members"})
    journals = [journal]
    if has_continuation:
        journals.append(engine_policy._keys(journal["continuation"], {"path", "members"}))
    for index, ref in enumerate(journals):
        engine_policy._path(ref["path"])
        members = ref["members"]
        required = "namespace-mounts-unknown.json" if has_continuation and index == 0 else "complete-receipt.json"
        require(type(members) is dict and required in members and 3 <= len(members) <= 64,
                "continuation-twelfth-journal-members")
        for name, digest in members.items():
            require(type(name) is str and re.fullmatch(r"[a-z0-9-]+\.json", name),
                    "continuation-twelfth-journal-member-name")
            engine_policy._hash(digest)
    old = previous["retirement"]["catalogues"]
    new_entries = engine_policy._keys(retirement["new_entries"], set(old))
    catalogues = engine_policy._keys(retirement["catalogues"], set(old))
    for kind, entries in old.items():
        entry = engine_policy._keys(new_entries[kind], {"name", "device", "inode", "receipt_sha256", "inventory_sha256"})
        engine_policy._hash(entry["name"])
        engine_policy._hash(entry["receipt_sha256"])
        engine_policy._hash(entry["inventory_sha256"])
        engine_policy._integer(entry["device"], 1, 2**63 - 1)
        engine_policy._integer(entry["inode"], 1, 2**63 - 1)
        require(entry["name"] not in entries and len(entries) < 256
                and catalogues[kind] == {**entries, entry["name"]: entry["inventory_sha256"]},
                "continuation-twelfth-preserved-catalogues")
    return counts


THIRTEENTH_MAIN = "e42b0cdd65536e3749f6c405ec23955e5aaa419b"
THIRTEENTH_RUN = 44976939672
THIRTEENTH_CHECKS = (137070844808, 137080117755)
THIRTEENTH_GRAPH = "3dfb6a35a49541edc808210ab237ca72e76501cd981b054715082bf3149d12c9"
THIRTEENTH_QUALIFICATION = "4ff9b14302933065d415ec9a5b4af80de05751f146124d37249767c5ce881462"
THIRTEENTH_REASON = "terminal-native-census-hold-with-sealed-intake-and-no-lease"
THIRTEENTH_SUCCESSOR_WORKFLOW = "2c1659c03115a856f4e532fab2d6a53c76cfb48d83e3cc630c1e0338bb8039e7"
THIRTEENTH_SUCCESSOR_REUSABLE = "a936e9ea75af84e6b47fc23cd8f11f8a000a52ed"


def thirteenth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, TWELFTH_SUCCESSOR_REUSABLE,
                                       THIRTEENTH_GRAPH, THIRTEENTH_CHECKS, THIRTEENTH_MAIN)


def _validate_thirteenth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTEENTH_REASON and ref["sha256"] == THIRTEENTH_QUALIFICATION,
            "continuation-thirteenth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
                                         first_parent=THIRTEENTH_MAIN, expected_workflow=THIRTEENTH_SUCCESSOR_WORKFLOW,
                                         expected_reusable=THIRTEENTH_SUCCESSOR_REUSABLE,
                                         reason="continuation-thirteenth-successor")
    require(successor["source_sha"] not in {ELEVENTH_MAIN, TWELFTH_MAIN, THIRTEENTH_MAIN}
            and successor["run_id"] not in {ELEVENTH_RUN, TWELFTH_RUN, THIRTEENTH_RUN},
            "continuation-thirteenth-replay")
    return value


def _validate_thirteenth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirteenth", "previous_qualification", "retirement"})
    require(ledger.digest(value) == THIRTEENTH_QUALIFICATION and value["purpose"] == THIRTEENTH_REASON
            and ledger.digest(value["native_thirteenth"]) == THIRTEENTH_GRAPH, "continuation-thirteenth-history")
    previous = value["previous_qualification"]
    counts = _validate_twelfth_qualification(previous)
    retirement = engine_policy._keys(value["retirement"], {
        "schema", "kind", "original_bootstrap", "original_bank", "intake", "catalogues",
    })
    require(type(retirement["schema"]) is int and retirement["schema"] == 1
            and retirement["kind"] == "sealed-source-intake-with-no-configuration-or-lease",
            "continuation-thirteenth-retirement")
    entry = retirement["intake"]
    old = previous["retirement"]["catalogues"]
    config_key, intake_key = "native_run_configuration_catalogue", "native_intake_catalogue"
    require(entry["name"] not in old[intake_key] and len(old[intake_key]) < 256
            and retirement["catalogues"] == {
                config_key: old[config_key], intake_key: old[intake_key] | {entry["name"]: entry["inventory_sha256"]},
            }, "continuation-thirteenth-preserved-catalogues")
    return counts


FOURTEENTH_MAIN = "8edd19c61a8faffe10d6c570cc3ad8338750f475"
FOURTEENTH_RUN = 44999213428
FOURTEENTH_CHECKS = (137138724568, 137141031693)
FOURTEENTH_GRAPH = "2f42e82a7fc41263547a47353b8213e0941cb3c202149be6e38e5bdcb6134e62"
FOURTEENTH_QUALIFICATION = "354c326a50f7a704e1139e2a25bdca2099c2c7f9eca99e09a73a23addfebe28f"
FOURTEENTH_REASON = "terminal-native-authorization-hold-with-sealed-stage-and-config"
FOURTEENTH_SUCCESSOR_WORKFLOW = "d5291cd73e5807721d3e85ae5b10b4037d2faa2b864a518afef0b64093353246"
FOURTEENTH_SUCCESSOR_REUSABLE = "bba96362be83c030e6813d9219744a54b296c4b3"


def fourteenth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, THIRTEENTH_SUCCESSOR_REUSABLE,
                                       FOURTEENTH_GRAPH, FOURTEENTH_CHECKS, FOURTEENTH_MAIN)


def _validate_fourteenth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == FOURTEENTH_REASON and ref["sha256"] == FOURTEENTH_QUALIFICATION,
            "continuation-fourteenth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=FOURTEENTH_MAIN, expected_workflow=FOURTEENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FOURTEENTH_SUCCESSOR_REUSABLE, reason="continuation-fourteenth-successor")
    require(successor["source_sha"] not in {ELEVENTH_MAIN, TWELFTH_MAIN, THIRTEENTH_MAIN, FOURTEENTH_MAIN}
            and successor["run_id"] not in {ELEVENTH_RUN, TWELFTH_RUN, THIRTEENTH_RUN, FOURTEENTH_RUN},
            "continuation-fourteenth-replay")
    return value


def _validate_fourteenth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_fourteenth", "previous_qualification", "retirement"})
    require(ledger.digest(value) == FOURTEENTH_QUALIFICATION and value["purpose"] == FOURTEENTH_REASON
            and ledger.digest(value["native_fourteenth"]) == FOURTEENTH_GRAPH, "continuation-fourteenth-history")
    previous = value["previous_qualification"]
    counts = _validate_thirteenth_qualification(previous)
    retirement = engine_policy._keys(value["retirement"], {
        "schema", "kind", "original_bootstrap", "original_bank", "new_entries", "catalogues",
    })
    require(type(retirement["schema"]) is int and retirement["schema"] == 1
            and retirement["kind"] == "sealed-source-intake-and-configuration-with-no-lease",
            "continuation-fourteenth-retirement")
    old = previous["retirement"]["catalogues"]
    new = engine_policy._keys(retirement["new_entries"], set(old))
    catalogues = engine_policy._keys(retirement["catalogues"], set(old))
    for kind, entries in old.items():
        entry = engine_policy._keys(new[kind], {"name", "device", "inode", "receipt_sha256", "inventory_sha256"})
        require(entry["name"] not in entries and len(entries) < 256
                and catalogues[kind] == {**entries, entry["name"]: entry["inventory_sha256"]},
                "continuation-fourteenth-preserved-catalogues")
    return counts

FIFTEENTH_MAIN = "5759a628d9fadb258036390483cb158c8ea36570"
FIFTEENTH_RUN = 45024203618
FIFTEENTH_CHECKS = (137215600784, 137218259302)
FIFTEENTH_GRAPH = "422b4c3b5dc294c50296463120d90cc0ee83099d1853c28ba30a7e6fb5d439d4"
FIFTEENTH_LEASE = "e28020f6802145fa92d3d1221edeb8a5"
FIFTEENTH_RETAIN_UNTIL = 1795367199
FIFTEENTH_REASON = "terminal-original-push-with-separate-engine-retirement"
FIFTEENTH_QUALIFICATION = "c725a4ebbf47a82ebdad7f962ba3122b2f1ecd5e572d3f055eb737315dac377d"
FIFTEENTH_SUCCESSOR_WORKFLOW = "b123611a65bc81aeed1692175f8a29010dab4366f268cabaa87cadd5d2fa24e8"
FIFTEENTH_SUCCESSOR_REUSABLE = "46d298f20ffb597477c23ee6262887b937e2c997"
FIFTEENTH_RETIREMENT_STEPS = {
    "overlay": ("overlay-unmount",),
    "quota": ("restore-quota-mode",),
    "network": (
        "fence-withdraw", "certificate-revoke", "veth-remove", "slice-stop",
        "namespace-mounts", "namespace-alias", "graph-remove", "runroot-remove",
        "output-remove", "context-remove", "descriptor-unlink",
        "restore-engine-parent-privacy", "project-delete", "bridge-delete",
    ),
}


def fifteenth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FOURTEENTH_SUCCESSOR_REUSABLE,
                                       FIFTEENTH_GRAPH, FIFTEENTH_CHECKS, FIFTEENTH_MAIN)


def _validate_fifteenth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == FIFTEENTH_REASON
            and engine_policy._hash(ref["sha256"]) == FIFTEENTH_QUALIFICATION,
            "continuation-fifteenth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=FIFTEENTH_MAIN, expected_workflow=FIFTEENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FIFTEENTH_SUCCESSOR_REUSABLE, reason="continuation-fifteenth-successor")
    require(successor["source_sha"] not in {
                ELEVENTH_MAIN, TWELFTH_MAIN, THIRTEENTH_MAIN, FOURTEENTH_MAIN, FIFTEENTH_MAIN}
            and successor["run_id"] not in {
                ELEVENTH_RUN, TWELFTH_RUN, THIRTEENTH_RUN, FOURTEENTH_RUN, FIFTEENTH_RUN},
            "continuation-fifteenth-replay")
    return value


def _validate_fifteenth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_fifteenth", "previous_qualification", "retirement"})
    require(ledger.digest(value) == FIFTEENTH_QUALIFICATION and value["purpose"] == FIFTEENTH_REASON
            and ledger.digest(value["native_fifteenth"]) == FIFTEENTH_GRAPH, "continuation-fifteenth-history")
    previous = value["previous_qualification"]
    counts = _validate_fourteenth_qualification(previous)
    retirement = engine_policy._keys(value["retirement"], {
        "original_bootstrap", "original_bank", "original_record", "new_entries", "catalogues",
        "retain_until", "journals", "storage_unique_mount_id", "namespace_cookie",
    })
    require(type(retirement["retain_until"]) is int and retirement["retain_until"] == FIFTEENTH_RETAIN_UNTIL,
            "continuation-fifteenth-retention")
    for key in ("storage_unique_mount_id", "namespace_cookie"):
        engine_policy._integer(retirement[key], 1, 2**64 - 1)
    original = engine_policy._keys(retirement["original_record"], {"lease_id", "sha256", "unknown_effect_id"})
    require(original["lease_id"] == FIFTEENTH_LEASE and type(original["unknown_effect_id"]) is str
            and ledger.ID.fullmatch(original["unknown_effect_id"]), "continuation-fifteenth-record")
    engine_policy._hash(original["sha256"])
    for name, digest_key in (("original_bootstrap", "sha256"), ("original_bank", "state_file_sha256")):
        pin = engine_policy._keys(retirement[name], {"path", "device", "inode", digest_key})
        engine_policy._path(pin["path"])
        engine_policy._hash(pin[digest_key])
        engine_policy._integer(pin["device"], 1, 2**63 - 1)
        engine_policy._integer(pin["inode"], 1, 2**63 - 1)
    journals = engine_policy._keys(retirement["journals"], set(FIFTEENTH_RETIREMENT_STEPS))
    for phase, steps in FIFTEENTH_RETIREMENT_STEPS.items():
        ref = engine_policy._keys(journals[phase], {"path", "members"})
        engine_policy._path(ref["path"])
        names = {"complete-receipt.json"} | {
            step + "-" + event + ".json" for step in steps for event in ("intent", "receipt")}
        if phase == "network":
            names.add("storage-identities.json")
        for digest in engine_policy._keys(ref["members"], names).values():
            engine_policy._hash(digest)
    old = previous["retirement"]["catalogues"]
    new = engine_policy._keys(retirement["new_entries"], set(old))
    catalogues = engine_policy._keys(retirement["catalogues"], set(old))
    for kind, entries in old.items():
        entry = engine_policy._keys(new[kind], {"name", "device", "inode", "receipt_sha256", "inventory_sha256"})
        for key in ("name", "receipt_sha256", "inventory_sha256"):
            engine_policy._hash(entry[key])
        engine_policy._integer(entry["device"], 1, 2**63 - 1)
        engine_policy._integer(entry["inode"], 1, 2**63 - 1)
        require(entry["name"] not in entries and len(entries) < 256
                and catalogues[kind] == {**entries, entry["name"]: entry["inventory_sha256"]},
                "continuation-fifteenth-preserved-catalogues")
    return counts


SIXTEENTH_MAIN = "a2d4a7e906eec88b250af82375d82592f9b2380f"
SIXTEENTH_RUN = 45085259936
SIXTEENTH_CHECKS = (137404610169, 137405299914)
SIXTEENTH_REASON = "terminal-original-push-without-lease-or-catalogue-addition"
SIXTEENTH_GRAPH = "d650cb3b6fb878cd17c0b667fe7884804b468d88fe69cfda53cecc3008d095e7"
SIXTEENTH_QUALIFICATION = "ea9f386f158e637bc697a9788200d40b8d64940c3c97f604c8bb444258defa2d"
SIXTEENTH_SUCCESSOR_WORKFLOW = "3589b6749d089954300842fb14734c72ffae9c7222bc395a1c2cf898956e40be"
SIXTEENTH_SUCCESSOR_REUSABLE = "4cda41fb461c16450a32e7d3f3759a180709cb31"


def sixteenth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FIFTEENTH_SUCCESSOR_REUSABLE,
                                       SIXTEENTH_GRAPH, SIXTEENTH_CHECKS, SIXTEENTH_MAIN)


def _validate_sixteenth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == SIXTEENTH_REASON and engine_policy._hash(ref["sha256"]) == SIXTEENTH_QUALIFICATION,
            "continuation-sixteenth-qualification")
    engine_policy._hash(SIXTEENTH_SUCCESSOR_WORKFLOW)
    cell_contract._commit(SIXTEENTH_SUCCESSOR_REUSABLE)
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=SIXTEENTH_MAIN, expected_workflow=SIXTEENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=SIXTEENTH_SUCCESSOR_REUSABLE, reason="continuation-sixteenth-successor")
    require(successor["source_sha"] not in {
                ELEVENTH_MAIN, TWELFTH_MAIN, THIRTEENTH_MAIN, FOURTEENTH_MAIN, FIFTEENTH_MAIN, SIXTEENTH_MAIN}
            and successor["run_id"] not in {
                ELEVENTH_RUN, TWELFTH_RUN, THIRTEENTH_RUN, FOURTEENTH_RUN, FIFTEENTH_RUN, SIXTEENTH_RUN},
            "continuation-sixteenth-replay")
    return value


def _validate_sixteenth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_sixteenth", "previous_qualification",
                                "previous_bootstrap", "previous_bank"})
    require(value["purpose"] == SIXTEENTH_REASON and ledger.digest(value) == SIXTEENTH_QUALIFICATION
            and ledger.digest(value["native_sixteenth"]) == SIXTEENTH_GRAPH, "continuation-sixteenth-history")
    for field, digest in (("previous_bootstrap", "sha256"), ("previous_bank", "state_file_sha256")):
        pin = engine_policy._keys(value[field], {"path", "device", "inode", digest})
        engine_policy._path(pin["path"])
        engine_policy._hash(pin[digest])
        for identity_field in ("device", "inode"):
            engine_policy._integer(pin[identity_field], 1, 2**63 - 1)
    return _validate_fifteenth_qualification(value["previous_qualification"])


SEVENTEENTH_MAIN = "33c97bee9d37f3b1901765d5ffc59a79823c7534"
SEVENTEENTH_RUN = 45110790880
SEVENTEENTH_CHECKS = (137485730652, 137488932073)
SEVENTEENTH_GRAPH = "c2956fd4ebde1258a7d84d1718be5cee64c2c32225642762541bf58c972f1289"
SEVENTEENTH_LEASE = "8b087f520acebd1b443d6c11db2e5cee"
SEVENTEENTH_RETAIN_UNTIL = 1795422986
SEVENTEENTH_REASON = "terminal-original-push-after-podman-cid-retirement"
# Published from actual receipts and protected workflow bytes. The local
# preparation cannot admit a successor while any of these pins is absent.
SEVENTEENTH_QUALIFICATION = "44562a56aa673ff1d925796eca7ab984b6c6808f088a2880f9f5c1d9b25c5301"
SEVENTEENTH_SUCCESSOR_WORKFLOW = "074ebc19879525fb73cb50491a05d40bf2f5002192c34820210f4439de4f0244"
SEVENTEENTH_SUCCESSOR_REUSABLE = "39c83ce8bbfda2fbf3c702522c986ed3b993eee4"
SEVENTEENTH_RETIREMENT_STEPS = (
    "fence-withdraw", "certificate-revoke", "veth-remove", "slice-stop",
    "namespace-mounts", "namespace-alias", "graph-remove", "runroot-remove",
    "output-remove", "context-remove", "descriptor-unlink", "project-delete", "bridge-delete",
)


def seventeenth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, SIXTEENTH_SUCCESSOR_REUSABLE,
                                       SEVENTEENTH_GRAPH, SEVENTEENTH_CHECKS, SEVENTEENTH_MAIN)


def _validate_seventeenth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == SEVENTEENTH_REASON and engine_policy._hash(ref["sha256"]) == SEVENTEENTH_QUALIFICATION,
            "continuation-seventeenth-qualification")
    engine_policy._hash(SEVENTEENTH_SUCCESSOR_WORKFLOW)
    cell_contract._commit(SEVENTEENTH_SUCCESSOR_REUSABLE)
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=SEVENTEENTH_MAIN, expected_workflow=SEVENTEENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=SEVENTEENTH_SUCCESSOR_REUSABLE, reason="continuation-seventeenth-successor")
    require(successor["source_sha"] not in {
                ELEVENTH_MAIN, TWELFTH_MAIN, THIRTEENTH_MAIN, FOURTEENTH_MAIN,
                FIFTEENTH_MAIN, SIXTEENTH_MAIN, SEVENTEENTH_MAIN}
            and successor["run_id"] not in {
                ELEVENTH_RUN, TWELFTH_RUN, THIRTEENTH_RUN, FOURTEENTH_RUN,
                FIFTEENTH_RUN, SIXTEENTH_RUN, SEVENTEENTH_RUN},
            "continuation-seventeenth-replay")
    return value


def _validate_seventeenth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_seventeenth", "previous_qualification", "retirement"})
    require(value["purpose"] == SEVENTEENTH_REASON and ledger.digest(value) == SEVENTEENTH_QUALIFICATION
            and ledger.digest(value["native_seventeenth"]) == SEVENTEENTH_GRAPH,
            "continuation-seventeenth-history")
    previous = value["previous_qualification"]
    catalogue_identities = _validate_sixteenth_qualification(previous)
    _validate_oci_retirement(value["retirement"], previous["previous_qualification"]["retirement"]["catalogues"],
                             SEVENTEENTH_LEASE, SEVENTEENTH_RETAIN_UNTIL)
    return catalogue_identities


def _validate_oci_retirement(retirement, old_catalogues, lease_id, retain_until, *, bound_exit=False,
                             verified_start=False, image_copy=False):
    retirement = engine_policy._keys(retirement, {
        "original_bootstrap", "original_bank", "original_record", "new_entries", "catalogues",
        "retain_until", "journal", "storage_unique_mount_id", "namespace_cookie",
    })
    require(type(retirement["retain_until"]) is int and retirement["retain_until"] == retain_until,
            "continuation-seventeenth-retention")
    for key in ("storage_unique_mount_id", "namespace_cookie"):
        engine_policy._integer(retirement[key], 1, 2**64 - 1)
    effect_field = "start_effect_id" if verified_start else "unknown_effect_id"
    origin_fields = {"lease_id", "sha256", effect_field}
    if bound_exit or verified_start:
        origin_fields.add("engine_exit_sha256")
    origin = engine_policy._keys(retirement["original_record"], origin_fields)
    require(origin["lease_id"] == lease_id and type(origin[effect_field]) is str
            and ledger.ID.fullmatch(origin[effect_field]), "continuation-seventeenth-record")
    engine_policy._hash(origin["sha256"])
    if bound_exit or verified_start:
        engine_policy._hash(origin["engine_exit_sha256"])
    for name, digest_key in (("original_bootstrap", "sha256"), ("original_bank", "state_file_sha256")):
        fields = {"path", "device", "inode", digest_key}
        if verified_start and name == "original_bank":
            fields.add("state_file_identity")
        pin = engine_policy._keys(retirement[name], fields)
        if "state_file_identity" in pin:
            physical = engine_policy._keys(pin["state_file_identity"], {"device", "inode", "stamp"})
            for key in ("device", "inode"):
                engine_policy._integer(physical[key], 1, 2**64 - 1)
            require(type(physical["stamp"]) is list and len(physical["stamp"]) >= 2
                    and all(type(part) is int for part in physical["stamp"])
                    and physical["stamp"][:2] == [physical["device"], physical["inode"]],
                    "continuation-nineteenth-file-identity")
        engine_policy._path(pin["path"])
        engine_policy._hash(pin[digest_key])
        engine_policy._integer(pin["device"], 1, 2**63 - 1)
        engine_policy._integer(pin["inode"], 1, 2**63 - 1)
    journal = engine_policy._keys(retirement["journal"], {"path", "members"})
    engine_policy._path(journal["path"])
    steps = NINETEENTH_RETIREMENT_STEPS if verified_start else SEVENTEENTH_RETIREMENT_STEPS
    if image_copy:
        require(verified_start is True, "continuation-twenty-first-image-proof-domain")
        steps = TWENTY_FIRST_RETIREMENT_STEPS
    names = {"complete-receipt.json", "storage-identities.json"} | {
        f"{step}-{phase}.json" for step in steps for phase in ("intent", "receipt")}
    if bound_exit or verified_start:
        names.add("podman-container-absence.json")
    if verified_start:
        names.add("diagnostic-archive.json")
    for digest in engine_policy._keys(journal["members"], names).values():
        engine_policy._hash(digest)
    additions = engine_policy._keys(retirement["new_entries"], set(old_catalogues))
    catalogues = engine_policy._keys(retirement["catalogues"], set(old_catalogues))
    for kind, entries in old_catalogues.items():
        entry = engine_policy._keys(additions[kind], {"name", "device", "inode", "receipt_sha256", "inventory_sha256"})
        for key in ("name", "receipt_sha256", "inventory_sha256"):
            engine_policy._hash(entry[key])
        engine_policy._integer(entry["device"], 1, 2**63 - 1)
        engine_policy._integer(entry["inode"], 1, 2**63 - 1)
        require(entry["name"] not in entries and len(entries) < 256
                and catalogues[kind] == {**entries, entry["name"]: entry["inventory_sha256"]},
                "continuation-seventeenth-preserved-catalogues")


EIGHTEENTH_MAIN = "d2490ec0841ff5c372840aae06ce75a3d5a3f627"
EIGHTEENTH_RUN = 45195208712
EIGHTEENTH_CHECKS = (137770183949, 137778977498)
EIGHTEENTH_GRAPH = "d14cdb29831c56d750fbb13d9448e46e526b214165adba61221f5237920c8c11"
EIGHTEENTH_LEASE = "1e53744b864f8c6d35e749cc448ed27e"
EIGHTEENTH_RETAIN_UNTIL = 1795460162
EIGHTEENTH_REASON = "terminal-original-push-after-podman-oci-retirement"
# The original retirement stays unqualified until independently verified.
EIGHTEENTH_QUALIFICATION = "513285fbafad0248ef7e961f812486b4cc775de35d457456add6b0a70971a710"
EIGHTEENTH_SUCCESSOR_WORKFLOW = "b42726d328d15e39794ee1c9cc1e6a252eb3810f42e50c1c124b078295c5d50f"
EIGHTEENTH_SUCCESSOR_REUSABLE = "8119a37204a97040f035f23ab94e3ca50345b736"


def eighteenth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, SEVENTEENTH_SUCCESSOR_REUSABLE,
                                       EIGHTEENTH_GRAPH, EIGHTEENTH_CHECKS, EIGHTEENTH_MAIN)


def _validate_eighteenth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == EIGHTEENTH_REASON and engine_policy._hash(ref["sha256"]) == EIGHTEENTH_QUALIFICATION,
            "continuation-eighteenth-qualification")
    engine_policy._hash(EIGHTEENTH_SUCCESSOR_WORKFLOW)
    cell_contract._commit(EIGHTEENTH_SUCCESSOR_REUSABLE)
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=EIGHTEENTH_MAIN, expected_workflow=EIGHTEENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=EIGHTEENTH_SUCCESSOR_REUSABLE, reason="continuation-eighteenth-successor")
    require(successor["source_sha"] not in {
                ELEVENTH_MAIN, TWELFTH_MAIN, THIRTEENTH_MAIN, FOURTEENTH_MAIN,
                FIFTEENTH_MAIN, SIXTEENTH_MAIN, SEVENTEENTH_MAIN, EIGHTEENTH_MAIN}
            and successor["run_id"] not in {
                ELEVENTH_RUN, TWELFTH_RUN, THIRTEENTH_RUN, FOURTEENTH_RUN,
                FIFTEENTH_RUN, SIXTEENTH_RUN, SEVENTEENTH_RUN, EIGHTEENTH_RUN},
            "continuation-eighteenth-replay")
    return value


def _validate_eighteenth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_eighteenth", "previous_qualification", "retirement"})
    require(value["purpose"] == EIGHTEENTH_REASON and ledger.digest(value) == EIGHTEENTH_QUALIFICATION
            and ledger.digest(value["native_eighteenth"]) == EIGHTEENTH_GRAPH,
            "continuation-eighteenth-history")
    previous = value["previous_qualification"]
    catalogue_identities = _validate_seventeenth_qualification(previous)
    _validate_oci_retirement(value["retirement"], previous["retirement"]["catalogues"],
                             EIGHTEENTH_LEASE, EIGHTEENTH_RETAIN_UNTIL, bound_exit=True)
    return catalogue_identities


NINETEENTH_MAIN = "8cf199eedd68e653f97a4739a5d0b2e7235f91f5"
NINETEENTH_RUN = 45339727893
NINETEENTH_CHECKS = (138263805064, 138269327657)
NINETEENTH_GRAPH = "18971d57d2954e278d8afb8824c30d8a4cb6d119e90dbfd67475cc2fe518020c"
NINETEENTH_LEASE = "b9f09d76a80d25092db1e6da05e8c3d1"
NINETEENTH_RETAIN_UNTIL = 1795516989
NINETEENTH_REASON = "terminal-original-push-after-verified-workload-retirement"
NINETEENTH_RETIREMENT_STEPS = ("fence-baseline-normalize", *SEVENTEENTH_RETIREMENT_STEPS[2:])
NINETEENTH_QUALIFICATION = "6bd9ec82331372ca561655bef4f106aa416520d49f7a01a54b9a177d86b90603"
NINETEENTH_SUCCESSOR_WORKFLOW = "78cc4dc6ad628796d0c55a5ba76310790f8b99f516fdf8adbb880d77ee1ae1a6"
NINETEENTH_SUCCESSOR_REUSABLE = "69b7f805734e4d3b08d102e7d7a25108f78da247"


def nineteenth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, EIGHTEENTH_SUCCESSOR_REUSABLE,
                                       NINETEENTH_GRAPH, NINETEENTH_CHECKS, NINETEENTH_MAIN)


def _validate_nineteenth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == NINETEENTH_REASON and engine_policy._hash(ref["sha256"]) == NINETEENTH_QUALIFICATION,
            "continuation-nineteenth-qualification")
    engine_policy._hash(NINETEENTH_SUCCESSOR_WORKFLOW)
    cell_contract._commit(NINETEENTH_SUCCESSOR_REUSABLE)
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=NINETEENTH_MAIN, expected_workflow=NINETEENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=NINETEENTH_SUCCESSOR_REUSABLE, reason="continuation-nineteenth-successor")
    require(successor["source_sha"] not in {
                ELEVENTH_MAIN, TWELFTH_MAIN, THIRTEENTH_MAIN, FOURTEENTH_MAIN, FIFTEENTH_MAIN,
                SIXTEENTH_MAIN, SEVENTEENTH_MAIN, EIGHTEENTH_MAIN, NINETEENTH_MAIN}
            and successor["run_id"] not in {
                ELEVENTH_RUN, TWELFTH_RUN, THIRTEENTH_RUN, FOURTEENTH_RUN, FIFTEENTH_RUN,
                SIXTEENTH_RUN, SEVENTEENTH_RUN, EIGHTEENTH_RUN, NINETEENTH_RUN},
            "continuation-nineteenth-replay")
    return value


def _validate_nineteenth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_nineteenth", "previous_qualification", "retirement"})
    require(value["purpose"] == NINETEENTH_REASON and ledger.digest(value) == NINETEENTH_QUALIFICATION
            and ledger.digest(value["native_nineteenth"]) == NINETEENTH_GRAPH,
            "continuation-nineteenth-history")
    previous = value["previous_qualification"]
    catalogue_identities = _validate_eighteenth_qualification(previous)
    _validate_oci_retirement(value["retirement"], previous["retirement"]["catalogues"],
                             NINETEENTH_LEASE, NINETEENTH_RETAIN_UNTIL, verified_start=True)
    return catalogue_identities


TWENTIETH_MAIN = "c688be79d061d797ddbb9b2ced680b4465788eea"
TWENTIETH_RUN = 45462116592
TWENTIETH_CHECKS = (138693753733, 138698308759)
TWENTIETH_GRAPH = "c5f74bc8f39e8f7b619b71dd4204b11abc0df5c787fc17c78e464b503f7d1574"
TWENTIETH_QUALIFICATION = "68c260b7e9588a76e1be02251f09394391d8487c2bbbfbd7da90d4acc743a522"
TWENTIETH_REASON = "terminal-original-push-after-sealed-intake-without-lease"


def twentieth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, NINETEENTH_SUCCESSOR_REUSABLE,
                                       TWENTIETH_GRAPH, TWENTIETH_CHECKS, TWENTIETH_MAIN)


def _validate_twentieth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == TWENTIETH_REASON and engine_policy._hash(ref["sha256"]) == TWENTIETH_QUALIFICATION,
            "continuation-twentieth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=TWENTIETH_MAIN, expected_workflow=NINETEENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=NINETEENTH_SUCCESSOR_REUSABLE, reason="continuation-twentieth-successor")
    require(successor["source_sha"] not in {
                ELEVENTH_MAIN, TWELFTH_MAIN, THIRTEENTH_MAIN, FOURTEENTH_MAIN, FIFTEENTH_MAIN,
                SIXTEENTH_MAIN, SEVENTEENTH_MAIN, EIGHTEENTH_MAIN, NINETEENTH_MAIN, TWENTIETH_MAIN}
            and successor["run_id"] not in {
                ELEVENTH_RUN, TWELFTH_RUN, THIRTEENTH_RUN, FOURTEENTH_RUN, FIFTEENTH_RUN,
                SIXTEENTH_RUN, SEVENTEENTH_RUN, EIGHTEENTH_RUN, NINETEENTH_RUN, TWENTIETH_RUN},
            "continuation-twentieth-replay")
    return value


def _validate_twentieth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_twentieth", "previous_qualification",
                                "previous_bootstrap", "previous_bank", "sealed_intake", "catalogues"})
    require(value["purpose"] == TWENTIETH_REASON and ledger.digest(value) == TWENTIETH_QUALIFICATION
            and ledger.digest(value["native_twentieth"]) == TWENTIETH_GRAPH,
            "continuation-twentieth-history")
    previous = value["previous_qualification"]
    catalogue_identities = _validate_nineteenth_qualification(previous)
    _validate_sealed_intake_only_catalogues(value, previous["retirement"]["catalogues"], "continuation-twentieth")
    return catalogue_identities


def _validate_sealed_intake_only_catalogues(value, old, reason):
    for field, digest in (("previous_bootstrap", "sha256"), ("previous_bank", "state_file_sha256")):
        pin = engine_policy._keys(value[field], {"path", "device", "inode", digest})
        engine_policy._path(pin["path"])
        engine_policy._hash(pin[digest])
        for coordinate in ("device", "inode"):
            engine_policy._integer(pin[coordinate], 1, 2**63 - 1)
    intake = engine_policy._keys(value["sealed_intake"],
        {"name", "device", "inode", "seal_sha256", "intent_sha256", "catalogue_sha256"})
    engine_policy._hash(intake["name"])
    for coordinate in ("device", "inode"):
        engine_policy._integer(intake[coordinate], 1, 2**63 - 1)
    for key in ("seal_sha256", "intent_sha256", "catalogue_sha256"):
        engine_policy._hash(intake[key])
    catalogues = engine_policy._keys(value["catalogues"], set(old))
    require(intake["name"] not in old["native_intake_catalogue"]
            and catalogues["native_intake_catalogue"] ==
                old["native_intake_catalogue"] | {intake["name"]: intake["catalogue_sha256"]}
            and catalogues["native_run_configuration_catalogue"] == old["native_run_configuration_catalogue"],
            reason + "-catalogue-extension")


TWENTY_FIRST_MAIN = "3dd9d0071f3af477e2a560ce1add7b6f6954d8e7"
TWENTY_FIRST_RUN = 45485652188
TWENTY_FIRST_CHECKS = (138775231413, 138782155173)
TWENTY_FIRST_GRAPH = "bb66aef25f2c934d52e3e95823775b3d18ff238720c58ffe0e92951551dde1ad"
TWENTY_FIRST_LEASE = "79500cdfe5ff0bdfbbe7f5eab75e6579"
TWENTY_FIRST_RETAIN_UNTIL = 1795569267
TWENTY_FIRST_REASON = "terminal-original-push-after-private-image-retirement"
TWENTY_FIRST_RETIREMENT_STEPS = (*NINETEENTH_RETIREMENT_STEPS[:-2], "image-delete", *NINETEENTH_RETIREMENT_STEPS[-2:])
# This digest covers the original failure, sealed inputs, bank and journal path.
# The protected successor anchor binds the journal member digests after readback.
TWENTY_FIRST_SCOPE_SHA256 = "e95c1fb2e374bd46ad9e1a8d3aaf6640775068286eca623de35eabe56760cb93"


def twenty_first_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, NINETEENTH_SUCCESSOR_REUSABLE,
                                       TWENTY_FIRST_GRAPH, TWENTY_FIRST_CHECKS, TWENTY_FIRST_MAIN)


def _validate_twenty_first_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == TWENTY_FIRST_REASON, "continuation-twenty-first-qualification")
    engine_policy._hash(ref["sha256"])
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=TWENTY_FIRST_MAIN, expected_workflow=NINETEENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=NINETEENTH_SUCCESSOR_REUSABLE, reason="continuation-twenty-first-successor")
    require(successor["source_sha"] not in {
                ELEVENTH_MAIN, TWELFTH_MAIN, THIRTEENTH_MAIN, FOURTEENTH_MAIN, FIFTEENTH_MAIN,
                SIXTEENTH_MAIN, SEVENTEENTH_MAIN, EIGHTEENTH_MAIN, NINETEENTH_MAIN, TWENTIETH_MAIN,
                TWENTY_FIRST_MAIN}
            and successor["run_id"] not in {
                ELEVENTH_RUN, TWELFTH_RUN, THIRTEENTH_RUN, FOURTEENTH_RUN, FIFTEENTH_RUN,
                SIXTEENTH_RUN, SEVENTEENTH_RUN, EIGHTEENTH_RUN, NINETEENTH_RUN, TWENTIETH_RUN,
                TWENTY_FIRST_RUN}, "continuation-twenty-first-replay")
    return value


def twenty_first_scope_sha256(value):
    retirement = value["retirement"]
    return ledger.digest(value | {"retirement": retirement | {"journal": {"path": retirement["journal"]["path"]}}})


def _validate_twenty_first_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_twenty_first", "previous_qualification", "retirement"})
    require(value["purpose"] == TWENTY_FIRST_REASON and ledger.digest(value["native_twenty_first"]) == TWENTY_FIRST_GRAPH,
            "continuation-twenty-first-history")
    previous = value["previous_qualification"]
    catalogue_identities = _validate_twentieth_qualification(previous)
    _validate_oci_retirement(value["retirement"], previous["catalogues"], TWENTY_FIRST_LEASE,
                             TWENTY_FIRST_RETAIN_UNTIL, verified_start=True, image_copy=True)
    require(twenty_first_scope_sha256(value) == TWENTY_FIRST_SCOPE_SHA256, "continuation-twenty-first-original-scope")
    return catalogue_identities


TWENTY_SECOND_MAIN = "aca24665c7d0e192974e1bb030737a349c6b70db"
TWENTY_SECOND_RUN = 45524987335
TWENTY_SECOND_CHECKS = (138909370840, 138915980555)
TWENTY_SECOND_GRAPH = "55a96b7e3b9dcfac74ac9cd03f513284e1ab50cd49c938e36b7e4b5f9519b43a"
TWENTY_SECOND_LEASE = "3a6f55b37532c7746a78a2a29c3db0fc"
TWENTY_SECOND_BOOTSTRAP = "502420989d2009201ec8b322672694f5a534ce9c46c99bb751f4e1c8f5a03c52"
TWENTY_SECOND_CLOSED_RECORD = "707b664499f8a9212a7a8f32f87483a239b4d10df5f5158997c9c123efd60cfe"
TWENTY_SECOND_ARCHIVE = "0ce3aaf67724e0884a1062199a669bb39350213b74a97f19537bbc18c14fda81"
TWENTY_SECOND_REAUTHORIZATION = "e9d87d24d91594267deae0f37bcbbb9c74833fb2df76625127dcfa0f2eb63e79"
TWENTY_SECOND_REASON = "terminal-original-push-after-verified-stopped-vm-cleanup"
TWENTY_SECOND_SUCCESSOR_REUSABLE = "b25236cc594fee06854ee524d6ab87004255b70f"
TWENTY_SECOND_SUCCESSOR_WORKFLOW = "9260545a21eedf0cfc9f96b71632ab2bb04426495b7576d55d6267864e652567"
TWENTY_THIRD_MAIN = "af5a45eca7e7dcaa85af8bea3e6d77c775fd8b9a"
TWENTY_THIRD_RUN = 45634151997
TWENTY_THIRD_CHECKS = (139281015107, 139292701192)
TWENTY_THIRD_GRAPH = "a1451e46b3b14ce6c483f90b00832628f76f9c1e20016ed757e0f25026f093e3"
TWENTY_THIRD_LEASE = "f4807b68239e49b717d0a77623f87e59"
TWENTY_THIRD_BOOTSTRAP = "e5f41df9ea92c3d75500a37521035b0a4799ca21ffd2afc42bf3fb511433ab28"
TWENTY_THIRD_CLOSED_RECORD = "f0af286786b57b7cc57c26414b5c2191fd6f3bb4ebf0f18645ce4c78d4151264"
TWENTY_THIRD_ARCHIVE = "e6fe210b504b20159991640dedbf2c27aa72f1368634b3cc6900e3af749eec01"
TWENTY_THIRD_TERMINAL = "fedc4d83c09e62091943f1486c9d4dcfee036460a2f19d8bf01c4b5a7307d249"
TWENTY_THIRD_QUALIFICATION = "d0a4256e5b4df12b39baf2570094ac94e8c5b49e7303b375146981f9295dd5fa"
TWENTY_THIRD_REASON = "terminal-original-push-after-native-vm-cleanup"
TWENTY_THIRD_SUCCESSOR_REUSABLE = "14c9a0a00f64da5b531e0236c871f6a4eee8444c"
TWENTY_THIRD_SUCCESSOR_WORKFLOW = "3e209cbf72d0bd33db1734490e9556235d4b1c5cbb93dfb0ad4514fed4f4ef25"


def twenty_second_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, NINETEENTH_SUCCESSOR_REUSABLE,
                                       TWENTY_SECOND_GRAPH, TWENTY_SECOND_CHECKS, TWENTY_SECOND_MAIN)


def twenty_third_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, TWENTY_SECOND_SUCCESSOR_REUSABLE,
                                       TWENTY_THIRD_GRAPH, TWENTY_THIRD_CHECKS, TWENTY_THIRD_MAIN)


def _validate_closed_vm_descriptor(value, workflow_sha256, reusable_sha, *, native_cleanup):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    engine_policy._hash(ref["sha256"])
    if native_cleanup:
        require(ref["sha256"] == TWENTY_THIRD_QUALIFICATION, "continuation-twenty-third-qualification")
    reason = TWENTY_THIRD_REASON if native_cleanup else TWENTY_SECOND_REASON
    predecessor = TWENTY_THIRD_MAIN if native_cleanup else TWENTY_SECOND_MAIN
    expected_workflow = TWENTY_THIRD_SUCCESSOR_WORKFLOW if native_cleanup else TWENTY_SECOND_SUCCESSOR_WORKFLOW
    expected_reusable = TWENTY_THIRD_SUCCESSOR_REUSABLE if native_cleanup else TWENTY_SECOND_SUCCESSOR_REUSABLE
    require(value["reason"] == reason, "continuation-closed-vm-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=predecessor, expected_workflow=expected_workflow,
        expected_reusable=expected_reusable, reason="continuation-closed-vm-successor")
    require(successor["source_sha"] not in {
                ELEVENTH_MAIN, TWELFTH_MAIN, THIRTEENTH_MAIN, FOURTEENTH_MAIN, FIFTEENTH_MAIN, SIXTEENTH_MAIN,
                SEVENTEENTH_MAIN, EIGHTEENTH_MAIN, NINETEENTH_MAIN, TWENTIETH_MAIN, TWENTY_FIRST_MAIN,
                TWENTY_SECOND_MAIN}
            and successor["run_id"] not in {
                ELEVENTH_RUN, TWELFTH_RUN, THIRTEENTH_RUN, FOURTEENTH_RUN, FIFTEENTH_RUN, SIXTEENTH_RUN,
                SEVENTEENTH_RUN, EIGHTEENTH_RUN, NINETEENTH_RUN, TWENTIETH_RUN, TWENTY_FIRST_RUN,
                TWENTY_SECOND_RUN}, "continuation-closed-vm-replay")
    if native_cleanup:
        require(successor["source_sha"] != TWENTY_THIRD_MAIN and successor["run_id"] != TWENTY_THIRD_RUN,
                "continuation-twenty-third-replay")
    return value


def _validate_twenty_second_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_twenty_second", "previous_qualification", "retirement"})
    require(value["purpose"] == TWENTY_SECOND_REASON
            and ledger.digest(value["native_twenty_second"]) == TWENTY_SECOND_GRAPH,
            "continuation-twenty-second-history")
    previous = value["previous_qualification"]
    identities = _validate_twenty_first_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
        "closed_record_sha256", "entries", "catalogues", "closure"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    closure = engine_policy._keys(retired["closure"], {"path", "sha256"})
    for locator in (bootstrap, bank, closure):
        engine_policy._path(locator["path"])
    for locator in (bootstrap, bank):
        engine_policy._integer(locator["device"], 1, 2**63 - 1)
        engine_policy._integer(locator["inode"], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    engine_policy._hash(closure["sha256"])
    require(bootstrap["sha256"] == TWENTY_SECOND_BOOTSTRAP
            and retired["closed_record_sha256"] == TWENTY_SECOND_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent
            and PurePosixPath(closure["path"]) ==
                PurePosixPath(bootstrap["path"]).with_name("c21-no-fixed-wait-cleanup-done.json"),
            "continuation-twenty-second-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


def _validate_twenty_third_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_twenty_third", "previous_qualification", "retirement"})
    require(ledger.digest(value) == TWENTY_THIRD_QUALIFICATION and value["purpose"] == TWENTY_THIRD_REASON
            and ledger.digest(value["native_twenty_third"]) == TWENTY_THIRD_GRAPH,
            "continuation-twenty-third-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 22, "continuation-twenty-third-previous-schema")
    identities = _validate_twenty_second_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        engine_policy._integer(locator["device"], 1, 2**63 - 1)
        engine_policy._integer(locator["inode"], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == TWENTY_THIRD_BOOTSTRAP
            and retired["closed_record_sha256"] == TWENTY_THIRD_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-twenty-third-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


def _validate_closed_vm_catalogues(retired, old_catalogues):
    entries = engine_policy._keys(retired["entries"], {"configuration", "intake"})
    require(set(retired["catalogues"]) == set(old_catalogues), "continuation-twenty-second-catalogues")
    for kind, catalogue in (("configuration", "native_run_configuration_catalogue"),
                            ("intake", "native_intake_catalogue")):
        entry = engine_policy._keys(entries[kind], {"name", "device", "inode", "receipt_sha256", "inventory_sha256"})
        for field in ("name", "receipt_sha256", "inventory_sha256"):
            engine_policy._hash(entry[field])
        engine_policy._integer(entry["device"], 1, 2**63 - 1)
        engine_policy._integer(entry["inode"], 1, 2**63 - 1)
        require(entry["name"] not in old_catalogues[catalogue]
                and retired["catalogues"][catalogue] ==
                    old_catalogues[catalogue] | {entry["name"]: entry["inventory_sha256"]},
                "continuation-twenty-second-catalogue-extension")


TWENTY_FOURTH_MAIN = "98157a078b130bc6daa61adb5bc76e17e4acac2c"
TWENTY_FOURTH_RUN = 45744340520
TWENTY_FOURTH_CHECKS = (139659621015, 139663517604)
TWENTY_FOURTH_GRAPH = "d878bbc303756474396a9c9542e13ac07e21df1f33c5c9c868628c3affe12007"
TWENTY_FOURTH_BOOTSTRAP = "67057bf660b69e44056e559b2182b07a4661a8ce8bbe508fff388e84d739fc95"
TWENTY_FOURTH_QUALIFICATION = "3faf1922825880df82c4fe244af13f71a87579e9d23a465c681fca8475f0e7b8"
TWENTY_FOURTH_REASON = "terminal-original-push-after-sealed-configuration-without-lease"
# Filled from the protected publication before this candidate ships.
TWENTY_FOURTH_SUCCESSOR_REUSABLE = "37a023a34f3d5e8d7b5f033c0caa06ae4f63c7f3"
TWENTY_FOURTH_SUCCESSOR_WORKFLOW = "5551752e1514190ca40fc17c7dee2f950e2f290241627c02cc97a3a32de1abb2"


def twenty_fourth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, TWENTY_THIRD_SUCCESSOR_REUSABLE,
                                       TWENTY_FOURTH_GRAPH, TWENTY_FOURTH_CHECKS, TWENTY_FOURTH_MAIN)


def _validate_twenty_fourth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == TWENTY_FOURTH_REASON and ref["sha256"] == TWENTY_FOURTH_QUALIFICATION,
            "continuation-twenty-fourth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=TWENTY_FOURTH_MAIN, expected_workflow=TWENTY_FOURTH_SUCCESSOR_WORKFLOW,
        expected_reusable=TWENTY_FOURTH_SUCCESSOR_REUSABLE, reason="continuation-twenty-fourth-successor")
    require(successor["source_sha"] != TWENTY_FOURTH_MAIN and successor["run_id"] > TWENTY_FOURTH_RUN,
            "continuation-twenty-fourth-replay")
    return value


def _validate_twenty_fourth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_twenty_fourth", "previous_qualification", "retirement"})
    require(value["purpose"] == TWENTY_FOURTH_REASON and ledger.digest(value) == TWENTY_FOURTH_QUALIFICATION
            and ledger.digest(value["native_twenty_fourth"]) == TWENTY_FOURTH_GRAPH,
            "continuation-twenty-fourth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 23, "continuation-twenty-fourth-previous-schema")
    identities = _validate_twenty_third_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "state_file_sha256", "device", "inode"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == TWENTY_FOURTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-twenty-fourth-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


TWENTY_FIFTH_MAIN = "e14d885efe872712030a144494b00df980acfa38"
TWENTY_FIFTH_RUN = 45786299482
TWENTY_FIFTH_CHECKS = (139797994663, 139807987143)
TWENTY_FIFTH_GRAPH = "7419656f4edbc4507557d13068a549e710d0179492e63d0a539ec8aad0088c53"
TWENTY_FIFTH_LEASE = "53cee9f417e8e69ba987c365ac027739"
TWENTY_FIFTH_BOOTSTRAP = "b48a02b15a282b671d7d7ef12b9d86fec8de654b1b9c1c2d47559763e00789e9"
TWENTY_FIFTH_CLOSED_RECORD = "8b14f7d003c0715b3b3a41cdf0b4b1a08c4eee02910b50760fef2f1694bfc3d9"
TWENTY_FIFTH_ARCHIVE = "9a6e9f60beb6934bc0a55d9bc1232eaca83188f93074b13e01e14ea4275de803"
TWENTY_FIFTH_TERMINAL = "a5de681b0ae22ab203925950bd7e376ed855c866f9555fb6c25fc253079676ae"
TWENTY_FIFTH_QUALIFICATION = "6f8f633a2308b1d5e05f0f24afa95d765f1978da5631cecd25f4a4a004e61b45"
TWENTY_FIFTH_REASON = "terminal-original-push-after-reconciled-owned-vm-cleanup"
# The local candidate cannot reserve a successor before its exact publication.
TWENTY_FIFTH_SUCCESSOR_REUSABLE = "ff6c4753af446077b1c0eedc3986c8b02bcb3159"
TWENTY_FIFTH_SUCCESSOR_WORKFLOW = "72a7a0a37a7f7b55c9205668faaa670f8cb66df26aecd480f0d5136cbae43993"


def twenty_fifth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, TWENTY_FOURTH_SUCCESSOR_REUSABLE,
                                       TWENTY_FIFTH_GRAPH, TWENTY_FIFTH_CHECKS, TWENTY_FIFTH_MAIN)


def _validate_twenty_fifth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == TWENTY_FIFTH_REASON and ref["sha256"] == TWENTY_FIFTH_QUALIFICATION,
            "continuation-twenty-fifth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=TWENTY_FIFTH_MAIN, expected_workflow=TWENTY_FIFTH_SUCCESSOR_WORKFLOW,
        expected_reusable=TWENTY_FIFTH_SUCCESSOR_REUSABLE, reason="continuation-twenty-fifth-successor")
    require(successor["source_sha"] != TWENTY_FIFTH_MAIN and successor["run_id"] > TWENTY_FIFTH_RUN,
            "continuation-twenty-fifth-replay")
    return value


def _validate_twenty_fifth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_twenty_fifth", "previous_qualification", "retirement"})
    require(value["purpose"] == TWENTY_FIFTH_REASON and ledger.digest(value) == TWENTY_FIFTH_QUALIFICATION
            and ledger.digest(value["native_twenty_fifth"]) == TWENTY_FIFTH_GRAPH,
            "continuation-twenty-fifth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 24, "continuation-twenty-fifth-previous-schema")
    identities = _validate_twenty_fourth_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == TWENTY_FIFTH_BOOTSTRAP
            and retired["closed_record_sha256"] == TWENTY_FIFTH_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-twenty-fifth-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


TWENTY_SIXTH_MAIN = "91f581f565ce21beb1b4ce3a59c71c8d332c951f"
TWENTY_SIXTH_RUN = 45835485677
TWENTY_SIXTH_CHECKS = (139969460344, 139980094233)
TWENTY_SIXTH_GRAPH = "4c06ef95134ed675ce609046a527dbab3164d0e58956c7549e564f852406b7bf"
TWENTY_SIXTH_LEASE = "c3cbfb0c56f1fee98d48f351226475a1"
TWENTY_SIXTH_BOOTSTRAP = "c8e7f398b90b30b7de247980fcadc4c751984a198e8552ff0a47cce94185fe67"
TWENTY_SIXTH_CLOSED_RECORD = "71ce45459438c94e989f24b60b969ec184d888d58698c73cf81c8a9b10bfdcbd"
TWENTY_SIXTH_ARCHIVE = "db3236db2009e2c83c33a69cf80966edcf28f988086c856087154d7052b44c17"
TWENTY_SIXTH_TERMINAL = "b53bec6aadd35164cdf3bb871797a6c3c2f5ae3a355be8925c5466c244e77e2c"
TWENTY_SIXTH_QUALIFICATION = "d35f77beaa1424f5ca4e5637ff0eb6168428f1d40412d333d3c411a44a9fb83d"
TWENTY_SIXTH_REASON = TWENTY_FIFTH_REASON
TWENTY_SIXTH_SUCCESSOR_REUSABLE = "0ee6d6410abaf5ceb8ceabeb5708ed2a1f112ade"
TWENTY_SIXTH_SUCCESSOR_WORKFLOW = "5461bdb0776899a271e5e251fd360737c95229c696860dc6002fc11c045f5421"


def twenty_sixth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, TWENTY_FIFTH_SUCCESSOR_REUSABLE,
                                       TWENTY_SIXTH_GRAPH, TWENTY_SIXTH_CHECKS, TWENTY_SIXTH_MAIN)


def _validate_twenty_sixth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    engine_policy._hash(TWENTY_SIXTH_SUCCESSOR_WORKFLOW)
    cell_contract._commit(TWENTY_SIXTH_SUCCESSOR_REUSABLE)
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == TWENTY_SIXTH_REASON and ref["sha256"] == TWENTY_SIXTH_QUALIFICATION,
            "continuation-twenty-sixth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=TWENTY_SIXTH_MAIN, expected_workflow=TWENTY_SIXTH_SUCCESSOR_WORKFLOW,
        expected_reusable=TWENTY_SIXTH_SUCCESSOR_REUSABLE, reason="continuation-twenty-sixth-successor")
    require(successor["source_sha"] != TWENTY_SIXTH_MAIN and successor["run_id"] > TWENTY_SIXTH_RUN,
            "continuation-twenty-sixth-replay")
    return value


def _validate_twenty_sixth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_twenty_sixth", "previous_qualification", "retirement"})
    require(value["purpose"] == TWENTY_SIXTH_REASON and ledger.digest(value) == TWENTY_SIXTH_QUALIFICATION
            and ledger.digest(value["native_twenty_sixth"]) == TWENTY_SIXTH_GRAPH,
            "continuation-twenty-sixth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 25, "continuation-twenty-sixth-previous-schema")
    identities = _validate_twenty_fifth_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == TWENTY_SIXTH_BOOTSTRAP
            and retired["closed_record_sha256"] == TWENTY_SIXTH_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-twenty-sixth-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


# Exact terminal source and unchanged, empty C26 bank, independently read on Runner01.
TWENTY_SEVENTH_MAIN = "462614f6c6f236383e51220828ee0b2d6af7d9c7"
TWENTY_SEVENTH_RUN = 45902045944
TWENTY_SEVENTH_CHECKS = (140194040525, 140194788856)
TWENTY_SEVENTH_GRAPH = "4ea2fae3d93b65fd85c98ba453c7a291cea8fff06ed19a52adb36652231cb37e"
TWENTY_SEVENTH_BOOTSTRAP = "44f416dc10660600813a172f41924071db07446e45378cd08031fea046afd000"
TWENTY_SEVENTH_QUALIFICATION = "0b604cb09cf45bf575686b74ea3ace157518e6dbd1cad11865f8b1a6c95f753d"
TWENTY_SEVENTH_REASON = "terminal-original-push-before-test-cell-configuration"

TWENTY_SEVENTH_SUCCESSOR_WORKFLOW = "ab4594da428e076f8ec74c318c79b60d9412a2c7683cc9442d5eb178eb09d908"
TWENTY_SEVENTH_SUCCESSOR_REUSABLE = "50f69a7c7705878eb84831516b9a3308faa6a3d3"


def twenty_seventh_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, TWENTY_SIXTH_SUCCESSOR_REUSABLE,
                                       TWENTY_SEVENTH_GRAPH, TWENTY_SEVENTH_CHECKS, TWENTY_SEVENTH_MAIN)


def _validate_twenty_seventh_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    engine_policy._hash(TWENTY_SEVENTH_SUCCESSOR_WORKFLOW)
    cell_contract._commit(TWENTY_SEVENTH_SUCCESSOR_REUSABLE)
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == TWENTY_SEVENTH_REASON and ref["sha256"] == TWENTY_SEVENTH_QUALIFICATION,
            "continuation-twenty-seventh-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=TWENTY_SEVENTH_MAIN, expected_workflow=TWENTY_SEVENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=TWENTY_SEVENTH_SUCCESSOR_REUSABLE, reason="continuation-twenty-seventh-successor")
    require(successor["source_sha"] != TWENTY_SEVENTH_MAIN and successor["run_id"] > TWENTY_SEVENTH_RUN,
            "continuation-twenty-seventh-replay")
    return value


def _validate_twenty_seventh_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_twenty_seventh", "previous_qualification",
                                "previous_bootstrap", "previous_bank"})
    require(value["purpose"] == TWENTY_SEVENTH_REASON and ledger.digest(value) == TWENTY_SEVENTH_QUALIFICATION
            and ledger.digest(value["native_twenty_seventh"]) == TWENTY_SEVENTH_GRAPH,
            "continuation-twenty-seventh-history")
    for field, digest in (("previous_bootstrap", "sha256"), ("previous_bank", "state_file_sha256")):
        pin = engine_policy._keys(value[field], {"path", "device", "inode", digest})
        engine_policy._path(pin["path"])
        engine_policy._hash(pin[digest])
        for coordinate in ("device", "inode"):
            engine_policy._integer(pin[coordinate], 1, 2**63 - 1)
    bootstrap, bank = value["previous_bootstrap"], value["previous_bank"]
    require(bootstrap["sha256"] == TWENTY_SEVENTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent
            and value["previous_qualification"]["schema"] == 26,
            "continuation-twenty-seventh-original-locators")
    return _validate_twenty_sixth_qualification(value["previous_qualification"])


TWENTY_EIGHTH_MAIN = "41c24d2b020d702d0009a1b0f0dd50d4c75c9477"
TWENTY_EIGHTH_RUN = 45937872330
TWENTY_EIGHTH_CHECKS = (140308673058, 140312065997)
TWENTY_EIGHTH_GRAPH = "d1ffd08bbdfd30ae32a8b4848e59cb75518ab441fbc6fa568777c358c3581e78"
TWENTY_EIGHTH_BOOTSTRAP = "e03df88784cb54bea30d56413807ab5c267e88908a919ba3d3617bf95ca2fbd9"
TWENTY_EIGHTH_QUALIFICATION = "bccfa576992f9b6e26d67d4e336d349107211af2c77b6317b3d94b58fb680064"
TWENTY_EIGHTH_REASON = "terminal-original-push-after-sealed-configuration-without-lease"
TWENTY_EIGHTH_SUCCESSOR_REUSABLE = "5b4222e1a8851a8c65f7974dc4c301698da5cf38"
TWENTY_EIGHTH_SUCCESSOR_WORKFLOW = "f1ff0264ca0406a78350c87de7b5d10c58a55a1d324b91e99e350c5e333a1462"


def twenty_eighth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, TWENTY_SEVENTH_SUCCESSOR_REUSABLE,
                                       TWENTY_EIGHTH_GRAPH, TWENTY_EIGHTH_CHECKS, TWENTY_EIGHTH_MAIN)


def _validate_twenty_eighth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == TWENTY_EIGHTH_REASON and ref["sha256"] == TWENTY_EIGHTH_QUALIFICATION,
            "continuation-twenty-eighth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=TWENTY_EIGHTH_MAIN, expected_workflow=TWENTY_EIGHTH_SUCCESSOR_WORKFLOW,
        expected_reusable=TWENTY_EIGHTH_SUCCESSOR_REUSABLE, reason="continuation-twenty-eighth-successor")
    require(successor["source_sha"] != TWENTY_EIGHTH_MAIN and successor["run_id"] > TWENTY_EIGHTH_RUN,
            "continuation-twenty-eighth-replay")
    return value


def _validate_twenty_eighth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_twenty_eighth", "previous_qualification", "retirement"})
    require(value["purpose"] == TWENTY_EIGHTH_REASON and ledger.digest(value) == TWENTY_EIGHTH_QUALIFICATION
            and ledger.digest(value["native_twenty_eighth"]) == TWENTY_EIGHTH_GRAPH,
            "continuation-twenty-eighth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 27, "continuation-twenty-eighth-previous-schema")
    identities = _validate_twenty_seventh_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "state_file_sha256", "device", "inode"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == TWENTY_EIGHTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-twenty-eighth-original-locators")
    _validate_closed_vm_catalogues(retired, previous["previous_qualification"]["retirement"]["catalogues"])
    return identities


TWENTY_NINTH_MAIN = "5f95e001877ed7141fb12dd939a40ee8bde84498"
TWENTY_NINTH_RUN = 46015079402
TWENTY_NINTH_CHECKS = (140564272230, 140570096209)
TWENTY_NINTH_GRAPH = "4e711a1676172ac1b2ef3612af42ec2bbe312e0e6c315efeee8b1a4466a0452f"
TWENTY_NINTH_BOOTSTRAP = "297edde08e43ab0e261dc014bafd3e45845ebf6e279b04f2fc3e62820cbee148"
TWENTY_NINTH_QUALIFICATION = "7b6a154f44043408f9281545658f3148a4fcd9040d4c06f8340639fe5886b6cc"
TWENTY_NINTH_LEASE = "ff356d2ced0d7c91577385820dad6611"
TWENTY_NINTH_REASON = "terminal-original-push-before-engine-with-retired-fence"
TWENTY_NINTH_SUCCESSOR_REUSABLE = "6461e64863cfb44a7b84852fce4eae428c516fda"
TWENTY_NINTH_SUCCESSOR_WORKFLOW = "7b336e0d42a2a335c8727bb8a6fcf0dccd1d9b1ea37064b013d1f0ced9d4d688"


def twenty_ninth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, TWENTY_EIGHTH_SUCCESSOR_REUSABLE,
                                       TWENTY_NINTH_GRAPH, TWENTY_NINTH_CHECKS, TWENTY_NINTH_MAIN)


def _validate_twenty_ninth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == TWENTY_NINTH_REASON and ref["sha256"] == TWENTY_NINTH_QUALIFICATION,
            "continuation-twenty-ninth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=TWENTY_NINTH_MAIN, expected_workflow=TWENTY_NINTH_SUCCESSOR_WORKFLOW,
        expected_reusable=TWENTY_NINTH_SUCCESSOR_REUSABLE, reason="continuation-twenty-ninth-successor")
    require(successor["source_sha"] != TWENTY_NINTH_MAIN and successor["run_id"] > TWENTY_NINTH_RUN,
            "continuation-twenty-ninth-replay")
    return value


def _validate_twenty_ninth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_twenty_ninth", "previous_qualification", "retirement"})
    require(value["purpose"] == TWENTY_NINTH_REASON and ledger.digest(value) == TWENTY_NINTH_QUALIFICATION
            and ledger.digest(value["native_twenty_ninth"]) == TWENTY_NINTH_GRAPH,
            "continuation-twenty-ninth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 28, "continuation-twenty-ninth-previous-schema")
    counts = _validate_twenty_eighth_qualification(previous)
    retirement = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank", "original_record",
                                                          "entries", "catalogues", "archive", "journals"})
    require(retirement["original_bootstrap"]["sha256"] == TWENTY_NINTH_BOOTSTRAP
            and retirement["original_record"]["lease_id"] == TWENTY_NINTH_LEASE,
            "continuation-twenty-ninth-original-scope")
    _validate_closed_vm_catalogues(retirement, previous["retirement"]["catalogues"])
    return counts


THIRTIETH_MAIN = "87e2542ed25827982daee69511fc3b83e4d63a43"
THIRTIETH_RUN = 46113301329
THIRTIETH_CHECKS = (140883385586, 140885231864)
THIRTIETH_GRAPH = "07e8c3e4d2a8f5d78e40b6d1e90af610f82d17db11228c7aa177fa007c6c0ce2"
THIRTIETH_BOOTSTRAP = "bcc2c60e200c5ba96cb0038be6b14255e103b815d871e6b5a28f0854a7eb6d3f"
THIRTIETH_QUALIFICATION = "62ad49691f3ff219d348e9a65901a388ff5bccd5f42afc59ebaf50861a01915b"
THIRTIETH_REASON = "terminal-original-push-with-unsealed-intake-and-no-lease"
THIRTIETH_SUCCESSOR_REUSABLE = "43ce7ecd39d2054b2e3f8e51606a253708016eb0"
THIRTIETH_SUCCESSOR_WORKFLOW = "358f6547e153707018db4af16b9e55272874b10220a0c40d1de0488232df3ee5"


def thirtieth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, TWENTY_NINTH_SUCCESSOR_REUSABLE,
                                       THIRTIETH_GRAPH, THIRTIETH_CHECKS, THIRTIETH_MAIN)


def _validate_thirtieth_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(THIRTIETH_SUCCESSOR_REUSABLE)
    engine_policy._hash(THIRTIETH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTIETH_REASON and ref["sha256"] == THIRTIETH_QUALIFICATION,
            "continuation-thirtieth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=THIRTIETH_MAIN, expected_workflow=THIRTIETH_SUCCESSOR_WORKFLOW,
        expected_reusable=THIRTIETH_SUCCESSOR_REUSABLE, reason="continuation-thirtieth-successor")
    require(successor["source_sha"] != THIRTIETH_MAIN and successor["run_id"] > THIRTIETH_RUN,
            "continuation-thirtieth-replay")
    return value


def _validate_thirtieth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirtieth", "previous_qualification", "retirement"})
    require(value["purpose"] == THIRTIETH_REASON and ledger.digest(value) == THIRTIETH_QUALIFICATION
            and ledger.digest(value["native_thirtieth"]) == THIRTIETH_GRAPH,
            "continuation-thirtieth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 29, "continuation-thirtieth-previous-schema")
    counts = _validate_twenty_ninth_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
                                                         "intake_prefix", "catalogues"})
    original = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "state_file_sha256", "device", "inode"})
    prefix = engine_policy._keys(retired["intake_prefix"], {"name", "device", "inode",
                                                            "intent_sha256", "inventory_sha256"})
    for locator in (original, bank):
        engine_policy._path(locator["path"])
    for locator in (original, bank, prefix):
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    for digest in (bank["state_file_sha256"], prefix["name"], prefix["intent_sha256"], prefix["inventory_sha256"]):
        engine_policy._hash(digest)
    require(original["sha256"] == THIRTIETH_BOOTSTRAP
            and PurePosixPath(original["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-thirtieth-original-locators")
    previous_catalogues = previous["retirement"]["catalogues"]
    intake = previous_catalogues["native_intake_catalogue"]
    require(prefix["name"] not in intake and retired["catalogues"] ==
            {**previous_catalogues, "native_intake_catalogue": {**intake, prefix["name"]: prefix["inventory_sha256"]}},
            "continuation-thirtieth-exact-prefix-extension")
    return counts


THIRTY_FIRST_MAIN = "25bd401d56395e468609ba89d8b2088a2aae9664"
THIRTY_FIRST_RUN = 46134831737
THIRTY_FIRST_CHECKS = (140949717319, 140954261015)
THIRTY_FIRST_GRAPH = "d56409469f622cccad93070c20eb32158b6220daf005b6fbbf0127259e712fcb"
THIRTY_FIRST_BOOTSTRAP = "f871f74653d506a0fb9c8d431d2c11a5b0c2831c7e8f34fd0dd39ec69a967b60"
THIRTY_FIRST_LEASE = "f1f4d6af8bef66293689bfef46505cfd"
THIRTY_FIRST_CLOSED_RECORD = "f81160842bb5e18113ef0bb60f942c67872bbc79404af51973ef4d9c0cea05a8"
THIRTY_FIRST_ARCHIVE = "f99a1d83dca3f1abc6308d6c2feab7c23708ec30ef52df0eca582bc0b89e2e93"
THIRTY_FIRST_TERMINAL = "dbb01c3ecaf539576ed53d96f6b67909e92ad1f1949ffe912455adfe026d858b"
THIRTY_FIRST_QUALIFICATION = "107cb01413f50751979fdc112cef000044f48c5c3dcaf5876b105ec908636fa9"
THIRTY_FIRST_REASON = "terminal-original-push-after-native-vm-cleanup"
THIRTY_FIRST_SUCCESSOR_REUSABLE = "2b453b8fc49e5d7a552b5eb17f1fd88e4b883438"
THIRTY_FIRST_SUCCESSOR_WORKFLOW = "597ce1c7ec0e978dfacf4cc3fff9ea96a84e4861143ff1b1e43c97f6ad644da1"


def thirty_first_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, THIRTIETH_SUCCESSOR_REUSABLE,
                                       THIRTY_FIRST_GRAPH, THIRTY_FIRST_CHECKS, THIRTY_FIRST_MAIN)


def _validate_thirty_first_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(THIRTY_FIRST_SUCCESSOR_REUSABLE)
    engine_policy._hash(THIRTY_FIRST_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTY_FIRST_REASON and ref["sha256"] == THIRTY_FIRST_QUALIFICATION,
            "continuation-thirty-first-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=THIRTY_FIRST_MAIN, expected_workflow=THIRTY_FIRST_SUCCESSOR_WORKFLOW,
        expected_reusable=THIRTY_FIRST_SUCCESSOR_REUSABLE, reason="continuation-thirty-first-successor")
    require(successor["source_sha"] != THIRTY_FIRST_MAIN and successor["run_id"] > THIRTY_FIRST_RUN,
            "continuation-thirty-first-replay")
    return value


def _validate_thirty_first_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirty_first", "previous_qualification", "retirement"})
    require(value["purpose"] == THIRTY_FIRST_REASON and ledger.digest(value) == THIRTY_FIRST_QUALIFICATION
            and ledger.digest(value["native_thirty_first"]) == THIRTY_FIRST_GRAPH,
            "continuation-thirty-first-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 30, "continuation-thirty-first-previous-schema")
    identities = _validate_thirtieth_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
                                                        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == THIRTY_FIRST_BOOTSTRAP
            and retired["closed_record_sha256"] == THIRTY_FIRST_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-thirty-first-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


THIRTY_SECOND_MAIN = "9acadd64b6378d376c9dfe89d9c5c1b449fdeee6"
THIRTY_SECOND_RUN = 46161392511
THIRTY_SECOND_CHECKS = (141031404334, 141033569413)
THIRTY_SECOND_GRAPH = "5a03a1dc072f268ee9c777f98b0c58b1c5133688e1adedfe0b6d761cc5f6c622"
THIRTY_SECOND_BOOTSTRAP = "59b182ee913a45e9302bf56e913eb2ca7362b2b60eb38c194974ba60d375827f"
THIRTY_SECOND_QUALIFICATION = "35aa009a77d93b3974bd45bbdc63ad001cb5d2caaaf987ad3e1ab137edb7b835"
THIRTY_SECOND_REASON = "terminal-original-push-after-sealed-intake-without-lease"
THIRTY_SECOND_SUCCESSOR_REUSABLE = "fd6390a56ad697555353cdcccfb50de8af256d49"
THIRTY_SECOND_SUCCESSOR_WORKFLOW = "bddce2557391bbf2161f68c1bc1e1ecc7177302b8c7ba2785ea9f0dbb5cf1279"


def thirty_second_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, THIRTY_FIRST_SUCCESSOR_REUSABLE,
                                       THIRTY_SECOND_GRAPH, THIRTY_SECOND_CHECKS, THIRTY_SECOND_MAIN)


def _validate_thirty_second_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(THIRTY_SECOND_SUCCESSOR_REUSABLE)
    engine_policy._hash(THIRTY_SECOND_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTY_SECOND_REASON and ref["sha256"] == THIRTY_SECOND_QUALIFICATION,
            "continuation-thirty-second-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=THIRTY_SECOND_MAIN, expected_workflow=THIRTY_SECOND_SUCCESSOR_WORKFLOW,
        expected_reusable=THIRTY_SECOND_SUCCESSOR_REUSABLE, reason="continuation-thirty-second-successor")
    require(successor["source_sha"] != THIRTY_SECOND_MAIN and successor["run_id"] > THIRTY_SECOND_RUN,
            "continuation-thirty-second-replay")
    return value


def _validate_thirty_second_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirty_second", "previous_qualification",
                                "previous_bootstrap", "previous_bank", "sealed_intake", "catalogues"})
    require(value["purpose"] == THIRTY_SECOND_REASON and ledger.digest(value) == THIRTY_SECOND_QUALIFICATION
            and ledger.digest(value["native_thirty_second"]) == THIRTY_SECOND_GRAPH,
            "continuation-thirty-second-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 31, "continuation-thirty-second-previous-schema")
    identities = _validate_thirty_first_qualification(previous)
    _validate_sealed_intake_only_catalogues(value, previous["retirement"]["catalogues"], "continuation-thirty-second")
    bootstrap, bank = value["previous_bootstrap"], value["previous_bank"]
    require(bootstrap["sha256"] == THIRTY_SECOND_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-thirty-second-original-locators")
    return identities


THIRTY_THIRD_MAIN = "d8d53f28d22aa7de9393d35db0a8ab219450d4c2"
THIRTY_THIRD_RUN = 46192081880
THIRTY_THIRD_CHECKS = (141127396165, 141131781803)
THIRTY_THIRD_GRAPH = "44e8cff2ae593345f037f74e596fbbd9984415df6ff8aeebe18b42d9b6a3d37e"
THIRTY_THIRD_BOOTSTRAP = "59c998f57ed99ba7b485a347e3512b48d4b4b2fc50618badd9ecb2b8718b9bee"
THIRTY_THIRD_LEASE = "543c1d9c48a4e23077d8f08a329f8f61"
THIRTY_THIRD_CLOSED_RECORD = "583fe00d82bee2822d72ab856c173b991e1067adc825254425c7403da693170a"
THIRTY_THIRD_ARCHIVE = "acfafb28a8a2a5a3501403218791765e20481e3530387ba159ca7ba0b6caba1b"
THIRTY_THIRD_TERMINAL = "29ac14be8186d089727655443791da701be8d1ee46f6323364d0f6985f58397c"
THIRTY_THIRD_QUALIFICATION = "97f10bc57e776dbc03e8f8dd5bd1edfee381ad028ca4734cfa56bf0c09149e85"
THIRTY_THIRD_REASON = "terminal-original-push-after-native-vm-cleanup"
THIRTY_THIRD_SUCCESSOR_REUSABLE = "e7e78982b817fdcee1046a17b24923fc52d02fc5"
THIRTY_THIRD_SUCCESSOR_WORKFLOW = "1fd1c8424b0fba1cf15a2ed8665f02539cd6520fb235cabfafb0d35fb4acb1d2"


def thirty_third_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, THIRTY_SECOND_SUCCESSOR_REUSABLE,
                                       THIRTY_THIRD_GRAPH, THIRTY_THIRD_CHECKS, THIRTY_THIRD_MAIN)


def _validate_thirty_third_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(THIRTY_THIRD_SUCCESSOR_REUSABLE)
    engine_policy._hash(THIRTY_THIRD_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTY_THIRD_REASON and ref["sha256"] == THIRTY_THIRD_QUALIFICATION,
            "continuation-thirty-third-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=THIRTY_THIRD_MAIN, expected_workflow=THIRTY_THIRD_SUCCESSOR_WORKFLOW,
        expected_reusable=THIRTY_THIRD_SUCCESSOR_REUSABLE, reason="continuation-thirty-third-successor")
    require(successor["source_sha"] != THIRTY_THIRD_MAIN and successor["run_id"] > THIRTY_THIRD_RUN,
            "continuation-thirty-third-replay")
    return value


def _validate_thirty_third_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirty_third", "previous_qualification", "retirement"})
    require(value["purpose"] == THIRTY_THIRD_REASON and ledger.digest(value) == THIRTY_THIRD_QUALIFICATION
            and ledger.digest(value["native_thirty_third"]) == THIRTY_THIRD_GRAPH,
            "continuation-thirty-third-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 32, "continuation-thirty-third-previous-schema")
    identities = _validate_thirty_second_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
                                                        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == THIRTY_THIRD_BOOTSTRAP
            and retired["closed_record_sha256"] == THIRTY_THIRD_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-thirty-third-original-locators")
    _validate_closed_vm_catalogues(retired, previous["catalogues"])
    return identities


THIRTY_FOURTH_MAIN = "068cd546f58ff6f4cf3a5a5685e85ce066911650"
THIRTY_FOURTH_RUN = 46216409028
THIRTY_FOURTH_CHECKS = (141203503476, 141208941105)
THIRTY_FOURTH_GRAPH = "af98b0eb72f5129a6bd80cd06d1845dcf1c9cfef61df00e48add732ea01232c1"
THIRTY_FOURTH_BOOTSTRAP = "07b8d703883ca457fb27a9f2872d64269e9b8a699f92a9dd6d3536cc57c91681"
THIRTY_FOURTH_LEASE = "0a30eb498ebc724f110fb6c3f616372e"
THIRTY_FOURTH_CLOSED_RECORD = "f993cc47b8eb2ec66b100e4ee18ae003fd20e93085b5e33e6a89f141044948b4"
THIRTY_FOURTH_ARCHIVE = "819ace281cbbb2685e0189e2d1bfb1bbcddb88f054b7d95ed1ef82e0b0d7f0bc"
THIRTY_FOURTH_TERMINAL = "7fc0c39ccb49e7f026c98c11282994e748138681f35e531b44c3004ea13810fc"
THIRTY_FOURTH_QUALIFICATION = "35b695cd3db1dd553f2b5185a45b2134842e045c4b518d7bf643f156e242286b"
THIRTY_FOURTH_REASON = "terminal-original-push-after-native-vm-cleanup"
THIRTY_FOURTH_SUCCESSOR_REUSABLE = "af3d24a59de1e71222c9212748b4d143319a45c4"
THIRTY_FOURTH_SUCCESSOR_WORKFLOW = "3d5d1c625cad4ee0f057c53b1436152efecfe260094346439597fb5532c0e126"


def thirty_fourth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, THIRTY_THIRD_SUCCESSOR_REUSABLE,
                                       THIRTY_FOURTH_GRAPH, THIRTY_FOURTH_CHECKS, THIRTY_FOURTH_MAIN)


def _validate_thirty_fourth_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(THIRTY_FOURTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(THIRTY_FOURTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTY_FOURTH_REASON and ref["sha256"] == THIRTY_FOURTH_QUALIFICATION,
            "continuation-thirty-fourth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=THIRTY_FOURTH_MAIN, expected_workflow=THIRTY_FOURTH_SUCCESSOR_WORKFLOW,
        expected_reusable=THIRTY_FOURTH_SUCCESSOR_REUSABLE, reason="continuation-thirty-fourth-successor")
    require(successor["source_sha"] != THIRTY_FOURTH_MAIN and successor["run_id"] > THIRTY_FOURTH_RUN,
            "continuation-thirty-fourth-replay")
    return value


def _validate_thirty_fourth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirty_fourth", "previous_qualification", "retirement"})
    require(value["purpose"] == THIRTY_FOURTH_REASON and ledger.digest(value) == THIRTY_FOURTH_QUALIFICATION
            and ledger.digest(value["native_thirty_fourth"]) == THIRTY_FOURTH_GRAPH,
            "continuation-thirty-fourth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 33, "continuation-thirty-fourth-previous-schema")
    identities = _validate_thirty_third_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
                                                        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == THIRTY_FOURTH_BOOTSTRAP
            and retired["closed_record_sha256"] == THIRTY_FOURTH_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-thirty-fourth-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


THIRTY_FIFTH_MAIN = "949fc8d2296cc9f434b7d30626c5bb0353538116"
THIRTY_FIFTH_RUN = 46238480487
THIRTY_FIFTH_CHECKS = (141271737230, 141274770331)
THIRTY_FIFTH_GRAPH = "14c688c73f1903ccde5f1962e0d0fdbd0d6c87e71ca6b16701793715a37d7147"
THIRTY_FIFTH_BOOTSTRAP = "0bd6d9c7c7537dbb4258692cc25a2fbbb72eea28d9b83d6e9b85cd41684880c7"
THIRTY_FIFTH_QUALIFICATION = "3e60ededb9087b80a2646832f4227af8e81e3c590fa72afa857b5f7c8373fe9e"
THIRTY_FIFTH_REASON = "terminal-original-push-before-native-intake"
# Set the exact protected Validation revision and caller digest before release.
THIRTY_FIFTH_SUCCESSOR_REUSABLE = "9b63c37c75278e28469d58bc681acc10df1926be"
THIRTY_FIFTH_SUCCESSOR_WORKFLOW = "877d25a193e594948ad09b1092eee1e33ef754c12204da05182c3ae8aa7472aa"


def thirty_fifth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, THIRTY_FOURTH_SUCCESSOR_REUSABLE,
                                       THIRTY_FIFTH_GRAPH, THIRTY_FIFTH_CHECKS, THIRTY_FIFTH_MAIN)


def _validate_thirty_fifth_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(THIRTY_FIFTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(THIRTY_FIFTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTY_FIFTH_REASON and ref["sha256"] == THIRTY_FIFTH_QUALIFICATION,
            "continuation-thirty-fifth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=THIRTY_FIFTH_MAIN, expected_workflow=THIRTY_FIFTH_SUCCESSOR_WORKFLOW,
        expected_reusable=THIRTY_FIFTH_SUCCESSOR_REUSABLE, reason="continuation-thirty-fifth-successor")
    require(successor["source_sha"] != THIRTY_FIFTH_MAIN and successor["run_id"] > THIRTY_FIFTH_RUN,
            "continuation-thirty-fifth-replay")
    return value


def _validate_thirty_fifth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirty_fifth", "previous_qualification", "retirement"})
    require(value["purpose"] == THIRTY_FIFTH_REASON and ledger.digest(value) == THIRTY_FIFTH_QUALIFICATION
            and ledger.digest(value["native_thirty_fifth"]) == THIRTY_FIFTH_GRAPH,
            "continuation-thirty-fifth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 34, "continuation-thirty-fifth-previous-schema")
    identities = _validate_thirty_fourth_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == THIRTY_FIFTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-thirty-fifth-original-locators")
    require(retired["catalogues"] == previous["retirement"]["catalogues"],
            "continuation-thirty-fifth-no-native-intake")
    return identities


THIRTY_SIXTH_MAIN = "9f140a5f2cc6c50d49da791513c46b5ede56b3f9"
THIRTY_SIXTH_RUN = 46270222989
THIRTY_SIXTH_CHECKS = (141371523793, 141376728108)
THIRTY_SIXTH_GRAPH = "0ae76b41d5524429c1ea4f5c83b3bfbaea6250315c68fed0639bf81bc7fb6661"
THIRTY_SIXTH_BOOTSTRAP = "cfadb949eeb0e23ea8f82e1afe9f0ec6b2ef7da195bdc5cf55026108b2b00ef0"
THIRTY_SIXTH_QUALIFICATION = "225e4bcc8b49155e8f051c4abbe2ec5b983ce088aa1a5d8121eda34ce0519f8c"
THIRTY_SIXTH_REASON = "terminal-original-push-after-sealed-configuration-without-lease"
THIRTY_SIXTH_SUCCESSOR_REUSABLE = "98419337ff98b24931850e42923fcd46ecfa843c"
THIRTY_SIXTH_SUCCESSOR_WORKFLOW = "6d17a66a3890736b75b6a60d97a79f97541c1448b529d27c70769a351b1fc5e1"


def thirty_sixth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, THIRTY_FIFTH_SUCCESSOR_REUSABLE,
                                       THIRTY_SIXTH_GRAPH, THIRTY_SIXTH_CHECKS, THIRTY_SIXTH_MAIN)


def _validate_thirty_sixth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTY_SIXTH_REASON and ref["sha256"] == THIRTY_SIXTH_QUALIFICATION,
            "continuation-thirty-sixth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=THIRTY_SIXTH_MAIN, expected_workflow=THIRTY_SIXTH_SUCCESSOR_WORKFLOW,
        expected_reusable=THIRTY_SIXTH_SUCCESSOR_REUSABLE, reason="continuation-thirty-sixth-successor")
    require(successor["source_sha"] != THIRTY_SIXTH_MAIN and successor["run_id"] > THIRTY_SIXTH_RUN,
            "continuation-thirty-sixth-replay")
    return value


def _validate_thirty_sixth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirty_sixth", "previous_qualification", "retirement"})
    require(value["purpose"] == THIRTY_SIXTH_REASON and ledger.digest(value) == THIRTY_SIXTH_QUALIFICATION
            and ledger.digest(value["native_thirty_sixth"]) == THIRTY_SIXTH_GRAPH,
            "continuation-thirty-sixth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 35, "continuation-thirty-sixth-previous-schema")
    identities = _validate_thirty_fifth_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "state_file_sha256", "device", "inode"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == THIRTY_SIXTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-thirty-sixth-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


THIRTY_SEVENTH_MAIN = "b4d1127e8d0a06f191ab9db418ab974b42921f55"
THIRTY_SEVENTH_RUN = 46303434633
THIRTY_SEVENTH_CHECKS = (141473607802,)
THIRTY_SEVENTH_SKIPPED = (141474568283, 141474585906, 141474606429, 141474607431, 141474607441)
THIRTY_SEVENTH_GRAPH = "868f2bd050c8fe2030d758ff8e42b8136fef6f9539af2dec4e79952e9162b696"
THIRTY_SEVENTH_BOOTSTRAP = "51db9d4c22688ea7abd7f91a30fbe1b244e82a77bfd7dd61a2bd06c3389baacd"
THIRTY_SEVENTH_QUALIFICATION = "f4553cf4a17664a8aaa2942ddaa24717befce8540cb37dfd5e4a6f5ad6baf9e4"
THIRTY_SEVENTH_REASON = "terminal-tiny-failure-before-runner01-native-intake"
THIRTY_SEVENTH_SUCCESSOR_REUSABLE = "f2435f70bcc3a896b5ca36618db7d8cb8f8d6b97"
THIRTY_SEVENTH_SUCCESSOR_WORKFLOW = "432a927aecfac3d85cf4902ce36d7da3664c227adc5b9f0516f6f4b4561fb697"


def thirty_seventh_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(run, inventory, checks, THIRTY_SIXTH_SUCCESSOR_REUSABLE,
                                       THIRTY_SEVENTH_GRAPH, THIRTY_SEVENTH_CHECKS, THIRTY_SEVENTH_MAIN,
                                       job_count=20)
    terminal = graph["run"]
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (THIRTY_SEVENTH_RUN, 1, THIRTY_SEVENTH_MAIN, "push", "main", "completed", "failure"),
            "continuation-thirty-seventh-native-terminal")
    rows = {row["id"]: row for row in graph["jobs"]}
    tiny = rows[THIRTY_SEVENTH_CHECKS[0]]
    require((tiny["runner_id"], tiny["runner_group_id"], tiny["status"], tiny["conclusion"])
            == (81, 5, "completed", "failure"), "continuation-thirty-seventh-tiny-failure")
    require(set(THIRTY_SEVENTH_SKIPPED) <= set(rows)
            and all((rows[j]["status"], rows[j]["conclusion"], rows[j]["runner_id"], rows[j]["runner_group_id"])
                    == ("completed", "skipped", None, None) for j in THIRTY_SEVENTH_SKIPPED)
            and all(row["status"] == "completed" and row["runner_id"] != 78 and row["runner_group_id"] != 8
                    for row in rows.values()), "continuation-thirty-seventh-no-runner01-jobs")
    return graph


def _validate_thirty_seventh_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(THIRTY_SEVENTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(THIRTY_SEVENTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTY_SEVENTH_REASON and ref["sha256"] == THIRTY_SEVENTH_QUALIFICATION,
            "continuation-thirty-seventh-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=THIRTY_SEVENTH_MAIN, expected_workflow=THIRTY_SEVENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=THIRTY_SEVENTH_SUCCESSOR_REUSABLE, reason="continuation-thirty-seventh-successor")
    require(successor["source_sha"] != THIRTY_SEVENTH_MAIN and successor["run_id"] > THIRTY_SEVENTH_RUN,
            "continuation-thirty-seventh-replay")
    return value


def _validate_thirty_seventh_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirty_seventh", "previous_qualification", "retirement"})
    require(value["purpose"] == THIRTY_SEVENTH_REASON and ledger.digest(value) == THIRTY_SEVENTH_QUALIFICATION
            and ledger.digest(value["native_thirty_seventh"]) == THIRTY_SEVENTH_GRAPH,
            "continuation-thirty-seventh-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 36, "continuation-thirty-seventh-previous-schema")
    identities = _validate_thirty_sixth_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == THIRTY_SEVENTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-thirty-seventh-original-locators")
    require(retired["catalogues"] == previous["retirement"]["catalogues"],
            "continuation-thirty-seventh-no-native-intake")
    return identities


THIRTY_EIGHTH_MAIN = "de0b7d70ddc9f365d1b875dcdaa9370e764c84c1"
THIRTY_EIGHTH_RUN = 46325136298
THIRTY_EIGHTH_CHECKS = (141544127832, 141550368205)
THIRTY_EIGHTH_GRAPH = "ada745bb20b6fbc580dc81ce6823716cdb3ca8b8052e79d348ac76a82b924aa9"
THIRTY_EIGHTH_BOOTSTRAP = "0738f4252a5093a88b62e691a6b1cd4e1ae61b47bbc5a02a7c72fa65f2fd646c"
THIRTY_EIGHTH_LEASE = "0a1036d5f8898b70c0d2903751219795"
THIRTY_EIGHTH_CLOSED_RECORD = "90451300b429ce4effa2444be1e42778e7f15fcceb213e7977984edf91cc3a20"
THIRTY_EIGHTH_ARCHIVE = "1e84a14d784f2aa1e3127a605fe980cabd670b28e71d36eb32a3ff50e1be8d3b"
THIRTY_EIGHTH_TERMINAL = "24c0cf137430f889b035e98a089c8e1f96e6e92d4b3d6694a4fc14702a3c4cbc"
THIRTY_EIGHTH_QUALIFICATION = "781550c25dab4039e9385acc8d542c9c4446222e41e1a558385235aea3bca57e"
THIRTY_EIGHTH_REASON = "terminal-original-push-after-native-vm-cleanup"
THIRTY_EIGHTH_SUCCESSOR_REUSABLE = "d9b9aede8a89ce3eb1537b01ffd62972e1226280"
THIRTY_EIGHTH_SUCCESSOR_WORKFLOW = "aa38b1c49ba8afd784eacedda2d04a9fb3fd41fa6ed79ccabf8b8ea911b72e05"


def thirty_eighth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, THIRTY_SEVENTH_SUCCESSOR_REUSABLE,
                                       THIRTY_EIGHTH_GRAPH, THIRTY_EIGHTH_CHECKS, THIRTY_EIGHTH_MAIN)


def _validate_thirty_eighth_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(THIRTY_EIGHTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(THIRTY_EIGHTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTY_EIGHTH_REASON and ref["sha256"] == THIRTY_EIGHTH_QUALIFICATION,
            "continuation-thirty-eighth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=THIRTY_EIGHTH_MAIN, expected_workflow=THIRTY_EIGHTH_SUCCESSOR_WORKFLOW,
        expected_reusable=THIRTY_EIGHTH_SUCCESSOR_REUSABLE, reason="continuation-thirty-eighth-successor")
    require(successor["source_sha"] != THIRTY_EIGHTH_MAIN and successor["run_id"] > THIRTY_EIGHTH_RUN,
            "continuation-thirty-eighth-replay")
    return value


def _validate_thirty_eighth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirty_eighth", "previous_qualification", "retirement"})
    require(value["purpose"] == THIRTY_EIGHTH_REASON and ledger.digest(value) == THIRTY_EIGHTH_QUALIFICATION
            and ledger.digest(value["native_thirty_eighth"]) == THIRTY_EIGHTH_GRAPH,
            "continuation-thirty-eighth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 37, "continuation-thirty-eighth-previous-schema")
    identities = _validate_thirty_seventh_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
                                                        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == THIRTY_EIGHTH_BOOTSTRAP
            and retired["closed_record_sha256"] == THIRTY_EIGHTH_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-thirty-eighth-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities

THIRTY_NINTH_MAIN = "2c0c0e793ad293cc87caf1d326fa6314138cde5a"
THIRTY_NINTH_RUN = 46402282355
THIRTY_NINTH_CHECKS = (141795664209, 141799229342)
THIRTY_NINTH_GRAPH = "7c8a1ca9bd6d7c522c72ff30cbc5731a50066428213250398d4a4a7f4c11ead7"
THIRTY_NINTH_BOOTSTRAP = "a18173958ad0d7bc3d33bd58a48392f9548e74851b886b8d595a0c6994876b2f"
THIRTY_NINTH_QUALIFICATION = "23e4c30fb40f456622a47346eb4d648490cf12d57eae8b615f366d59aa73adbb"
THIRTY_NINTH_REASON = "terminal-original-push-after-sealed-intake-without-lease"
THIRTY_NINTH_SUCCESSOR_REUSABLE = "488b2fef50dd36e4020c4a59b33289ecf0f101a4"
THIRTY_NINTH_SUCCESSOR_WORKFLOW = "70f0e8235e6ba6a457b6450bbe00ff1751567a07b8df15aa72d86b1aaa9f421c"


def thirty_ninth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, THIRTY_EIGHTH_SUCCESSOR_REUSABLE,
                                       THIRTY_NINTH_GRAPH, THIRTY_NINTH_CHECKS, THIRTY_NINTH_MAIN)


def _validate_thirty_ninth_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(THIRTY_NINTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(THIRTY_NINTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == THIRTY_NINTH_REASON and ref["sha256"] == THIRTY_NINTH_QUALIFICATION,
            "continuation-thirty-ninth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=THIRTY_NINTH_MAIN, expected_workflow=THIRTY_NINTH_SUCCESSOR_WORKFLOW,
        expected_reusable=THIRTY_NINTH_SUCCESSOR_REUSABLE, reason="continuation-thirty-ninth-successor")
    require(successor["source_sha"] != THIRTY_NINTH_MAIN and successor["run_id"] > THIRTY_NINTH_RUN,
            "continuation-thirty-ninth-replay")
    return value


def _validate_thirty_ninth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_thirty_ninth", "previous_qualification",
                                "previous_bootstrap", "previous_bank", "sealed_intake", "catalogues"})
    require(value["purpose"] == THIRTY_NINTH_REASON and ledger.digest(value) == THIRTY_NINTH_QUALIFICATION
            and ledger.digest(value["native_thirty_ninth"]) == THIRTY_NINTH_GRAPH,
            "continuation-thirty-ninth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 38, "continuation-thirty-ninth-previous-schema")
    identities = _validate_thirty_eighth_qualification(previous)
    _validate_sealed_intake_only_catalogues(value, previous["retirement"]["catalogues"], "continuation-thirty-ninth")
    bootstrap, bank = value["previous_bootstrap"], value["previous_bank"]
    require(bootstrap["sha256"] == THIRTY_NINTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-thirty-ninth-original-locators")
    return identities


FORTIETH_MAIN = "2db7fb14e69b76643e166f38682c70a63d8e9d3f"
FORTIETH_RUN = 46468601804
FORTIETH_CHECKS = (142032758682, 142045193488)
FORTIETH_GRAPH = "c57cffea3649ccd9dc2aef6ff860801b8f34ef732ec281b1bca3d688837f15b1"
FORTIETH_BOOTSTRAP = "ad09fc9e724d0d82290c2edb0a582ada4e60e4a28c9e6e88e7aa2fae14bf3d63"
FORTIETH_QUALIFICATION = "6f93075b6e5da0ca1be5393427699788893cfdb618d297938dbf972aa32a0589"
FORTIETH_LEASE = "5f98b063f09a042078409d175f7e969b"
FORTIETH_REASON = "terminal-original-vm-failure-after-host-fence-with-separate-retirement"


def fortieth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, THIRTY_NINTH_SUCCESSOR_REUSABLE,
                                       FORTIETH_GRAPH, FORTIETH_CHECKS, FORTIETH_MAIN)


def _validate_fortieth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_fortieth", "previous_qualification", "retirement"})
    require(value["purpose"] == FORTIETH_REASON and ledger.digest(value) == FORTIETH_QUALIFICATION
            and ledger.digest(value["native_fortieth"]) == FORTIETH_GRAPH, "continuation-fortieth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 39, "continuation-fortieth-previous-schema")
    identities = _validate_thirty_ninth_qualification(previous)
    retirement = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank", "original_record",
                                                          "entries", "catalogues", "archive", "journals"})
    require(retirement["original_bootstrap"]["sha256"] == FORTIETH_BOOTSTRAP
            and retirement["original_record"]["lease_id"] == FORTIETH_LEASE,
            "continuation-fortieth-original-scope")
    _validate_closed_vm_catalogues(retirement, previous["catalogues"])
    return identities


FORTIETH_SUCCESSOR_REUSABLE = "ffe0b95fbe55e007bbf26c5f1ed1e8d056999b94"
FORTIETH_SUCCESSOR_WORKFLOW = "738bcc7001d5b730f9860a00f7c8e11a53d4c85ef285c216cdfb9c3efb7b802b"


def _validate_fortieth_descriptor(value, workflow_sha256, reusable_sha):
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == FORTIETH_REASON and ref["sha256"] == FORTIETH_QUALIFICATION,
            "continuation-fortieth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=FORTIETH_MAIN, expected_workflow=FORTIETH_SUCCESSOR_WORKFLOW,
        expected_reusable=FORTIETH_SUCCESSOR_REUSABLE, reason="continuation-fortieth-successor")
    require(successor["source_sha"] != FORTIETH_MAIN and successor["run_id"] > FORTIETH_RUN,
            "continuation-fortieth-replay")
    return value


FORTY_FIRST_MAIN = "f8c7554b3eccf17df1c99585efc01bacbe88cbc7"
FORTY_FIRST_RUN = 46535913779
FORTY_FIRST_CHECKS = (142265958774, 142275532830)
FORTY_FIRST_GRAPH = "71da0c1c30af70e86f9caee87bd394b8a0518d5fc2450bec0d2d846a81743e8b"
FORTY_FIRST_BOOTSTRAP = "6214266e00ffc45c68937947ba0122f4da91e7da1064e30354cbb035e21c8f60"
FORTY_FIRST_LEASE = "d4188595c257ccc5f8a5710fa6cf3dd6"
FORTY_FIRST_CLOSED_RECORD = "3b247e074f3fa83397f951be4526a35af754009a227bf746f4b4830bf7442445"
FORTY_FIRST_ARCHIVE = "17251fafd446fac43d50f8b5be9f9f557fb2f75f1bc010fb8208d7ba90e6733b"
FORTY_FIRST_TERMINAL = "b98385d33e5bbf180cfb9b5064677365fab5aa13b35c116b0b986937657fc366"
FORTY_FIRST_QUALIFICATION = "da013e5c0b8620e57b6d262ab833bb52e803a228e1a4d889ad054bdbe814e866"
FORTY_FIRST_REASON = "terminal-original-push-after-native-vm-cleanup"
FORTY_FIRST_SUCCESSOR_REUSABLE = "f866ae1a948e66f49118027ff6ccbaa064f67a62"
FORTY_FIRST_SUCCESSOR_WORKFLOW = "37e473d3ec341d12bb631b20ffbb3029c4d271a9577ba3a70ec5836517196fec"


def forty_first_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FORTIETH_SUCCESSOR_REUSABLE,
                                       FORTY_FIRST_GRAPH, FORTY_FIRST_CHECKS, FORTY_FIRST_MAIN)


def _validate_forty_first_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(FORTY_FIRST_SUCCESSOR_REUSABLE)
    engine_policy._hash(FORTY_FIRST_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == FORTY_FIRST_REASON and ref["sha256"] == FORTY_FIRST_QUALIFICATION,
            "continuation-forty-first-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=FORTY_FIRST_MAIN, expected_workflow=FORTY_FIRST_SUCCESSOR_WORKFLOW,
        expected_reusable=FORTY_FIRST_SUCCESSOR_REUSABLE, reason="continuation-forty-first-successor")
    require(successor["source_sha"] != FORTY_FIRST_MAIN and successor["run_id"] > FORTY_FIRST_RUN,
            "continuation-forty-first-replay")
    return value


def _validate_forty_first_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_forty_first", "previous_qualification", "retirement"})
    require(value["purpose"] == FORTY_FIRST_REASON and ledger.digest(value) == FORTY_FIRST_QUALIFICATION
            and ledger.digest(value["native_forty_first"]) == FORTY_FIRST_GRAPH,
            "continuation-forty-first-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 40, "continuation-forty-first-previous-schema")
    identities = _validate_fortieth_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
                                                        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == FORTY_FIRST_BOOTSTRAP
            and retired["closed_record_sha256"] == FORTY_FIRST_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-forty-first-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


FORTY_SECOND_MAIN = "e327278a00912d275e734833de85a01cc2555f2c"
FORTY_SECOND_RUN = 46576284284
FORTY_SECOND_CHECKS = (142402838386, 142405428807)
FORTY_SECOND_GRAPH = "0d784f4927cb7a4b4d77612bc7de28a6f1f2a3a7f3b5560866cd4a668f4ede66"
FORTY_SECOND_BOOTSTRAP = "de5c35af108286a9b4cacafd88283e5b64d8b8ba8304bfcf1b0a386be3a26344"
FORTY_SECOND_QUALIFICATION = "5fc07d6e289f06ab7f82e05f460c3d8f686d871e61cba33a0b4b6186b4e6d32d"
FORTY_SECOND_REASON = "terminal-original-push-before-native-intake"
# Set the exact protected Validation revision and caller digest before release.
FORTY_SECOND_SUCCESSOR_REUSABLE = "2f262da9a31fc4d787ec5be74001daba7feeb06d"
FORTY_SECOND_SUCCESSOR_WORKFLOW = "2fca9791d1182a677a0ca0f5bcb3995ba735ddad9a58f66281962da652feebb7"


def forty_second_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FORTY_FIRST_SUCCESSOR_REUSABLE,
                                       FORTY_SECOND_GRAPH, FORTY_SECOND_CHECKS, FORTY_SECOND_MAIN)


def _validate_forty_second_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(FORTY_SECOND_SUCCESSOR_REUSABLE)
    engine_policy._hash(FORTY_SECOND_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == FORTY_SECOND_REASON and ref["sha256"] == FORTY_SECOND_QUALIFICATION,
            "continuation-forty-second-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=FORTY_SECOND_MAIN, expected_workflow=FORTY_SECOND_SUCCESSOR_WORKFLOW,
        expected_reusable=FORTY_SECOND_SUCCESSOR_REUSABLE, reason="continuation-forty-second-successor")
    require(successor["source_sha"] != FORTY_SECOND_MAIN and successor["run_id"] > FORTY_SECOND_RUN,
            "continuation-forty-second-replay")
    return value


def _validate_forty_second_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_forty_second", "previous_qualification", "retirement"})
    require(value["purpose"] == FORTY_SECOND_REASON and ledger.digest(value) == FORTY_SECOND_QUALIFICATION
            and ledger.digest(value["native_forty_second"]) == FORTY_SECOND_GRAPH,
            "continuation-forty-second-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 41, "continuation-forty-second-previous-schema")
    identities = _validate_forty_first_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == FORTY_SECOND_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-forty-second-original-locators")
    require(retired["catalogues"] == previous["retirement"]["catalogues"],
            "continuation-forty-second-no-native-intake")
    return identities


FORTY_THIRD_MAIN = "c84283d05ec04bdee94ebf71093903d88dbc0a23"
FORTY_THIRD_RUN = 46649327392
FORTY_THIRD_CHECKS = (142657123900, 142667409419)
FORTY_THIRD_GRAPH = "fd4c47a228e887a6491139b54d1b339b3e65c3c5b19f9eca7b48310e2b23797b"
FORTY_THIRD_BOOTSTRAP = "c1275e4cdf9030dd1abe16f83aaa2f43e9e5d7b75580fbe329bb6c722354fc20"
FORTY_THIRD_LEASE = "09934b7cfc60c727d73f4a02b61e685d"
FORTY_THIRD_CLOSED_RECORD = "2bf4c157c9e1d468f6a04c2c833576cdf7c8117ac65b9ec63ae139beabdcc830"
FORTY_THIRD_ARCHIVE = "1c3792047a30fa28435cae605f52ca724532c7fce741a04054b2fc145cc96bbb"
FORTY_THIRD_TERMINAL = "80fcb7c40e36442c6197d858ed42b53ee16553409bc907c692dfad00e36e8fc3"
FORTY_THIRD_QUALIFICATION = "007c13237615f0df57cc3a7e9d988ad9ab5d5cf19780a4d59a8fb2985edcd784"
FORTY_THIRD_REASON = "terminal-original-push-after-native-vm-cleanup"
FORTY_THIRD_SUCCESSOR_REUSABLE = "8e2254fca9174addba2c73133ee3f1844bc55181"
FORTY_THIRD_SUCCESSOR_WORKFLOW = "56bb0e36b1d02eccb757a840c1ff130bb71b814f5bb2ebd3ad7925582796c8db"


def forty_third_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FORTY_SECOND_SUCCESSOR_REUSABLE,
                                       FORTY_THIRD_GRAPH, FORTY_THIRD_CHECKS, FORTY_THIRD_MAIN)


def _validate_forty_third_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(FORTY_THIRD_SUCCESSOR_REUSABLE)
    engine_policy._hash(FORTY_THIRD_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == FORTY_THIRD_REASON and ref["sha256"] == FORTY_THIRD_QUALIFICATION,
            "continuation-forty-third-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=FORTY_THIRD_MAIN, expected_workflow=FORTY_THIRD_SUCCESSOR_WORKFLOW,
        expected_reusable=FORTY_THIRD_SUCCESSOR_REUSABLE, reason="continuation-forty-third-successor")
    require(successor["source_sha"] != FORTY_THIRD_MAIN and successor["run_id"] > FORTY_THIRD_RUN,
            "continuation-forty-third-replay")
    return value


def _validate_forty_third_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_forty_third", "previous_qualification", "retirement"})
    require(value["purpose"] == FORTY_THIRD_REASON and ledger.digest(value) == FORTY_THIRD_QUALIFICATION
            and ledger.digest(value["native_forty_third"]) == FORTY_THIRD_GRAPH,
            "continuation-forty-third-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 42, "continuation-forty-third-previous-schema")
    identities = _validate_forty_second_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
                                                        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == FORTY_THIRD_BOOTSTRAP
            and retired["closed_record_sha256"] == FORTY_THIRD_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-forty-third-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


FORTY_FOURTH_MAIN = "30054e9409b7a32175ccde30411319b456b1f5e9"
FORTY_FOURTH_RUN = 46780641462
FORTY_FOURTH_CHECKS = (143122162199, 143221720226)
FORTY_FOURTH_GRAPH = "52189bf94c255e70b6c6841d81bde600722b992d91bb6090ab6e3c6afec947b2"
FORTY_FOURTH_BOOTSTRAP = "5b6099cfa3615a40924983c9b84332563a2f518460e1738dfde7c719bbbd47eb"
FORTY_FOURTH_LEASE = "a19f42883d4e9c4013ec83e3649f55a5"
FORTY_FOURTH_CLOSED_RECORD = "ba162138dc5ac5435f6feddc16a422614fb578598932d5a9294d0b3e64372dc7"
FORTY_FOURTH_ARCHIVE = "9ea83f95715db08d95f18201ccf8fbc98a48471c1b6dfa1297920375aefa74d5"
FORTY_FOURTH_TERMINAL = "8e89cb5f15faf1f6891fae68ddd13dcc0c38fef426ba207c0cf2aa6bf89d6bc0"
FORTY_FOURTH_QUALIFICATION = "60cfe0fcdcbc82b62cebe9e5f408947f5ad3a9497a0e2a969f9c6887db715c05"
FORTY_FOURTH_REASON = "terminal-original-push-after-native-vm-cleanup"
FORTY_FOURTH_SUCCESSOR_REUSABLE = "3ac6b17022fbc317d0bbbb0107088ff76f0a59cc"
FORTY_FOURTH_SUCCESSOR_WORKFLOW = "208a3e2a2598ad1058d1d0d75bc6b5e2f8740499a003aa935d739fddbf4265aa"


def forty_fourth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FORTY_THIRD_SUCCESSOR_REUSABLE,
                                       FORTY_FOURTH_GRAPH, FORTY_FOURTH_CHECKS, FORTY_FOURTH_MAIN)


def _validate_forty_fourth_descriptor(value, workflow_sha256, reusable_sha):
    cell_contract._commit(FORTY_FOURTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FORTY_FOURTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == FORTY_FOURTH_REASON and ref["sha256"] == FORTY_FOURTH_QUALIFICATION,
            "continuation-forty-fourth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=FORTY_FOURTH_MAIN, expected_workflow=FORTY_FOURTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FORTY_FOURTH_SUCCESSOR_REUSABLE, reason="continuation-forty-fourth-successor")
    require(successor["source_sha"] != FORTY_FOURTH_MAIN and successor["run_id"] > FORTY_FOURTH_RUN,
            "continuation-forty-fourth-replay")
    return value


def _validate_forty_fourth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_forty_fourth", "previous_qualification", "retirement"})
    require(value["purpose"] == FORTY_FOURTH_REASON and ledger.digest(value) == FORTY_FOURTH_QUALIFICATION
            and ledger.digest(value["native_forty_fourth"]) == FORTY_FOURTH_GRAPH,
            "continuation-forty-fourth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 43, "continuation-forty-fourth-previous-schema")
    identities = _validate_forty_third_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
                                                        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == FORTY_FOURTH_BOOTSTRAP
            and retired["closed_record_sha256"] == FORTY_FOURTH_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-forty-fourth-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


FORTY_FIFTH_MAIN = "acbefa91bec7eb71de5a17fce81fbc92222340cd"
FORTY_FIFTH_RUN = 46869592573
FORTY_FIFTH_CHECKS = (143425789999, 143443555171)
FORTY_FIFTH_SEALED_GRAPH = "8fc7ca584d4472d425ed8ed0c246704cf32a47a28f62ddee63a6fb35f588c8bd"
FORTY_FIFTH_FINAL_GRAPH = "4118c8bc94cbf0f1f5a225e6d4f5cf7c26bed1dce641412e639569494570ff8c"
FORTY_FIFTH_NATIVE_EVIDENCE = "9cf374638736d2d45933d9b099c8cae357d13309cc57f7f1da5add5423afe63c"
FORTY_FIFTH_BOOTSTRAP = "0b55c1a2cd4637dc2bacf03deaa313a7ac401e34a402bdf6f1522bcd738c729e"
FORTY_FIFTH_LEASE = "23f97271afe7d7df5766eb6c254069b6"
FORTY_FIFTH_CLOSED_RECORD = "18d3661b0b368846f2fef2114a662946d481007380745f1e06d07fbbccf02793"
FORTY_FIFTH_ARCHIVE = "611d1afe22727ffd4dba76b9ad9c9ed8986dca1f573f4047d361c00474558a0b"
FORTY_FIFTH_TERMINAL = "629bd25669b7ac413f68f12f640b19506fc5b84858e1ba2e95f94f84ea60822d"
FORTY_FIFTH_QUALIFICATION = "d370fcddaab2361c7bd49ae408ca3fd0263327eb4a39b0ad563287c0ea317d49"
FORTY_FIFTH_REASON = "terminal-original-push-after-native-vm-cleanup"
FORTY_FIFTH_SUCCESSOR_REUSABLE = "3f84ddf3b3d99725ebe03ac00415007c5dab3ede"
# Include the closed C44 Main predecessor in all three C45 operating guards.
# Verify against the frozen protected Supplementary workflow before publication.
FORTY_FIFTH_SUCCESSOR_WORKFLOW = "976bc16c496e3afef261b727b43534fb5b600ddccb8f69306f9a2ef991275cb6"


def forty_fifth_native_projection(run, inventory, checks):
    """Project only the final C44 provider graph, never recreate its sealed snapshot."""
    return _terminal_native_projection(run, inventory, checks, FORTY_FOURTH_SUCCESSOR_REUSABLE,
                                       FORTY_FIFTH_FINAL_GRAPH, FORTY_FIFTH_CHECKS, FORTY_FIFTH_MAIN)


def _validate_forty_fifth_descriptor(value, workflow_sha256, reusable_sha):
    require(type(FORTY_FIFTH_SUCCESSOR_REUSABLE) is str
            and type(FORTY_FIFTH_SUCCESSOR_WORKFLOW) is str,
            "continuation-forty-fifth-successor-unpublished")
    cell_contract._commit(FORTY_FIFTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FORTY_FIFTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == FORTY_FIFTH_REASON and ref["sha256"] == FORTY_FIFTH_QUALIFICATION,
            "continuation-forty-fifth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=FORTY_FIFTH_MAIN, expected_workflow=FORTY_FIFTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FORTY_FIFTH_SUCCESSOR_REUSABLE, reason="continuation-forty-fifth-successor")
    require(successor["source_sha"] != FORTY_FIFTH_MAIN and successor["run_id"] > FORTY_FIFTH_RUN,
            "continuation-forty-fifth-replay")
    return value


def _validate_forty_fifth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_forty_fifth", "previous_qualification", "retirement"})
    native = engine_policy._keys(value["native_forty_fifth"], {"sealed_terminal", "final_graph"})
    terminal = engine_policy._keys(native["sealed_terminal"], {
        "schema", "repository", "repository_id", "run_id", "run_attempt", "job_id", "check_run_id",
        "source_sha", "controller_sha", "cell_sha256", "conclusion", "completed_at", "observed_at",
        "native_sha256",
    })
    require(value["purpose"] == FORTY_FIFTH_REASON and ledger.digest(value) == FORTY_FIFTH_QUALIFICATION
            and ledger.digest(native) == FORTY_FIFTH_NATIVE_EVIDENCE
            and ledger.digest(native["sealed_terminal"]) == FORTY_FIFTH_TERMINAL
            and ledger.digest(native["final_graph"]) == FORTY_FIFTH_FINAL_GRAPH
            and terminal["native_sha256"] == FORTY_FIFTH_SEALED_GRAPH
            and (terminal["schema"], terminal["repository"], terminal["repository_id"], terminal["run_id"],
                 terminal["run_attempt"], terminal["job_id"], terminal["check_run_id"], terminal["source_sha"],
                 terminal["controller_sha"], terminal["conclusion"]) ==
                (1, "ltn-it/ansible-collection-supplementary", 1103407173, FORTY_FIFTH_RUN, 1,
                 FORTY_FIFTH_CHECKS[0], FORTY_FIFTH_CHECKS[0], FORTY_FIFTH_MAIN,
                 FORTY_FOURTH_SUCCESSOR_REUSABLE, "failure"),
            "continuation-forty-fifth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 44, "continuation-forty-fifth-previous-schema")
    identities = _validate_forty_fourth_qualification(previous)
    retired = engine_policy._keys(value["retirement"], {"original_bootstrap", "original_bank",
                                                        "closed_record_sha256", "entries", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == FORTY_FIFTH_BOOTSTRAP
            and retired["closed_record_sha256"] == FORTY_FIFTH_CLOSED_RECORD
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-forty-fifth-original-locators")
    _validate_closed_vm_catalogues(retired, previous["retirement"]["catalogues"])
    return identities


# Historical terminal C45 source.  It remains part of the closed qualification
# even when GitHub has to publish a later protected delivery candidate.
FORTY_SIXTH_MAIN = "94c11a345ccfec6a230ba155370d638f83adf1a4"
FORTY_SIXTH_RUN = 47496623673
FORTY_SIXTH_CHECKS = (145603020855, 145608644175)
FORTY_SIXTH_GRAPH = "bc852cd4b6a96ffdf0879d023c8a8288c4ef61841bb05e06a9baec256224d7dd"
FORTY_SIXTH_BOOTSTRAP = "b97060f5a1ba0ffefe9e5ea78e2b077132b139c6f4854704e02d7dfab46600a3"
FORTY_SIXTH_QUALIFICATION = "f9a329cef10b4716bb6a0d74b51861dd568779402cc011afa17e91f91ddc7180"
FORTY_SIXTH_REASON = "terminal-original-push-after-sealed-intake-without-lease"
# Publish the C46 successor only from the exact immediate delivery predecessor,
# with the protected Validation controller and frozen Supplementary caller.
# This delivery pin is deliberately separate from the historical terminal C45
# source above.
FORTY_SIXTH_DELIVERY_MAIN = "3092105ce8c7d069837d76f5943fb6441b76609c"
FORTY_SIXTH_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FORTY_SIXTH_SUCCESSOR_WORKFLOW = "2867999711ebd8863ad839e87e54e1dcfed8f17c69f6b9f267304732981adbbf"


def forty_sixth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FORTY_FIFTH_SUCCESSOR_REUSABLE,
                                       FORTY_SIXTH_GRAPH, FORTY_SIXTH_CHECKS, FORTY_SIXTH_MAIN)


def _validate_forty_sixth_descriptor(value, workflow_sha256, reusable_sha):
    require(type(FORTY_SIXTH_DELIVERY_MAIN) is str
            and type(FORTY_SIXTH_SUCCESSOR_REUSABLE) is str
            and type(FORTY_SIXTH_SUCCESSOR_WORKFLOW) is str,
            "continuation-forty-sixth-successor-unpublished")
    cell_contract._commit(FORTY_SIXTH_DELIVERY_MAIN)
    cell_contract._commit(FORTY_SIXTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FORTY_SIXTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == FORTY_SIXTH_REASON and ref["sha256"] == FORTY_SIXTH_QUALIFICATION,
            "continuation-forty-sixth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=FORTY_SIXTH_DELIVERY_MAIN, expected_workflow=FORTY_SIXTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FORTY_SIXTH_SUCCESSOR_REUSABLE, reason="continuation-forty-sixth-successor")
    require(successor["source_sha"] != FORTY_SIXTH_DELIVERY_MAIN
            and successor["run_id"] > FORTY_SIXTH_RUN,
            "continuation-forty-sixth-replay")
    return value


def _validate_forty_sixth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_forty_sixth", "previous_qualification",
                                "previous_bootstrap", "previous_bank", "sealed_intake", "catalogues"})
    require(value["purpose"] == FORTY_SIXTH_REASON and ledger.digest(value) == FORTY_SIXTH_QUALIFICATION
            and ledger.digest(value["native_forty_sixth"]) == FORTY_SIXTH_GRAPH,
            "continuation-forty-sixth-history")
    previous = value["previous_qualification"]
    require(previous["schema"] == 45, "continuation-forty-sixth-previous-schema")
    identities = _validate_forty_fifth_qualification(previous)
    _validate_sealed_intake_only_catalogues(value, previous["retirement"]["catalogues"],
                                            "continuation-forty-sixth")
    bootstrap, bank = value["previous_bootstrap"], value["previous_bank"]
    require(bootstrap["sha256"] == FORTY_SIXTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-forty-sixth-original-locators")
    return identities


# C47 completed its real Heavy cell and removed every owned resource, but the
# native record-upload client stopped before its first durable upload intent.
# This is deliberately not a new qualification and not a custody archive: C46
# remains the last qualified history.  The separate immutable document binds
# the failed delivery and can be consumed only by the next protected push.
FORTY_SEVENTH_MAIN = "189f555fc19479d1d04e54ee145f5eea6d551daf"
FORTY_SEVENTH_RUN = 47591220755
FORTY_SEVENTH_CHECKS = (145900606921, 145915965989)
FORTY_SEVENTH_GRAPH = "814e603f6d6513f8dc6dc2942ef8b79f207908d5431cf66a6a9d7b444c10e333"
FORTY_SEVENTH_FAILED_DELIVERY = "502eb01da320f7b38e88a086e49ce216c73ad350191d6bfe17e9d026110b230d"
FORTY_SEVENTH_REASON = "failed-delivery-before-upload"
FORTY_SEVENTH_BOOTSTRAP = "c9a9c39174f777cff3a0cb56dfdf508784332b1a888b9a8c4d1da4ff7bba6e93"
FORTY_SEVENTH_LEASE = "802231c096945593da6f1ef64c7d5322"
FORTY_SEVENTH_CLOSED_RECORD = "b797679e5281f1167513a56fdc98ac779166a4ed8832065b28ae6cee1f5e34d7"
FORTY_SEVENTH_TERMINAL = "963f831b9e2b1465dd5d2bee5ff2085c482d6992b3cc809b08a37b5786779653"
FORTY_SEVENTH_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FORTY_SEVENTH_SUCCESSOR_WORKFLOW = "7fc2f99afd1fee752ac1c6b5005038b0d01a609b03887ba268056f2752811be7"


def forty_seventh_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FORTY_SEVENTH_SUCCESSOR_REUSABLE,
                                       FORTY_SEVENTH_GRAPH, FORTY_SEVENTH_CHECKS,
                                       FORTY_SEVENTH_MAIN)


def _validate_forty_seventh_descriptor(value, workflow_sha256, reusable_sha):
    require(type(FORTY_SEVENTH_MAIN) is str
            and type(FORTY_SEVENTH_SUCCESSOR_REUSABLE) is str
            and type(FORTY_SEVENTH_SUCCESSOR_WORKFLOW) is str,
            "continuation-forty-seventh-successor-unpublished")
    cell_contract._commit(FORTY_SEVENTH_MAIN)
    cell_contract._commit(FORTY_SEVENTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FORTY_SEVENTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "failed_delivery", "successor"})
    qualification = engine_policy._keys(value["qualification"], {"path", "sha256"})
    failed = engine_policy._keys(value["failed_delivery"], {"path", "sha256"})
    for ref in (qualification, failed):
        engine_policy._path(ref["path"]); engine_policy._hash(ref["sha256"])
    require(value["reason"] == FORTY_SEVENTH_REASON
            and qualification["sha256"] == FORTY_SIXTH_QUALIFICATION
            and failed["sha256"] == FORTY_SEVENTH_FAILED_DELIVERY,
            "continuation-forty-seventh-delivery-binding")
    successor = value["successor"]
    _validate_pinned_operating_successor(successor, workflow_sha256, reusable_sha,
        first_parent=FORTY_SEVENTH_MAIN, expected_workflow=FORTY_SEVENTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FORTY_SEVENTH_SUCCESSOR_REUSABLE,
        reason="continuation-forty-seventh-successor")
    require(successor["source_sha"] != FORTY_SEVENTH_MAIN
            and successor["run_id"] > FORTY_SEVENTH_RUN,
            "continuation-forty-seventh-replay")
    return value


def validate_forty_seventh_failed_delivery(value):
    """Validate the immutable official C47 failure document, never a success grant."""
    engine_policy._keys(value, {"schema", "state", "previous_qualification_sha256",
                                "native_forty_seventh", "origin", "raw_capture"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == FORTY_SEVENTH_REASON
            and value["previous_qualification_sha256"] == FORTY_SIXTH_QUALIFICATION
            and ledger.digest(value) == FORTY_SEVENTH_FAILED_DELIVERY
            and ledger.digest(value["native_forty_seventh"]) == FORTY_SEVENTH_GRAPH,
            "continuation-forty-seventh-failed-delivery")
    graph = value["native_forty_seventh"]
    require(graph["run"]["id"] == FORTY_SEVENTH_RUN
            and graph["run"]["head_sha"] == FORTY_SEVENTH_MAIN
            and graph["run"]["run_attempt"] == 1
            and graph["run"]["event"] == "push" and graph["run"]["conclusion"] == "failure"
            and len(graph["jobs"]) == 24
            and {row["id"] for row in graph["jobs"]} >= set(FORTY_SEVENTH_CHECKS),
            "continuation-forty-seventh-native-graph")
    origin = engine_policy._keys(value["origin"], {"bootstrap", "bank", "lease", "entries"})
    bootstrap = engine_policy._keys(origin["bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(origin["bank"], {"path", "device", "inode", "state_file_sha256",
                                                     "state_file_device", "state_file_inode"})
    lease = engine_policy._keys(origin["lease"], {"id", "state", "closed_record_sha256", "cell_sha256",
        "native_terminal_sha256", "native_sha256", "effect_count", "cleanup_pair_count",
        "engine_start", "upload_state"})
    require(bootstrap == {
                "path": "/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/"
                        "oidc-config-successor-0172e91d0bfa4ddfb4a8ebb7e0d41277/bootstrap.json",
                "sha256": FORTY_SEVENTH_BOOTSTRAP, "device": 64517, "inode": 2127800}
            and bank == {
                "path": "/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/"
                        "oidc-config-successor-0172e91d0bfa4ddfb4a8ebb7e0d41277/ledger",
                "device": 64517, "inode": 2127796,
                "state_file_sha256": "3d6bf3ec1fbcb0fa286b3913d1b6aa8d20b191b470e527c9af3c8c686fdb7032",
                "state_file_device": 64517, "state_file_inode": 2129972},
            "continuation-forty-seventh-original-locators")
    entries = engine_policy._keys(origin["entries"], {"configuration", "intake"})
    for entry in entries.values():
        engine_policy._keys(entry, {"name", "device", "inode", "receipt_sha256", "inventory_sha256"})
        engine_policy._hash(entry["name"]); engine_policy._hash(entry["receipt_sha256"])
        engine_policy._hash(entry["inventory_sha256"])
        require(type(entry["device"]) is int and entry["device"] > 0
                and type(entry["inode"]) is int and entry["inode"] > 0,
                "continuation-forty-seventh-original-entry")
    require(entries["configuration"]["name"] != entries["intake"]["name"],
            "continuation-forty-seventh-original-entry")
    engine_start = engine_policy._keys(lease["engine_start"],
        {"capture_sha256", "exit_sha256", "evidence_sha256", "exit_code", "signal"})
    upload = engine_policy._keys(lease["upload_state"], {"custody_present", "capture_receipt_sha256",
        "upload_verification", "uploaded_evidence", "upload_transport"})
    require(lease["id"] == FORTY_SEVENTH_LEASE and lease["state"] == "closed"
            and lease["closed_record_sha256"] == FORTY_SEVENTH_CLOSED_RECORD
            and lease["cell_sha256"] == "36c80c2c77408973a8c2bc2a2623c5721e7dd0fd1f51b4eb13958b1c6a69c986"
            and lease["native_terminal_sha256"] == FORTY_SEVENTH_TERMINAL
            and lease["native_sha256"] == "76624596498f63e7a8f3ca3d2161ba816b2806e2953e88fe7c3fa3434972bc03"
            and lease["effect_count"] == 28 and lease["cleanup_pair_count"] == 9
            and engine_start == {
                "capture_sha256": "8015a4d62c3dc981e950bde96253a5ea57844796dcc60a7d6d9e9ba7320281af",
                "exit_sha256": "1f31504bceade89c81952cbafcbf3b0e0a2c181703b545c7e30a9bb38602b23d",
                "evidence_sha256": "d757ec1b71ffe78ba0deeb628cdc2c981f23e67376a38710ee99e6a8da6a539b",
                "exit_code": 0, "signal": None}
            and upload["custody_present"] is True
            and all(upload[key] is None for key in ("capture_receipt_sha256", "upload_verification",
                                                     "uploaded_evidence", "upload_transport")),
            "continuation-forty-seventh-closed-record-binding")
    raw = engine_policy._keys(value["raw_capture"], {"sha256", "receipt_sha256", "size",
        "source_manifest_sha256", "execution_passed", "root_finalization", "release_eligible"})
    require(raw == {
        "sha256": "c9c92cd128dbb3d1b8e1b3a1b293573a28bac4d2883adf0c612a887c526877cc",
        "receipt_sha256": "9b3e6f7a0b6e1a278d014dde3ed795e2708634b9d82d7aaea54bb6128223f846",
        "size": 85397,
        "source_manifest_sha256": "f4ff0df288b2e3bf6be42f237fe7bbdee07b4fd1faa0314ae7623d65e6f03fec",
        "execution_passed": True, "root_finalization": "pending", "release_eligible": False},
        "continuation-forty-seventh-raw-capture")
    return value


# C48 reached only the sealed intake.  No configuration, lease or host effect
# exists.  Preserve the qualified C46 history and the separate C47 failed-
# delivery document, then extend that exact effective catalogue by one intake.
FORTY_EIGHTH_MAIN = "2dcaf832d96796261f25ebdf49706057198f5090"
FORTY_EIGHTH_RUN = 47682241987
FORTY_EIGHTH_CHECKS = (146188105992, 146193211176)
FORTY_EIGHTH_GRAPH = "bd9bac86df429ac93bbbbec1500ece0bef319a569b967135693b165e2689bbcf"
FORTY_EIGHTH_BOOTSTRAP = "0e634290b30412b833cbe3aa1d03293c0af8b95daeaec1c951a88e18f507c926"
FORTY_EIGHTH_QUALIFICATION = "ea5ff3d469f3d41abddcecfda093f9c2cb4bbd37846617d8ffb886158305b8dd"
FORTY_EIGHTH_REASON = "terminal-original-push-after-sealed-intake-without-lease"
FORTY_EIGHTH_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FORTY_EIGHTH_DELIVERY_MAIN = FORTY_EIGHTH_MAIN
FORTY_EIGHTH_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
# Exact projected protected Supplementary caller: only the three C48 predecessor
# guards change, and its ancestry starts at FORTY_EIGHTH_DELIVERY_MAIN.
FORTY_EIGHTH_SUCCESSOR_WORKFLOW = "6c58d334638212bdb19429136154959ce70815adf7b697044c7ce9455eb24e54"


def forty_eighth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FORTY_EIGHTH_REUSABLE,
                                       FORTY_EIGHTH_GRAPH, FORTY_EIGHTH_CHECKS,
                                       FORTY_EIGHTH_MAIN)


def _validate_forty_eighth_descriptor(value, workflow_sha256, reusable_sha):
    require(type(FORTY_EIGHTH_DELIVERY_MAIN) is str
            and type(FORTY_EIGHTH_SUCCESSOR_REUSABLE) is str
            and type(FORTY_EIGHTH_SUCCESSOR_WORKFLOW) is str,
            "continuation-forty-eighth-successor-unpublished")
    cell_contract._commit(FORTY_EIGHTH_DELIVERY_MAIN)
    cell_contract._commit(FORTY_EIGHTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FORTY_EIGHTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(value["reason"] == FORTY_EIGHTH_REASON
            and ref["sha256"] == FORTY_EIGHTH_QUALIFICATION,
            "continuation-forty-eighth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(
        successor, workflow_sha256, reusable_sha,
        first_parent=FORTY_EIGHTH_DELIVERY_MAIN,
        expected_workflow=FORTY_EIGHTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FORTY_EIGHTH_SUCCESSOR_REUSABLE,
        reason="continuation-forty-eighth-successor")
    require(successor["source_sha"] != FORTY_EIGHTH_DELIVERY_MAIN
            and successor["run_id"] > FORTY_EIGHTH_RUN,
            "continuation-forty-eighth-replay")
    return value


def forty_eighth_previous_catalogues(previous, failed):
    """Project C46 plus the exact two C47 entries, without reading host state."""
    require(type(previous) is dict and previous.get("schema") == 46,
            "continuation-forty-eighth-previous-schema")
    validate_forty_seventh_failed_delivery(failed)
    require(failed["previous_qualification_sha256"] == ledger.digest(previous),
            "continuation-forty-eighth-previous-chain")
    engine_policy._keys(previous["catalogues"],
                        {"native_intake_catalogue", "native_run_configuration_catalogue"})
    rows = {kind: dict(previous["catalogues"][kind]) for kind in previous["catalogues"]}
    for kind, entry_kind in (("native_intake_catalogue", "intake"),
                             ("native_run_configuration_catalogue", "configuration")):
        entry = failed["origin"]["entries"][entry_kind]
        require(entry["name"] not in rows[kind],
                "continuation-forty-eighth-previous-entry-replay")
        rows[kind][entry["name"]] = entry["inventory_sha256"]
    return rows


def _validate_forty_eighth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_forty_eighth",
                                "previous_qualification", "previous_failed_delivery",
                                "previous_bootstrap", "previous_bank", "sealed_intake",
                                "catalogues"})
    require(type(value["schema"]) is int and value["schema"] == 48
            and value["purpose"] == FORTY_EIGHTH_REASON
            and ledger.digest(value) == FORTY_EIGHTH_QUALIFICATION
            and ledger.digest(value["native_forty_eighth"]) == FORTY_EIGHTH_GRAPH,
            "continuation-forty-eighth-history")
    previous = value["previous_qualification"]
    identities = _validate_forty_sixth_qualification(previous)
    old = forty_eighth_previous_catalogues(previous, value["previous_failed_delivery"])
    _validate_sealed_intake_only_catalogues(value, old, "continuation-forty-eighth")
    bootstrap, bank = value["previous_bootstrap"], value["previous_bank"]
    require(bootstrap["sha256"] == FORTY_EIGHTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-forty-eighth-original-locators")
    return identities


# C49 reached a real Heavy VM and exited its engine successfully, but the
# native job failed before capture or upload.  It must first be closed through
# retained custody and the ordinary Root finalizer.  Only the resulting exact
# immutable failure document may authorize the next protected push.  Future
# successor pins remain unpublished until that push is reviewed.
FORTY_NINTH_MAIN = "56847154828e33523230a89f171a25f4d7262e58"
FORTY_NINTH_RUN = 47740026757
FORTY_NINTH_CHECKS = (146372424697, 146383748812)
FORTY_NINTH_GRAPH = "3185d2eb3d8cf6d2921c73288bb58d26e67e2f6f1fff5590932c9d26707eb060"
FORTY_NINTH_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FORTY_NINTH_LEASE = "3702c648d71bd0a1ce1cb6fc193809a1"
FORTY_NINTH_REASON = "failed-delivery-before-capture-and-upload"
FORTY_NINTH_FAILED_DELIVERY = "a94b2fd3ab9aa87fdb6a82856a9062b8c755d5f9a6b7d502787d973358b36cd0"
FORTY_NINTH_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FORTY_NINTH_SUCCESSOR_WORKFLOW = "be94d08888f1d37167f6f65d93158ab43daa09d380587bf9335e255a4a107157"


def forty_ninth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FORTY_NINTH_REUSABLE,
                                       FORTY_NINTH_GRAPH, FORTY_NINTH_CHECKS,
                                       FORTY_NINTH_MAIN)


def _validate_forty_ninth_descriptor(value, workflow_sha256, reusable_sha):
    require(type(FORTY_NINTH_FAILED_DELIVERY) is str
            and type(FORTY_NINTH_SUCCESSOR_REUSABLE) is str
            and type(FORTY_NINTH_SUCCESSOR_WORKFLOW) is str,
            "continuation-forty-ninth-successor-unpublished")
    engine_policy._hash(FORTY_NINTH_FAILED_DELIVERY)
    cell_contract._commit(FORTY_NINTH_MAIN)
    cell_contract._commit(FORTY_NINTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FORTY_NINTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "failed_delivery", "successor"})
    qualification = engine_policy._keys(value["qualification"], {"path", "sha256"})
    failed = engine_policy._keys(value["failed_delivery"], {"path", "sha256"})
    for ref in (qualification, failed):
        engine_policy._path(ref["path"])
        engine_policy._hash(ref["sha256"])
    require(value["reason"] == FORTY_NINTH_REASON
            and qualification["sha256"] == FORTY_EIGHTH_QUALIFICATION
            and failed["sha256"] == FORTY_NINTH_FAILED_DELIVERY,
            "continuation-forty-ninth-delivery-binding")
    successor = value["successor"]
    _validate_pinned_operating_successor(
        successor, workflow_sha256, reusable_sha,
        first_parent=FORTY_NINTH_MAIN,
        expected_workflow=FORTY_NINTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FORTY_NINTH_SUCCESSOR_REUSABLE,
        reason="continuation-forty-ninth-successor")
    require(successor["source_sha"] != FORTY_NINTH_MAIN
            and successor["run_id"] > FORTY_NINTH_RUN,
            "continuation-forty-ninth-replay")
    return value


def validate_forty_ninth_failed_delivery(value):
    """Validate the immutable closed C49 failure; never grant future pins."""
    require(type(FORTY_NINTH_FAILED_DELIVERY) is str,
            "continuation-forty-ninth-successor-unpublished")
    engine_policy._hash(FORTY_NINTH_FAILED_DELIVERY)
    engine_policy._keys(value, {"schema", "state", "previous_qualification_sha256",
                                "native_forty_ninth", "origin", "private_archive"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == FORTY_NINTH_REASON
            and value["previous_qualification_sha256"] == FORTY_EIGHTH_QUALIFICATION
            and ledger.digest(value) == FORTY_NINTH_FAILED_DELIVERY,
            "continuation-forty-ninth-failed-delivery")
    graph = engine_policy._keys(value["native_forty_ninth"], {"run", "jobs"})
    run = graph["run"]
    jobs = graph["jobs"]
    require(type(run) is dict and run.get("id") == FORTY_NINTH_RUN
            and run.get("head_sha") == FORTY_NINTH_MAIN
            and type(run.get("run_attempt")) is int and run["run_attempt"] == 1
            and run.get("event") == "push" and run.get("conclusion") == "failure"
            and type(jobs) is list and len(jobs) == 24
            and all(type(row) is dict and type(row.get("id")) is int for row in jobs)
            and {row["id"] for row in jobs} >= set(FORTY_NINTH_CHECKS)
            and ledger.digest(graph) == FORTY_NINTH_GRAPH,
            "continuation-forty-ninth-native-graph")

    origin = engine_policy._keys(value["origin"], {"bootstrap", "bank", "lease", "entries"})
    bootstrap = engine_policy._keys(origin["bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(origin["bank"], {"path", "device", "inode", "state_file_sha256",
                                                 "state_file_device", "state_file_inode"})
    for path in (bootstrap["path"], bank["path"]):
        engine_policy._path(path)
    for digest in (bootstrap["sha256"], bank["state_file_sha256"]):
        engine_policy._hash(digest)
    require(PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent
            and all(type(row[field]) is int and row[field] > 0
                    for row, fields in ((bootstrap, ("device", "inode")),
                                        (bank, ("device", "inode", "state_file_device", "state_file_inode")))
                    for field in fields),
            "continuation-forty-ninth-original-locators")

    entries = engine_policy._keys(origin["entries"], {"configuration", "intake"})
    for entry in entries.values():
        engine_policy._keys(entry, {"name", "device", "inode", "receipt_sha256", "inventory_sha256"})
        for field in ("name", "receipt_sha256", "inventory_sha256"):
            engine_policy._hash(entry[field])
        require(type(entry["device"]) is int and entry["device"] > 0
                and type(entry["inode"]) is int and entry["inode"] > 0,
                "continuation-forty-ninth-original-entry")
    require(entries["configuration"]["name"] != entries["intake"]["name"],
            "continuation-forty-ninth-original-entry")

    lease = engine_policy._keys(origin["lease"], {"id", "state", "closed_record_sha256",
        "cell_sha256", "native_terminal_sha256", "native_sha256", "effect_count",
        "cleanup_pair_count", "engine_start", "upload_state"})
    engine_start = engine_policy._keys(lease["engine_start"],
        {"capture_sha256", "exit_sha256", "evidence_sha256", "exit_code", "signal"})
    upload = engine_policy._keys(lease["upload_state"], {"custody_present", "capture_receipt_sha256",
        "upload_verification", "uploaded_evidence", "upload_transport"})
    require(lease["id"] == FORTY_NINTH_LEASE
            and lease["state"] == "closed"
            and type(lease["effect_count"]) is int and lease["effect_count"] > 0
            and type(lease["cleanup_pair_count"]) is int and lease["cleanup_pair_count"] > 0
            and engine_start["exit_code"] == 0 and engine_start["signal"] is None
            and upload["custody_present"] is True
            and all(upload[field] is None for field in ("capture_receipt_sha256", "upload_verification",
                                                        "uploaded_evidence", "upload_transport")),
            "continuation-forty-ninth-closed-record-binding")
    for digest in (lease["closed_record_sha256"], lease["cell_sha256"],
                   lease["native_terminal_sha256"], lease["native_sha256"],
                   engine_start["capture_sha256"], engine_start["exit_sha256"],
                   engine_start["evidence_sha256"]):
        engine_policy._hash(digest)

    archive = engine_policy._keys(value["private_archive"], {"kind", "manifest_sha256"})
    require(archive["kind"] == "custody-failure",
            "continuation-forty-ninth-private-archive")
    engine_policy._hash(archive["manifest_sha256"])
    return value


# C50 reached neither native intake nor a lease.  Its exact terminal provider
# graph, unchanged catalogues and challenge-only bank authorize one protected
# successor without inventing a delivery or cleanup result.
FIFTIETH_MAIN = "e4bf1bb0f28f257abd565f30346ec1dd6e606760"
FIFTIETH_RUN = 47887997504
FIFTIETH_CHECKS = (146879833333, 146895550834)
FIFTIETH_GRAPH = "bfb09c7e7361719405ce48c892a59b5061d45abe73844dfeaa2285e0dfc28b31"
FIFTIETH_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTIETH_BOOTSTRAP = "aa58a1b8946016d718f85d391da110302316c1549f72d7f0b08953be0b4214ed"
FIFTIETH_QUALIFICATION = "42af14a758a2293ee1ac95aa27b4b2e3560ef7d99699c6f0f4768fd6960d8346"
FIFTIETH_REASON = "terminal-original-push-before-native-intake"
FIFTIETH_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTIETH_SUCCESSOR_WORKFLOW = "374a272832e899dfeda45115c2050948539414fb8a010cc717caa12803312f3e"


def fiftieth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FIFTIETH_REUSABLE,
                                       FIFTIETH_GRAPH, FIFTIETH_CHECKS,
                                       FIFTIETH_MAIN)


def _validate_fiftieth_descriptor(value, workflow_sha256, reusable_sha):
    require(type(FIFTIETH_SUCCESSOR_REUSABLE) is str
            and type(FIFTIETH_SUCCESSOR_WORKFLOW) is str,
            "continuation-fiftieth-successor-unpublished")
    cell_contract._commit(FIFTIETH_MAIN)
    cell_contract._commit(FIFTIETH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FIFTIETH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(type(value["schema"]) is int and value["schema"] == 50
            and value["reason"] == FIFTIETH_REASON
            and ref["sha256"] == FIFTIETH_QUALIFICATION,
            "continuation-fiftieth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(
        successor, workflow_sha256, reusable_sha,
        first_parent=FIFTIETH_MAIN,
        expected_workflow=FIFTIETH_SUCCESSOR_WORKFLOW,
        expected_reusable=FIFTIETH_SUCCESSOR_REUSABLE,
        reason="continuation-fiftieth-successor")
    require(successor["source_sha"] != FIFTIETH_MAIN
            and successor["run_id"] > FIFTIETH_RUN,
            "continuation-fiftieth-replay")
    return value


def fiftieth_previous_catalogues(previous, failed):
    """Project the exact C49 entries over the immutable Schema-48 history."""
    require(type(previous) is dict and previous.get("schema") == 48,
            "continuation-fiftieth-previous-schema")
    validate_forty_ninth_failed_delivery(failed)
    require(failed["previous_qualification_sha256"] == ledger.digest(previous),
            "continuation-fiftieth-previous-chain")
    engine_policy._keys(previous["catalogues"],
                        {"native_intake_catalogue", "native_run_configuration_catalogue"})
    rows = {kind: dict(previous["catalogues"][kind]) for kind in previous["catalogues"]}
    for kind, entry_kind in (("native_intake_catalogue", "intake"),
                             ("native_run_configuration_catalogue", "configuration")):
        entry = failed["origin"]["entries"][entry_kind]
        require(entry["name"] not in rows[kind],
                "continuation-fiftieth-previous-entry-replay")
        rows[kind][entry["name"]] = entry["inventory_sha256"]
    return rows


def _validate_fiftieth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_fiftieth",
                                "previous_qualification", "previous_failed_delivery",
                                "retirement"})
    require(type(value["schema"]) is int and value["schema"] == 50
            and value["purpose"] == FIFTIETH_REASON
            and ledger.digest(value) == FIFTIETH_QUALIFICATION
            and ledger.digest(value["native_fiftieth"]) == FIFTIETH_GRAPH,
            "continuation-fiftieth-history")
    previous = value["previous_qualification"]
    identities = _validate_forty_eighth_qualification(previous)
    expected = fiftieth_previous_catalogues(previous, value["previous_failed_delivery"])
    retired = engine_policy._keys(value["retirement"],
                                  {"original_bootstrap", "original_bank", "catalogues"})
    bootstrap = engine_policy._keys(retired["original_bootstrap"],
                                    {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(retired["original_bank"],
                               {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == FIFTIETH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-fiftieth-original-locators")
    require(retired["catalogues"] == expected,
            "continuation-fiftieth-no-native-intake")
    return identities


# C51 reached one sealed native intake but no configuration, lease or VM. Its
# exact terminal graph and unchanged challenge-only bank authorize one
# protected successor while retaining every earlier qualified catalogue.
FIFTY_FIRST_MAIN = "22a62dfc2000c3f73cf1da831580abb156d7b772"
FIFTY_FIRST_RUN = 47933721263
FIFTY_FIRST_CHECKS = (147033423241, 147044511339)
FIFTY_FIRST_GRAPH = "03b8bf86c76e12f76939a4533beedfb50b03ee8546674dde726cde76e573eb88"
FIFTY_FIRST_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_FIRST_BOOTSTRAP = "0196d8a5078e3af01c3a5236cbcc190aa67ee0caac0f69d9a52705e23b1f862f"
FIFTY_FIRST_QUALIFICATION = "d13d66eac623e3274e00a9ffb678c38d8e283e4206795c8dbdb50f14fcce4457"
FIFTY_FIRST_REASON = "terminal-original-push-after-sealed-intake-without-lease"
FIFTY_FIRST_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_FIRST_SUCCESSOR_WORKFLOW = "be0bffc59079999c944f5394ca6ab881767a011827ea5a8465ef5685ed12f51e"


def fifty_first_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FIFTY_FIRST_REUSABLE,
                                       FIFTY_FIRST_GRAPH, FIFTY_FIRST_CHECKS,
                                       FIFTY_FIRST_MAIN)


def _validate_fifty_first_descriptor(value, workflow_sha256, reusable_sha):
    require(type(FIFTY_FIRST_SUCCESSOR_REUSABLE) is str
            and type(FIFTY_FIRST_SUCCESSOR_WORKFLOW) is str,
            "continuation-fifty-first-successor-unpublished")
    cell_contract._commit(FIFTY_FIRST_MAIN)
    cell_contract._commit(FIFTY_FIRST_SUCCESSOR_REUSABLE)
    engine_policy._hash(FIFTY_FIRST_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(type(value["schema"]) is int and value["schema"] == 51
            and value["reason"] == FIFTY_FIRST_REASON
            and ref["sha256"] == FIFTY_FIRST_QUALIFICATION,
            "continuation-fifty-first-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(
        successor, workflow_sha256, reusable_sha,
        first_parent=FIFTY_FIRST_MAIN,
        expected_workflow=FIFTY_FIRST_SUCCESSOR_WORKFLOW,
        expected_reusable=FIFTY_FIRST_SUCCESSOR_REUSABLE,
        reason="continuation-fifty-first-successor")
    require(successor["source_sha"] != FIFTY_FIRST_MAIN
            and successor["run_id"] > FIFTY_FIRST_RUN,
            "continuation-fifty-first-replay")
    return value


def _validate_fifty_first_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_fifty_first",
                                "previous_qualification", "previous_bootstrap",
                                "previous_bank", "sealed_intake", "catalogues"})
    require(type(value["schema"]) is int and value["schema"] == 51
            and value["purpose"] == FIFTY_FIRST_REASON
            and ledger.digest(value) == FIFTY_FIRST_QUALIFICATION
            and ledger.digest(value["native_fifty_first"]) == FIFTY_FIRST_GRAPH,
            "continuation-fifty-first-history")
    previous = value["previous_qualification"]
    require(type(previous) is dict and previous.get("schema") == 50,
            "continuation-fifty-first-previous-schema")
    identities = _validate_fiftieth_qualification(previous)
    _validate_sealed_intake_only_catalogues(
        value, previous["retirement"]["catalogues"], "continuation-fifty-first")
    bootstrap, bank = value["previous_bootstrap"], value["previous_bank"]
    require(bootstrap["sha256"] == FIFTY_FIRST_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-fifty-first-original-locators")
    return identities


# C52 stopped after writing one exact intake prefix but before sealing it. Its
# empty bank, unchanged configuration catalogue and immutable prefix
# authorize one protected successor without adopting or repairing that prefix.
FIFTY_SECOND_MAIN = "b0b5d7e17f649cc20b2347087e6198b5d3b16354"
FIFTY_SECOND_RUN = 47983583241
FIFTY_SECOND_CHECKS = (147204043794, 147211363415)
FIFTY_SECOND_GRAPH = "2944b23b58acc6946d7459fd6d57a8932f04511abc4768e402d9681b63ba6754"
FIFTY_SECOND_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_SECOND_BOOTSTRAP = "2b09089a61bb53bd894ed5e9c3884a438d72f96f5649f3795e441b7567b1608e"
FIFTY_SECOND_QUALIFICATION = "d52c14d52bb1ceaf2a78927e88ac65164748b86b7465ebab67eaebbca136879d"
FIFTY_SECOND_REASON = "terminal-original-push-with-unsealed-intake-and-no-lease"
FIFTY_SECOND_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_SECOND_SUCCESSOR_WORKFLOW = "46d67d3f425229385aba558870062f99095b16fda79cd1e079e870eb9cbbd855"


def fifty_second_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FIFTY_SECOND_REUSABLE,
                                       FIFTY_SECOND_GRAPH, FIFTY_SECOND_CHECKS,
                                       FIFTY_SECOND_MAIN)


def _validate_fifty_second_descriptor(value, workflow_sha256, reusable_sha):
    require(all(type(item) is str for item in (
                FIFTY_SECOND_QUALIFICATION, FIFTY_SECOND_SUCCESSOR_REUSABLE,
                FIFTY_SECOND_SUCCESSOR_WORKFLOW)),
            "continuation-fifty-second-successor-unpublished")
    cell_contract._commit(FIFTY_SECOND_MAIN)
    cell_contract._commit(FIFTY_SECOND_SUCCESSOR_REUSABLE)
    engine_policy._hash(FIFTY_SECOND_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(type(value["schema"]) is int and value["schema"] == 52
            and value["reason"] == FIFTY_SECOND_REASON
            and ref["sha256"] == FIFTY_SECOND_QUALIFICATION,
            "continuation-fifty-second-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(
        successor, workflow_sha256, reusable_sha,
        first_parent=FIFTY_SECOND_MAIN,
        expected_workflow=FIFTY_SECOND_SUCCESSOR_WORKFLOW,
        expected_reusable=FIFTY_SECOND_SUCCESSOR_REUSABLE,
        reason="continuation-fifty-second-successor")
    require(successor["source_sha"] != FIFTY_SECOND_MAIN
            and successor["run_id"] > FIFTY_SECOND_RUN,
            "continuation-fifty-second-replay")
    return value


def _validate_fifty_second_qualification(value):
    require(type(FIFTY_SECOND_GRAPH) is str
            and type(FIFTY_SECOND_QUALIFICATION) is str,
            "continuation-fifty-second-history-unpublished")
    engine_policy._keys(value, {"schema", "purpose", "native_fifty_second",
                                "previous_qualification", "retirement"})
    require(type(value["schema"]) is int and value["schema"] == 52
            and value["purpose"] == FIFTY_SECOND_REASON
            and ledger.digest(value) == FIFTY_SECOND_QUALIFICATION
            and ledger.digest(value["native_fifty_second"]) == FIFTY_SECOND_GRAPH,
            "continuation-fifty-second-history")
    previous = value["previous_qualification"]
    require(type(previous) is dict and previous.get("schema") == 51,
            "continuation-fifty-second-previous-schema")
    identities = _validate_fifty_first_qualification(previous)
    retired = engine_policy._keys(
        value["retirement"], {"original_bootstrap", "original_bank",
                              "intake_prefix", "catalogues"})
    bootstrap = engine_policy._keys(
        retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(
        retired["original_bank"], {"path", "state_file_sha256", "device", "inode"})
    prefix = engine_policy._keys(
        retired["intake_prefix"], {"name", "device", "inode", "intent_sha256", "inventory_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
    for locator in (bootstrap, bank, prefix):
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    for digest in (bank["state_file_sha256"], prefix["name"],
                   prefix["intent_sha256"], prefix["inventory_sha256"]):
        engine_policy._hash(digest)
    require(bootstrap["sha256"] == FIFTY_SECOND_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-fifty-second-original-locators")
    previous_catalogues = previous["catalogues"]
    intake = previous_catalogues["native_intake_catalogue"]
    require(prefix["name"] not in intake and retired["catalogues"] == {
                **previous_catalogues,
                "native_intake_catalogue": {
                    **intake, prefix["name"]: prefix["inventory_sha256"],
                },
            }, "continuation-fifty-second-exact-prefix-extension")
    return identities


# C53 sealed one exact native intake but stopped before creating a
# configuration, lease or VM. Its unchanged empty bank and immutable intake
# authorize one protected successor while retaining the complete Schema-52
# lineage, including C52's earlier unsealed intake prefix.
FIFTY_THIRD_MAIN = "0a2693a5bc38d47f88624bf87376a59974d0aaaf"
FIFTY_THIRD_RUN = 48038804175
FIFTY_THIRD_CHECKS = (147388482731, 147399457432)
FIFTY_THIRD_GRAPH = "442b6d8cc46bed9707b978abb34705b7e517de122e23a6a2f0e321130fe30bf1"
FIFTY_THIRD_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_THIRD_BOOTSTRAP = "672965b68190c50afbfdcaedbf12f6f11a47da8fbef490f25697fc8e4146d730"
FIFTY_THIRD_QUALIFICATION = "f9c54488cc5502ec0c71eaa0136f68c0d392efcb9f3950676b5ca45c56088cfb"
FIFTY_THIRD_REASON = "terminal-original-push-after-sealed-intake-without-lease"
FIFTY_THIRD_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_THIRD_SUCCESSOR_WORKFLOW = "4e02656ec22ed2bee30feb24aac667ce83c7cd2f7009c8372c7de0d5ca5f416c"


def fifty_third_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FIFTY_THIRD_REUSABLE,
                                       FIFTY_THIRD_GRAPH, FIFTY_THIRD_CHECKS,
                                       FIFTY_THIRD_MAIN)


def _validate_fifty_third_descriptor(value, workflow_sha256, reusable_sha):
    require(all(type(item) is str for item in (
                FIFTY_THIRD_QUALIFICATION, FIFTY_THIRD_SUCCESSOR_REUSABLE,
                FIFTY_THIRD_SUCCESSOR_WORKFLOW)),
            "continuation-fifty-third-successor-unpublished")
    cell_contract._commit(FIFTY_THIRD_MAIN)
    cell_contract._commit(FIFTY_THIRD_SUCCESSOR_REUSABLE)
    engine_policy._hash(FIFTY_THIRD_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(type(value["schema"]) is int and value["schema"] == 53
            and value["reason"] == FIFTY_THIRD_REASON
            and ref["sha256"] == FIFTY_THIRD_QUALIFICATION,
            "continuation-fifty-third-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(
        successor, workflow_sha256, reusable_sha,
        first_parent=FIFTY_THIRD_MAIN,
        expected_workflow=FIFTY_THIRD_SUCCESSOR_WORKFLOW,
        expected_reusable=FIFTY_THIRD_SUCCESSOR_REUSABLE,
        reason="continuation-fifty-third-successor")
    require(successor["source_sha"] != FIFTY_THIRD_MAIN
            and successor["run_id"] > FIFTY_THIRD_RUN,
            "continuation-fifty-third-replay")
    return value


def _validate_fifty_third_qualification(value):
    require(type(FIFTY_THIRD_GRAPH) is str
            and type(FIFTY_THIRD_QUALIFICATION) is str,
            "continuation-fifty-third-history-unpublished")
    engine_policy._keys(value, {"schema", "purpose", "native_fifty_third",
                                "previous_qualification", "previous_bootstrap",
                                "previous_bank", "sealed_intake", "catalogues"})
    require(type(value["schema"]) is int and value["schema"] == 53
            and value["purpose"] == FIFTY_THIRD_REASON
            and ledger.digest(value) == FIFTY_THIRD_QUALIFICATION
            and ledger.digest(value["native_fifty_third"]) == FIFTY_THIRD_GRAPH,
            "continuation-fifty-third-history")
    previous = value["previous_qualification"]
    require(type(previous) is dict and previous.get("schema") == 52,
            "continuation-fifty-third-previous-schema")
    identities = _validate_fifty_second_qualification(previous)
    _validate_sealed_intake_only_catalogues(
        value, previous["retirement"]["catalogues"], "continuation-fifty-third")
    bootstrap, bank = value["previous_bootstrap"], value["previous_bank"]
    require(bootstrap["sha256"] == FIFTY_THIRD_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-fifty-third-original-locators")
    return identities


# C54 stopped during the authenticated native-history read, before creating
# an intake, configuration, lease or host resource. Its exact terminal graph,
# unchanged catalogues and challenge-only bank authorize one protected
# successor without inventing a delivery or cleanup result.
FIFTY_FOURTH_MAIN = "ffeaaf09677fc8e64218b780ccaca65bd8850660"
FIFTY_FOURTH_RUN = 48089462787
FIFTY_FOURTH_CHECKS = (147567092575, 147579807123)
FIFTY_FOURTH_GRAPH = "d078e2b5e1912bc474b355e8f9149eb84c95621e90d9eb37688f50e50f73198f"
FIFTY_FOURTH_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_FOURTH_BOOTSTRAP = "b9ac2d9952dae0f2060745e3cdf588b8686730c29edbce709c8b59476295927f"
FIFTY_FOURTH_QUALIFICATION = "dbe756f8a37998e528212298c80e2efdb406d1916b42fae4bf9c1b34cd87ea98"
FIFTY_FOURTH_REASON = "terminal-original-push-before-native-intake"
FIFTY_FOURTH_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_FOURTH_SUCCESSOR_WORKFLOW = "b7c4ff67ff209352ae22eaa3c9a712e7aa5174465b18a5f26dd8911dc4582131"


def fifty_fourth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FIFTY_FOURTH_REUSABLE,
                                       FIFTY_FOURTH_GRAPH, FIFTY_FOURTH_CHECKS,
                                       FIFTY_FOURTH_MAIN)


def _validate_fifty_fourth_descriptor(value, workflow_sha256, reusable_sha):
    require(all(type(item) is str for item in (
                FIFTY_FOURTH_QUALIFICATION, FIFTY_FOURTH_SUCCESSOR_REUSABLE,
                FIFTY_FOURTH_SUCCESSOR_WORKFLOW)),
            "continuation-fifty-fourth-successor-unpublished")
    cell_contract._commit(FIFTY_FOURTH_MAIN)
    cell_contract._commit(FIFTY_FOURTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FIFTY_FOURTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(type(value["schema"]) is int and value["schema"] == 54
            and value["reason"] == FIFTY_FOURTH_REASON
            and ref["sha256"] == FIFTY_FOURTH_QUALIFICATION,
            "continuation-fifty-fourth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(
        successor, workflow_sha256, reusable_sha,
        first_parent=FIFTY_FOURTH_MAIN,
        expected_workflow=FIFTY_FOURTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FIFTY_FOURTH_SUCCESSOR_REUSABLE,
        reason="continuation-fifty-fourth-successor")
    require(successor["source_sha"] != FIFTY_FOURTH_MAIN
            and successor["run_id"] > FIFTY_FOURTH_RUN,
            "continuation-fifty-fourth-replay")
    return value


def _validate_fifty_fourth_qualification(value):
    require(type(FIFTY_FOURTH_GRAPH) is str
            and type(FIFTY_FOURTH_QUALIFICATION) is str,
            "continuation-fifty-fourth-history-unpublished")
    engine_policy._keys(value, {"schema", "purpose", "native_fifty_fourth",
                                "previous_qualification", "retirement"})
    require(type(value["schema"]) is int and value["schema"] == 54
            and value["purpose"] == FIFTY_FOURTH_REASON
            and ledger.digest(value) == FIFTY_FOURTH_QUALIFICATION
            and ledger.digest(value["native_fifty_fourth"]) == FIFTY_FOURTH_GRAPH,
            "continuation-fifty-fourth-history")
    previous = value["previous_qualification"]
    require(type(previous) is dict and previous.get("schema") == 53,
            "continuation-fifty-fourth-previous-schema")
    identities = _validate_fifty_third_qualification(previous)
    retired = engine_policy._keys(
        value["retirement"], {"original_bootstrap", "original_bank", "catalogues"})
    bootstrap = engine_policy._keys(
        retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(
        retired["original_bank"], {"path", "state_file_sha256", "device", "inode"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == FIFTY_FOURTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-fifty-fourth-original-locators")
    require(retired["catalogues"] == previous["catalogues"],
            "continuation-fifty-fourth-no-native-intake")
    return identities


# C55 reached one native lease and closed it after the engine failed before
# capture or upload.  Its immutable native graph, final record, two archives,
# independent absence readback and exact catalogue entries authorize one
# successor without replaying the failed effects.
FIFTY_FIFTH_MAIN = "007450474958cba2e2d1eb928ada6414d4e4fb6e"
FIFTY_FIFTH_RUN = 48151299844
FIFTY_FIFTH_CHECKS = (147784742089, 147803463614)
FIFTY_FIFTH_GRAPH = "0678041e72e9b3aa66a8238eae48c67cd20879c68f5711e99cf04646b94828bb"
FIFTY_FIFTH_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_FIFTH_LEASE = "0e86c0bade1704063d46c62b553e4727"
FIFTY_FIFTH_REASON = "failed-delivery-before-capture-and-upload"
FIFTY_FIFTH_CLOSED_RECORD = "32a30cfbc089c04e398b85e4b1d19273a1b40f94e7ace91daf2436da6ea41fa8"
FIFTY_FIFTH_PRIVATE_ARCHIVE_PATH = (
    "/run/g7565c022/r/0e86c0bade1704063d46c62b553e4727.post-engine-evidence")
FIFTY_FIFTH_PRIVATE_ARCHIVE = "09f3a21d6656e559ee5c2a33d263b327c2359359408e2d812734926714014032"
FIFTY_FIFTH_PRIVATE_ARCHIVE_MEMBERS = (
    "original.json", "stderr.log", "stdout.log", "terminal.json")
FIFTY_FIFTH_RECONCILED_RECORD = "4f65c0fc8361e438d9b0d6dbd4c1fa9b516046f63833c2aeffff37633f64bfb5"
FIFTY_FIFTH_RECONCILIATION_EVIDENCE = (
    "656a99f120d40ea030885bd73e09c82a0bfe0892eafcbd380a528572075809b1")
FIFTY_FIFTH_RECONCILIATION_ARCHIVE_PATH = (
    "/run/g7565c022/r/0e86c0bade1704063d46c62b553e4727.stop-readback-evidence")
FIFTY_FIFTH_RECONCILIATION_ARCHIVE = (
    "6e157d6f50bd3b6b4a596fde675ec221183d9f5d0f3fcd8610b76c2791b04715")
FIFTY_FIFTH_RESOURCE_ABSENCE = "cdb70e9fa6903c2f1eebd12ce423fe13c4ca6c5436c0302923e26252f7011471"
FIFTY_FIFTH_VERIFY_PROGRAM = "eab964f12efabd47228f39ccb2b55d8cb40f5a0f4928415734dca36c74e25fe8"
FIFTY_FIFTH_VERIFY_RECEIPT = "3a4367bc8e079ced12cffbcf6e1afee78aee4f36957e6198a0e2c867b577a195"
FIFTY_FIFTH_FAILED_DELIVERY = "29c42f22c080a6fb28ddb8cddeb34e4a176db2170e31210df993069a311dea6c"
FIFTY_FIFTH_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_FIFTH_SUCCESSOR_WORKFLOW = "47ec84c88fa6fba902133a12cd233b6be5bc8804ec786720cdec9fb18834c25b"


def fifty_fifth_native_projection(run, inventory, checks):
    return _terminal_native_projection(run, inventory, checks, FIFTY_FIFTH_REUSABLE,
                                       FIFTY_FIFTH_GRAPH, FIFTY_FIFTH_CHECKS,
                                       FIFTY_FIFTH_MAIN)


def _validate_fifty_fifth_descriptor(value, workflow_sha256, reusable_sha):
    require(type(FIFTY_FIFTH_FAILED_DELIVERY) is str
            and type(FIFTY_FIFTH_SUCCESSOR_REUSABLE) is str
            and type(FIFTY_FIFTH_SUCCESSOR_WORKFLOW) is str,
            "continuation-fifty-fifth-successor-unpublished")
    engine_policy._hash(FIFTY_FIFTH_FAILED_DELIVERY)
    cell_contract._commit(FIFTY_FIFTH_MAIN)
    cell_contract._commit(FIFTY_FIFTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FIFTY_FIFTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value,
                        {"schema", "reason", "qualification", "failed_delivery", "successor"})
    qualification = engine_policy._keys(value["qualification"], {"path", "sha256"})
    failed = engine_policy._keys(value["failed_delivery"], {"path", "sha256"})
    for ref in (qualification, failed):
        engine_policy._path(ref["path"])
        engine_policy._hash(ref["sha256"])
    require(type(value["schema"]) is int and value["schema"] == 55
            and value["reason"] == FIFTY_FIFTH_REASON
            and qualification["sha256"] == FIFTY_FOURTH_QUALIFICATION
            and failed["sha256"] == FIFTY_FIFTH_FAILED_DELIVERY,
            "continuation-fifty-fifth-delivery-binding")
    successor = value["successor"]
    _validate_pinned_operating_successor(
        successor, workflow_sha256, reusable_sha,
        first_parent=FIFTY_FIFTH_MAIN,
        expected_workflow=FIFTY_FIFTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FIFTY_FIFTH_SUCCESSOR_REUSABLE,
        reason="continuation-fifty-fifth-successor")
    require(successor["source_sha"] != FIFTY_FIFTH_MAIN
            and successor["run_id"] > FIFTY_FIFTH_RUN,
            "continuation-fifty-fifth-replay")
    return value


def validate_fifty_fifth_failed_delivery(value):
    """Validate the immutable closed C55 failure; never grant future pins."""
    require(type(FIFTY_FIFTH_FAILED_DELIVERY) is str,
            "continuation-fifty-fifth-successor-unpublished")
    engine_policy._hash(FIFTY_FIFTH_FAILED_DELIVERY)
    engine_policy._keys(value, {"schema", "state", "previous_qualification_sha256",
                                "native_fifty_fifth", "origin", "private_archive",
                                "reconciliation"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == FIFTY_FIFTH_REASON
            and value["previous_qualification_sha256"] == FIFTY_FOURTH_QUALIFICATION
            and ledger.digest(value) == FIFTY_FIFTH_FAILED_DELIVERY,
            "continuation-fifty-fifth-failed-delivery")
    graph = engine_policy._keys(value["native_fifty_fifth"], {"run", "jobs"})
    run = graph["run"]
    jobs = graph["jobs"]
    require(type(run) is dict and run.get("id") == FIFTY_FIFTH_RUN
            and run.get("head_sha") == FIFTY_FIFTH_MAIN
            and type(run.get("run_attempt")) is int and run["run_attempt"] == 1
            and run.get("event") == "push" and run.get("conclusion") == "failure"
            and type(jobs) is list and len(jobs) == 24
            and all(type(row) is dict and type(row.get("id")) is int for row in jobs)
            and len({row["id"] for row in jobs}) == len(jobs)
            and {row["id"] for row in jobs} >= set(FIFTY_FIFTH_CHECKS)
            and ledger.digest(graph) == FIFTY_FIFTH_GRAPH,
            "continuation-fifty-fifth-native-graph")

    origin = engine_policy._keys(value["origin"], {"bootstrap", "bank", "lease", "entries"})
    bootstrap = engine_policy._keys(origin["bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(origin["bank"], {"path", "device", "inode", "state_file_sha256",
                                                 "state_file_device", "state_file_inode",
                                                 "generation"})
    for path in (bootstrap["path"], bank["path"]):
        engine_policy._path(path)
    for digest in (bootstrap["sha256"], bank["state_file_sha256"]):
        engine_policy._hash(digest)
    require(PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent
            and all(type(row[field]) is int and row[field] > 0
                    for row, fields in ((bootstrap, ("device", "inode")),
                                        (bank, ("device", "inode", "state_file_device",
                                                "state_file_inode", "generation")))
                    for field in fields),
            "continuation-fifty-fifth-original-locators")

    entries = engine_policy._keys(origin["entries"], {"configuration", "intake"})
    for entry in entries.values():
        engine_policy._keys(entry,
                            {"name", "device", "inode", "receipt_sha256", "inventory_sha256"})
        for field in ("name", "receipt_sha256", "inventory_sha256"):
            engine_policy._hash(entry[field])
        require(type(entry["device"]) is int and entry["device"] > 0
                and type(entry["inode"]) is int and entry["inode"] > 0,
                "continuation-fifty-fifth-original-entry")
    require(entries["configuration"]["name"] != entries["intake"]["name"],
            "continuation-fifty-fifth-original-entry")

    lease = engine_policy._keys(origin["lease"], {"id", "state", "closed_record_sha256",
        "cell_sha256", "native_terminal_sha256", "native_sha256", "effect_count",
        "cleanup_pair_count", "engine_start", "upload_state"})
    engine_start = engine_policy._keys(lease["engine_start"],
        {"capture_sha256", "exit_sha256", "evidence_sha256", "exit_code", "signal"})
    upload = engine_policy._keys(lease["upload_state"], {"custody_present", "capture_receipt_sha256",
        "upload_verification", "uploaded_evidence", "upload_transport"})
    require(lease["id"] == FIFTY_FIFTH_LEASE
            and lease["state"] == "closed"
            and lease["closed_record_sha256"] == FIFTY_FIFTH_CLOSED_RECORD
            and type(lease["effect_count"]) is int and lease["effect_count"] > 0
            and type(lease["cleanup_pair_count"]) is int and lease["cleanup_pair_count"] > 0
            and engine_start["exit_code"] == 1 and engine_start["signal"] is None
            and upload["custody_present"] is True
            and all(upload[field] is None for field in ("capture_receipt_sha256",
                                                        "upload_verification",
                                                        "uploaded_evidence",
                                                        "upload_transport")),
            "continuation-fifty-fifth-closed-record-binding")
    for digest in (lease["closed_record_sha256"], lease["cell_sha256"],
                   lease["native_terminal_sha256"], lease["native_sha256"],
                   engine_start["capture_sha256"], engine_start["exit_sha256"],
                   engine_start["evidence_sha256"]):
        engine_policy._hash(digest)

    archive = engine_policy._keys(
        value["private_archive"], {"kind", "path", "manifest_sha256", "members"})
    require(archive["kind"] == "custody-failure"
            and archive["path"] == FIFTY_FIFTH_PRIVATE_ARCHIVE_PATH
            and archive["manifest_sha256"] == FIFTY_FIFTH_PRIVATE_ARCHIVE
            and type(archive["members"]) is list
            and tuple(sorted(archive["members"])) == tuple(sorted(FIFTY_FIFTH_PRIVATE_ARCHIVE_MEMBERS))
            and len(archive["members"]) == len(set(archive["members"])),
            "continuation-fifty-fifth-private-archive")
    engine_policy._path(archive["path"])
    engine_policy._hash(archive["manifest_sha256"])

    reconciliation = engine_policy._keys(value["reconciliation"], {
        "prior_record_sha256", "evidence_sha256", "archive_path", "archive_sha256",
        "resource_absence_sha256", "verification_program_sha256",
        "verification_receipt_sha256"})
    require(reconciliation == {
                "prior_record_sha256": FIFTY_FIFTH_RECONCILED_RECORD,
                "evidence_sha256": FIFTY_FIFTH_RECONCILIATION_EVIDENCE,
                "archive_path": FIFTY_FIFTH_RECONCILIATION_ARCHIVE_PATH,
                "archive_sha256": FIFTY_FIFTH_RECONCILIATION_ARCHIVE,
                "resource_absence_sha256": FIFTY_FIFTH_RESOURCE_ABSENCE,
                "verification_program_sha256": FIFTY_FIFTH_VERIFY_PROGRAM,
                "verification_receipt_sha256": FIFTY_FIFTH_VERIFY_RECEIPT,
            }, "continuation-fifty-fifth-reconciliation")
    engine_policy._path(reconciliation["archive_path"])
    for field in ("prior_record_sha256", "evidence_sha256", "archive_sha256",
                  "resource_absence_sha256", "verification_program_sha256",
                  "verification_receipt_sha256"):
        engine_policy._hash(reconciliation[field])
    return value


# C57 stopped during its authenticated collector acquisition before creating
# an intake, configuration, lease or host resource.  Its exact terminal graph,
# challenge-only bank and the already qualified C55 failure authorize one
# protected successor without replaying the C55 effects.
FIFTY_SIXTH_MAIN = "b123877d87bcb46341f807055181f12ccd02fec2"
FIFTY_SIXTH_DELIVERY_MAIN = FIFTY_SIXTH_MAIN
FIFTY_SIXTH_RUN = 48208815275
FIFTY_SIXTH_CHECKS = (147982785735, 148065788284)
FIFTY_SIXTH_GRAPH = "1cd8bea80416e23e11466f0ac0877b453c2167b83c60b6cbf828c0feddd6c679"
FIFTY_SIXTH_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_SIXTH_BOOTSTRAP = "02094d95f61f8d82e8555b24c1cc17ac35994a2dcea22368967585d450ff74d9"
FIFTY_SIXTH_QUALIFICATION = "f460b867c72e4fc3fb661fd92a1f205f54541a53ad51b98400751d2b98fd22fd"
FIFTY_SIXTH_REASON = "terminal-original-push-before-native-intake"
FIFTY_SIXTH_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_SIXTH_SUCCESSOR_WORKFLOW = "d454604aae77b21de92c3dd0222dc7b3cc76a941e308cd7249439328be28f46d"


def fifty_sixth_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SIXTH_REUSABLE,
        FIFTY_SIXTH_GRAPH, FIFTY_SIXTH_CHECKS, FIFTY_SIXTH_MAIN)


def _validate_fifty_sixth_descriptor(value, workflow_sha256, reusable_sha):
    require(all(type(item) is str for item in (
                FIFTY_SIXTH_QUALIFICATION, FIFTY_SIXTH_DELIVERY_MAIN,
                FIFTY_SIXTH_SUCCESSOR_REUSABLE, FIFTY_SIXTH_SUCCESSOR_WORKFLOW)),
            "continuation-fifty-sixth-successor-unpublished")
    engine_policy._hash(FIFTY_SIXTH_QUALIFICATION)
    cell_contract._commit(FIFTY_SIXTH_MAIN)
    cell_contract._commit(FIFTY_SIXTH_DELIVERY_MAIN)
    cell_contract._commit(FIFTY_SIXTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FIFTY_SIXTH_SUCCESSOR_WORKFLOW)
    engine_policy._keys(value, {"schema", "reason", "qualification", "successor"})
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    require(type(value["schema"]) is int and value["schema"] == 56
            and value["reason"] == FIFTY_SIXTH_REASON
            and ref["sha256"] == FIFTY_SIXTH_QUALIFICATION,
            "continuation-fifty-sixth-qualification")
    successor = value["successor"]
    _validate_pinned_operating_successor(
        successor, workflow_sha256, reusable_sha,
        first_parent=FIFTY_SIXTH_DELIVERY_MAIN,
        expected_workflow=FIFTY_SIXTH_SUCCESSOR_WORKFLOW,
        expected_reusable=FIFTY_SIXTH_SUCCESSOR_REUSABLE,
        reason="continuation-fifty-sixth-successor")
    require(successor["source_sha"] != FIFTY_SIXTH_DELIVERY_MAIN
            and successor["run_id"] > FIFTY_SIXTH_RUN,
            "continuation-fifty-sixth-replay")
    return value


def fifty_sixth_previous_catalogues(previous, failed):
    """Project the exact C55 entries over the immutable Schema-54 history."""
    require(type(previous) is dict and previous.get("schema") == 54,
            "continuation-fifty-sixth-previous-schema")
    validate_fifty_fifth_failed_delivery(failed)
    require(failed["previous_qualification_sha256"] == ledger.digest(previous),
            "continuation-fifty-sixth-previous-chain")
    catalogues = previous["retirement"]["catalogues"]
    engine_policy._keys(
        catalogues, {"native_intake_catalogue", "native_run_configuration_catalogue"})
    rows = {kind: dict(catalogues[kind]) for kind in catalogues}
    for kind, entry_kind in (("native_intake_catalogue", "intake"),
                             ("native_run_configuration_catalogue", "configuration")):
        entry = failed["origin"]["entries"][entry_kind]
        require(entry["name"] not in rows[kind],
                "continuation-fifty-sixth-previous-entry-replay")
        rows[kind][entry["name"]] = entry["inventory_sha256"]
    return rows


def _validate_fifty_sixth_qualification(value):
    engine_policy._keys(value, {"schema", "purpose", "native_fifty_sixth",
                                "previous_qualification", "previous_failed_delivery",
                                "retirement"})
    require(type(FIFTY_SIXTH_QUALIFICATION) is str,
            "continuation-fifty-sixth-history-unpublished")
    require(type(value["schema"]) is int and value["schema"] == 56
            and value["purpose"] == FIFTY_SIXTH_REASON
            and ledger.digest(value) == FIFTY_SIXTH_QUALIFICATION
            and ledger.digest(value["native_fifty_sixth"]) == FIFTY_SIXTH_GRAPH,
            "continuation-fifty-sixth-history")
    previous = value["previous_qualification"]
    identities = _validate_fifty_fourth_qualification(previous)
    expected = fifty_sixth_previous_catalogues(
        previous, value["previous_failed_delivery"])
    retired = engine_policy._keys(
        value["retirement"], {"original_bootstrap", "original_bank", "catalogues"})
    bootstrap = engine_policy._keys(
        retired["original_bootstrap"], {"path", "sha256", "device", "inode"})
    bank = engine_policy._keys(
        retired["original_bank"], {"path", "device", "inode", "state_file_sha256"})
    for locator in (bootstrap, bank):
        engine_policy._path(locator["path"])
        for coordinate in ("device", "inode"):
            engine_policy._integer(locator[coordinate], 1, 2**63 - 1)
    engine_policy._hash(bank["state_file_sha256"])
    require(bootstrap["sha256"] == FIFTY_SIXTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-fifty-sixth-original-locators")
    require(retired["catalogues"] == expected,
            "continuation-fifty-sixth-no-native-intake")
    return identities


# C58 sealed one exact native intake but exhausted its authenticated proof
# budget before creating a configuration, lease or VM.  Its unchanged empty
# bank and immutable intake authorize one protected successor while retaining
# the complete Schema-56 lineage and its historical C55 failed delivery.
FIFTY_SEVENTH_MAIN = "ac897084ac4c77f22b9683dcef1d18e65b03329a"
FIFTY_SEVENTH_RUN = 48268208996
FIFTY_SEVENTH_CHECKS = (148185324978, 148198364740)
FIFTY_SEVENTH_GRAPH = "7476c5dd4cac8b41f5e56489e5447beefd60c45637554c3066f658c25b49425d"
FIFTY_SEVENTH_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_SEVENTH_BOOTSTRAP = "3fc125d831944761821d308d9cbf9388e74e7db9c5e4a21625da5835cc0c2044"
FIFTY_SEVENTH_QUALIFICATION = "cadec0a52a4873c8250e6ddf2a6db558941775fe141f58ee9474cf9ca7d3d11d"
FIFTY_SEVENTH_REASON = "terminal-original-push-after-sealed-intake-without-lease"
# Keep the historical C58 source above intact while the corrected C60 delivery
# starts only from the exact terminal C59 main revision.
FIFTY_SEVENTH_DELIVERY_MAIN = "957c18fe82f37da28f5426613fc418c52045ad6d"
FIFTY_SEVENTH_SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
FIFTY_SEVENTH_SUCCESSOR_WORKFLOW = "1c189aebc672e0dd6f5a38766aeb0ff0065d68482712f2c8301668deaf8eb568"
C60_PRELEASE_MAIN = "863e6f7f830ee86cf1379a9cc7407443b6f89076"
C60_PRELEASE_RUN = 48480656809
C60_PRELEASE_CHECKS = (148930839046, 149099783016)
C60_PRELEASE_GRAPH = "c948ef66909a9d5e2898852dffb9eadb8f5a76823e2c86e689933ef98a9b1ffd"
C60_PRELEASE_PROOF = "cb47c282567db2409100f90f87b2fc27188d0dc5cfc6c9f28e727a61799df4a0"
C60_PRELEASE_WORKFLOW = "0ac1d76340b14fbcc46c4e020de56c063bd35336b7d94fe5dbf68698e76b77c0"
C60_PRELEASE_REASON = "terminal-original-push-after-sealed-configuration-without-lease"
C60_PRE_INTAKE_MAIN = "c5ea803f2ff3ffba4f077fc22730afb5ada1f125"
C60_PRE_INTAKE_RUN = 48578862883
C60_PRE_INTAKE_CHECKS = (149274537379, 149288358593)
C60_PRE_INTAKE_GRAPH = "c2c7ab89c90a1c468563458e80f3edd7b1c6e46ee987aaf116c841192c55a0d8"
C60_PRE_INTAKE_PROOF = "b3f2b55c9ba133e50b64b0ed9810eb69cd5864d0fa6464de6f718a01adabbd01"
C60_PRE_INTAKE_WORKFLOW = "e19a00a4beb4d76dd08e1c5aa3cbd8ada4e3b1d50fff97cf00c1e83e5410c288"
C60_PRE_INTAKE_REASON = "terminal-original-push-before-native-intake"
C60_CLOSED_MAIN = "4870a4bd52ad0cdd218d9e7d38bc0816e2c8cb67"
C60_CLOSED_RUN = 48670807865
C60_CLOSED_CHECKS = (149601600928, 149615695043)
C60_CLOSED_BOOTSTRAP = "ebdd74d74656269d95727dced54cb8fcfa155720d36461a3e77db8abbc386bbf"
C60_CLOSED_LEASE = "343e99d8dc74d405fa56901484ec609f"
C60_CLOSED_GRAPH = "e42ed2e028a19ae34aa901e5ccf771cd437f22b537f35589a2bb41454cd5328d"
C60_CLOSED_TERMINAL = "8a92c05c934d81f40cd1fbed85574ff070f686787b10ac9412b37fc54f97643c"
C60_CLOSED_ARCHIVE = "c040cb37bc6c1f06a6ba138a28982d5994f473fb80abc78ca2aafad9aee65e04"
C60_CLOSED_PROOF = "c41238c230f26605e5ff81532e015dcf34c44beb5172f1bac009c2074c35f6d3"
C60_CLOSED_WORKFLOW = "0708fd2c85c8e3fc5bc0936cb27b26beae4eae41f69b1785cfbb1b00e8920f24"
C60_CLOSED_REASON = "terminal-original-push-after-native-vm-cleanup"
C60_RENEWED_MAIN = "9d170318fc2e372f15875e6a9f9f7227b98e4b7a"
C60_RENEWED_RUN = 48701130280
C60_RENEWED_CHECKS = (149703902451, 149721141408)
C60_RENEWED_BOOTSTRAP = "db227d2065ec32e1af5145061cac44f2277e689b8ee860ffd20120f0ff2ad010"
C60_RENEWED_LEASE = "03c91b64dfeea279c55bee551e758eef"
C60_RENEWED_GRAPH = "013b96a1f2c20802bd20ccac9ec33fc33cdd2c0bf29924bc3aa920ee0c6bb3d9"
C60_RENEWED_TERMINAL = "12e3925b64d0430578c6ece550197dda56b34daeeaf7f5a224c06b824c0df2de"
C60_RENEWED_ARCHIVE = "e7520ca0050803ba77e5eaedff24509c66cdb985136ed461d609471f34c23282"
C60_RENEWED_PROOF = "6f05871eae9fd960d2964165c793bac4be219451c3f38afcbd089059fd331b9c"
C60_RENEWED_WORKFLOW = "5e085eee2552b2f0b49cca877a60d9d4ae87b2de7fb5c525fb07d68c1f50d5a6"
C60_TINY_FAILURE_MAIN = "316040c580ce482cdbaed7aeeb4f8ab4df4680cf"
C60_TINY_FAILURE_RUN = 49119021321
C60_TINY_FAILURE_CHECKS = (151096240758, 151096566233, 151096588664)
C60_TINY_FAILURE_GRAPH = "393d69e4dfe9465530d1b4eabc2257dddea37ae7c08b6955d0350c2a1f0a874b"
C60_TINY_FAILURE_WORKFLOW = "fb80ac8e4a15c9947efdcb1a6ea20b118e545b7eff9376242642451238e29e6e"
C60_UNSEALED_MAIN = "e8369a118e9b3b16b4e975267ea71cd187d0697d"
C60_UNSEALED_RUN = 49130145504
C60_UNSEALED_CHECKS = (151133641412, 151141054440)
C60_UNSEALED_GRAPH = "4aee1deaa59f9085fd779c5d744518ee9f6d54d455c3c3db1cc58466c8aa160d"
C60_UNSEALED_PROOF = "3832c7362edaae61ef46e646c195a292f16ff243f6b3cd65cb94f5a30f0a00b7"
C60_UNSEALED_WORKFLOW = "5a7a1d96fc467df74450ccedc7406c3c6f107aaa4dd711dfdf1f4a97df8128a1"
C60_UNSEALED_REASON = "terminal-original-push-with-unsealed-intake-and-no-lease"
C60_HEARTBEAT_MAIN = "9306d799740e746c508827e80e340e08bdd0d819"
C60_HEARTBEAT_RUN = 49144231945
C60_HEARTBEAT_CHECKS = (151179177159, 151186773731)
C60_HEARTBEAT_BOOTSTRAP = "562d5e9b9b1609d52a45f0cbd9d7dd724e5c1c604478102513b6e07b56b1125b"
C60_HEARTBEAT_LEASE = "e0128916ad9ff9331b988fe1d034aa9f"
C60_HEARTBEAT_GRAPH = "adf57f93533f421a2bf953f091f8dd16988fb763d30ae0c6d61c8a15521f4051"
C60_HEARTBEAT_TERMINAL = "8fa9904d4121af10d465370e43a9accf4a7e22e9d92eaa6e7094557e4466858f"
C60_HEARTBEAT_ARCHIVE = "67e27fb929337a93c75a51fa67d6ab1f9a790699987224e900cb802a83344262"
C60_HEARTBEAT_PROOF = "a1f7fa450ced23a34bd80bba35faa2411c563e1df3e229c769373829a007af26"
C60_HEARTBEAT_WORKFLOW = "3f1826da4a2da997b79aa2b62f0f9ed965ad571b4a0a223f6b329be22eec9cc6"
C60_HEAVY_SUCCESS_MAIN = "0dc9d266b0a078ea4ed4a067dae27ed3601ad357"
C60_HEAVY_SUCCESS_RUN = 49157164078
C60_HEAVY_SUCCESS_CHECKS = (151220351029, 151231785032)
C60_HEAVY_SUCCESS_BOOTSTRAP = "020b93e77f85300e1efe91dd7ccc7696808c16be6e6f3a2fcf100796e918185c"
C60_HEAVY_SUCCESS_LEASE = "5107dcbde1722ecdcd05677e0d724533"
C60_HEAVY_SUCCESS_GRAPH = "b528bd4e0c4f9a1f6d79aca16ebb51642ceb804a2fd41d701a42f454553cbb1d"
C60_HEAVY_SUCCESS_TERMINAL = "a863f5319249f917012f7bc5f18602d70d2e3ee683d81685b2981076a1de4ee6"
C60_HEAVY_SUCCESS_PROOF = "d72843217fd1768da86911129b2191f473e9e4d117a67f41f53e4f5c0f341456"
C60_HEAVY_SUCCESS_WORKFLOW = "d62da0216e091f0a8eb00fd48f892052f46b9436a94230c080e7d03fa3e3a576"
C60_HEAVY_SUCCESS_REASON = "terminal-original-push-after-verified-heavy-success"
C60_ACCEPTANCE_CLOSED_MAIN = "9ec7a19bd385884a6687a2da5ec7edc3c52ece09"
C60_ACCEPTANCE_CLOSED_RUN = 49286521198
C60_ACCEPTANCE_CLOSED_CHECKS = (151649838925, 151666430174)
C60_ACCEPTANCE_CLOSED_BOOTSTRAP = "c887206665b28299834d854bd5354e0392873f926283fcec9646e9b17d809fb2"
C60_ACCEPTANCE_CLOSED_LEASE = "20064263459f1bc00895fe9f812caf76"
C60_ACCEPTANCE_CLOSED_GRAPH = "0d558380c4b05dd72f5cabf142e70d0b210c483aebc05ebf555dead5c5a83120"
C60_ACCEPTANCE_CLOSED_TERMINAL = "620ea960417fd0b9c262f9724cca957a5334a83f463d9614cb7cfa7c10a7fc4a"
C60_ACCEPTANCE_CLOSED_ARCHIVE = "fecc6cf55cf3c41b51d1dbad02f056e7f83711e857f6c8442719dc11c546aeb9"
C60_ACCEPTANCE_CLOSED_PROOF = "73a4994a77b4be18938718241ebd8e4edb0cbfb9361013f5855754a328a7cde7"
C60_ACCEPTANCE_RETRY_WORKFLOW = "eef81a6584b70b9259454b4840823ac1a136bf908a5b338fff027172755a5483"
C60_ACCEPTANCE_CLOSED_REASON = "terminal-original-push-after-closed-acceptance-failure"
C60_ACCEPTANCE_RENEWAL_MAIN = "74fe0833e32e2498b0a5187f413779a85b4277d7"
C60_ACCEPTANCE_RENEWAL_RUN = 49322323063
C60_ACCEPTANCE_RENEWAL_CHECKS = (151777645269, 151826783500)
C60_ACCEPTANCE_RENEWAL_BOOTSTRAP = "d1462f2e1ca2cc0796dfd3e0b1f14278948ea5fce2237c549808ccc17ff129b4"
C60_ACCEPTANCE_RENEWAL_LEASE = "943958e64bbd99846d6642d6a00590fe"
C60_ACCEPTANCE_RENEWAL_GRAPH = "16e924b7ff12712bf5cfadff616bfe82104b53f49bb185e4de886792728f215a"
C60_ACCEPTANCE_RENEWAL_TERMINAL = "9b5d6de306cca0172ce16376b836e7182d1f6d86b50997152a180d0c52e21ee2"
C60_ACCEPTANCE_RENEWAL_ARCHIVE = "6915e785955fe679ce4044287a4199371b7a2208ccc8879980b423c27728193b"
C60_ACCEPTANCE_RENEWAL_PROOF = "1ca62bcfb3e81aa341bc44214aaa188b20908b6dcb4d109dc3b4baf5e8d247d1"
C60_ACCEPTANCE_RENEWAL_WORKFLOW = "af3f956bf28adaab2f61e02c3f97de66d6f519b6fd08be80196935fbdefce5f2"
C60_ACCEPTANCE_RENEWAL_REASON = "terminal-original-push-after-closed-acceptance-renewal-failure"
C60_ACCEPTANCE_PRE_ENGINE_MAIN = "10743bb4d888e1c90a8f875181f4302f07d5f73d"
C60_ACCEPTANCE_PRE_ENGINE_RUN = 49370686799
C60_ACCEPTANCE_PRE_ENGINE_CHECKS = (151950954013, 151966308190)
C60_ACCEPTANCE_PRE_ENGINE_BOOTSTRAP = "8156fba42b43ee92bc63707e9ffee889d5971f24489a3e19d1b7e5bb7fd9dd2d"
C60_ACCEPTANCE_PRE_ENGINE_LEASE = "b4172678ad58efea4ab7a48916cd328d"
C60_ACCEPTANCE_PRE_ENGINE_GRAPH = "25bcf23f8c95c175dd667da26bbb8e2bba8c67bc11a1d7cb2da7bf0ba4a7f5c1"
C60_ACCEPTANCE_PRE_ENGINE_TERMINAL = "faca7cd97c08f89953c8ce21bccd017f1f7be59f5d7da086d93f577fce4a265f"
C60_ACCEPTANCE_PRE_ENGINE_PROOF = "d4550a1f0c73dfb880189e26a1ba35fc2d1012c9480c0d666b12b47214d61d68"
C60_ACCEPTANCE_PRE_ENGINE_WORKFLOW = "7b43854f1227d0b9f33e066220afaea93c198155514c177378ead9d15fc7ba98"
C60_ACCEPTANCE_PRE_ENGINE_REASON = "terminal-original-push-after-closed-acceptance-pre-engine-failure"
C60_ACCEPTANCE_CAPTURE_MAIN = "6ab686d7452f221e0949d1869ee0b651f02998a0"
C60_ACCEPTANCE_CAPTURE_RUN = 49418441563
C60_ACCEPTANCE_CAPTURE_CHECKS = (152117670744, 152137421820)
C60_ACCEPTANCE_CAPTURE_BOOTSTRAP = "45d6cbeb1eef7928346ac5caa10703e28086f0ba72b2ed2f0a7b55383c79c485"
C60_ACCEPTANCE_CAPTURE_LEASE = "11b4e7381991cd85a55f9fdf4dedc190"
C60_ACCEPTANCE_CAPTURE_GRAPH = "7f33ba539c108af90e2cfdfb1c6a8355913ce75940eeef9fc62aa680d7262609"
C60_ACCEPTANCE_CAPTURE_TERMINAL = "d9dc4fc871f53a2429f119473dd134a5117948fc1812e06376b5a39d18203c91"
C60_ACCEPTANCE_CAPTURE_ARCHIVE = "21d0d0d24e01e06b72787352c9beb470b2df1514a0362c5279d798bb41c312dd"
C60_ACCEPTANCE_CAPTURE_PROOF = "d4083322c7d23ba5b016a994e0328f282d4e8076059803a51d6bf5e31bf1e5ed"
C60_ACCEPTANCE_CAPTURE_WORKFLOW = "c5aafb40ac5d9ba2f171cea47f1d74c3647fc58996c4be160e76f9c29a36480f"
C60_ACCEPTANCE_CAPTURE_REASON = "terminal-original-push-after-closed-acceptance-capture-delivery-failure"
C60_ACCEPTANCE_UNSEALED_MAIN = "dc94b6e4b23d7eacde03e2525515c0d6a0b85f65"
C60_ACCEPTANCE_UNSEALED_RUN = 49441992719
C60_ACCEPTANCE_UNSEALED_CHECKS = (152196946930, 152204583948)
C60_ACCEPTANCE_UNSEALED_GRAPH = "bf4f9fef1740590134fa95bcbf69f127531d36548477831cf974254dc176e948"
C60_ACCEPTANCE_UNSEALED_PROOF = "8d9e666540313f3a4913424e6041591126e3fca7a123d77e34cd44734a87de18"
C60_ACCEPTANCE_UNSEALED_WORKFLOW = "62d598fc758dd5fd2d1f3749d9deee67f0578c4a8a256a13cff5a0799b8a36b4"
C60_ACCEPTANCE_UPLOAD_MAIN = "0de9518cf85654e05d4b252f62b67ddd9cbddd51"
C60_ACCEPTANCE_UPLOAD_RUN = 49461576160
C60_ACCEPTANCE_UPLOAD_CHECKS = (152263862696, 152285994586)
C60_ACCEPTANCE_UPLOAD_BOOTSTRAP = "4764cd60c246aed59eb0c3134bf84f32fe23ae01b4768e6373e3ef458f608faf"
C60_ACCEPTANCE_UPLOAD_LEASE = "72190b35ad23720d755fd25a0c943782"
C60_ACCEPTANCE_UPLOAD_GRAPH = "6b0c8052d12cd7c49af33a82bc63c3bb6c81e4bd79d8d32d1f26136f3727fc69"
C60_ACCEPTANCE_UPLOAD_TERMINAL = "cc4a1b4620d1d65e9eef27a03e824f14c821c220a43158ab0010ad7c1d5b3fc8"
C60_ACCEPTANCE_UPLOAD_ARCHIVE = "2bd8645cd6a21ee481cc939f723be1a93caf773462bc30f22bfa0ced300a9763"
C60_ACCEPTANCE_UPLOAD_PROOF = "f41886dd5a62dd266598405b4eaf880cc5b41d8e6bae0af45e319bfc2d4b94ee"
C60_ACCEPTANCE_UPLOAD_WORKFLOW = "698ae1118d655f4da9306e2e464c9276be5501b231e72b608ad01e19dc503e5f"
C60_ACCEPTANCE_UPLOAD_REASON = "terminal-original-push-after-closed-acceptance-upload-failure"
C60_ACCEPTANCE_SEALED_MAIN = "0f8328a394ed085e3bea3eb8efa3b887de13158b"
C60_ACCEPTANCE_SEALED_RUN = 49485381952
C60_ACCEPTANCE_SEALED_CHECKS = (152343118699, 152351619570)
C60_ACCEPTANCE_SEALED_GRAPH = "6b1d7a0764a4f4d0a6a0fa17b29b95b24780907e62ec0626acbfa91cd98d416e"
C60_ACCEPTANCE_SEALED_PROOF = "9a96b65df109ea429a04e122219f8e5a8da1deca7f25223f9e129c327f2b5549"
C60_ACCEPTANCE_SEALED_WORKFLOW = "d006e6f7644b81495b781b524e1d3a7f567d384d5ba67e348f4485e457bd8000"
C60_ACCEPTANCE_SEALED_REASON = "terminal-original-push-after-sealed-intake-without-configuration"
C60_ACCEPTANCE_FINAL_OBSERVER_MAIN = "dd4cf755a3b95cba68c44fee2b8b5228a00bb53e"
C60_ACCEPTANCE_FINAL_OBSERVER_RUN = 49505005636
C60_ACCEPTANCE_FINAL_OBSERVER_CHECKS = (152411724881, 152440126233)
C60_ACCEPTANCE_FINAL_OBSERVER_GRAPH = "fdad620ca959b97e6ac85858f603c9283e1033be9efd530d422404a2d8eab13f"
C60_ACCEPTANCE_FINAL_OBSERVER_PROOF = "c06a87baf32b4a08de41b50e27809bed8c2fc5001c799e508639b8fac6cbd931"
C60_ACCEPTANCE_FINAL_OBSERVER_WORKFLOW = "a543912d79c68a0d721d4144972a9bb8183bb765fea10cd5ece6aa517696e29b"
C60_ACCEPTANCE_FINAL_OBSERVER_BOOTSTRAP = "08cfee7eced4cbde0db134c1a641daf13b53d011b01d64b84cf80af61a566317"
C60_ACCEPTANCE_FINAL_OBSERVER_REASON = "terminal-original-push-after-closed-acceptance-observer-failure"
C60_ACCEPTANCE_SUCCESS_MAIN = "4d972b3d30dc1d1892d63242a43bc24334f3d3c0"
C60_ACCEPTANCE_SUCCESS_RUN = 49549460141
C60_ACCEPTANCE_SUCCESS_CHECKS = (152566632993, 152594965548)
C60_ACCEPTANCE_SUCCESS_GRAPH = "e329458bbf593fdc86dade73579a78e8dd8b0e851485cd4cab6630c40474bd26"
C60_ACCEPTANCE_SUCCESS_PROOF = "5dd2bb8d5c67b43332fd7f736b1a47a6fb4f91803e228f232ca032c68aaf22c6"
C60_ACCEPTANCE_SUCCESS_BOOTSTRAP = "413d58f978902e9056ded908a8c1de25f13f1a1d9e9ac4a6d2654219ac842ad8"
C60_ACCEPTANCE_SUCCESS_LEASE = "490bb72cdd8d3fd55a9fe2793e827c27"
C60_ACCEPTANCE_SUCCESS_TERMINAL = "2bae0e09b21b46cfb349babb2a731ad8c908853b5e28fcc6ea0415586aab0a7c"
C60_ACCEPTANCE_SUCCESS_REASON = "terminal-original-push-after-verified-application-acceptance-success"
# Bind the three-case successor only after the actual protected revisions exist.
C60_OPERATING_SUCCESSOR_REUSABLE = '59bc5b4f89c326fd8f0c7813d86b6d271adcd34b'
C60_OPERATING_SUCCESSOR_WORKFLOW = 'ff1baf8601de5cf34457b4a8a22ede1a2f558418500b5e5f38a5b06fceae5dc4'
C60_OPERATING_SKIPPED_MAIN = "eb62b2e340ee25f5ca52965e6cde1b7e0ab30df4"
C60_OPERATING_SKIPPED_RUN = 49666788984
C60_OPERATING_SKIPPED_CHECKS = (152984416010, 152984416844, 152984417454)
C60_OPERATING_SKIPPED_REASON = "terminal-operating-push-skipped-before-native-intake"
C60_OPERATING_SKIPPED_GRAPH = '4f60b3039db98dcb518b07aa67c283a5bf2993a2c03c5ae5eceef22cf67fb2bb'
C60_OPERATING_SKIPPED_PROOF = 'f5b091a6b4a35b4ccb707f0c49f87305b2a48226f6e1c5361203fca8f78c5f0d'
C60_OPERATING_SKIPPED_JOB_COUNT = 20
C60_OPERATING_RECOVERY_REUSABLE = "15590c7cb52ebf7dc6d68f1419bb76ef0cf06144"
C60_OPERATING_RECOVERY_WORKFLOW = "abc7c0dc20e493eb3caf23ace5e2c291525421ee8774e9dc98c79d031f2b6163"
C60_OPERATING_PRELEASE_MAIN = "189b394385d05ac7235763ca52da0c7119912142"
C60_OPERATING_PRELEASE_RUN = 49698429121
C60_OPERATING_PRELEASE_CHECKS = (153094819235, 153100789158, 153101343733, 153101344267)
C60_OPERATING_PRELEASE_GRAPH = "2ef4718d5ac9df0a5419d3e224d4b8200bfd85cc435ef82aefaa8ab3b496ebc7"
C60_OPERATING_PRELEASE_PROOF = "f2fd42a915b7c789109939e3a49b36499bfbb475ea26b3b5340ecdd92bb7a1de"
C60_OPERATING_PRELEASE_REASON = "terminal-operating-push-before-configuration-seal"
OPERATING_JOB_TIMEOUT_SECONDS = 1500
C60_OPERATING_BUDGET_REUSABLE = "0f0fbee2faac8f67f2791710792de892f31fb8e1"
C60_OPERATING_BUDGET_WORKFLOW = "46218a2dcb600272b22e3bc7fe2edf751e122ae43ba53f06d42b80e13d126a6f"
C60_OPERATING_UNSEALED_MAIN = "ce54922919fb8a649dfe384bf651890b23fcc549"
C60_OPERATING_UNSEALED_RUN = 49801572908
C60_OPERATING_UNSEALED_CHECKS = (153441075206, 153593235301, 153595319803, 153595321739)
C60_OPERATING_UNSEALED_GRAPH = "3d22ee380bb05ed02617bf149a21291349ec0ad749f78a3bef444ac813de7de3"
C60_OPERATING_UNSEALED_PROOF = "678f424571b34244386d4e11027cfe90007080ce92e822639869f4702a125e8e"
C60_OPERATING_UNSEALED_REASON = "terminal-operating-push-with-unsealed-intake"
C60_OPERATING_UNSEALED_REUSABLE = "0f0fbee2faac8f67f2791710792de892f31fb8e1"
C60_OPERATING_UNSEALED_WORKFLOW = "d1a428c4b2ec02f38da2c95477ab5312bfe10471cf736afe91df67f2e5edf53b"
C60_OPERATING_UNSEALED_SUCCESSOR_REUSABLE = "1e3043185d416866251a7af96d53a213264b88e4"
C60_OPERATING_UNSEALED_SUCCESSOR_WORKFLOW = "7ac349f2397a5b2f896240c68c12a224656be88189d8b0148c31cbd8ff6c03b9"
C60_OPERATING_CLOSED_MAIN = "98580f1c954c97fde35783b9287b5bbb8536630f"
C60_OPERATING_CLOSED_RUN = 50374138173
C60_OPERATING_CLOSED_CHECKS = (155414124614, 155545628879, 155547466038, 155547467814)
C60_OPERATING_CLOSED_GRAPH = "7db251adadd66343ec42a19d90c247abb71c726c8ed9df9ed7db83d282b2505f"
C60_OPERATING_CLOSED_PROOF = "6a4576b22aa4b3de582c2a2012744923d3e6717f0e2fbcf831232027522269b9"
C60_OPERATING_CLOSED_BOOTSTRAP = "ccd73217964b893cc8511d9f1f7dc89ec7ad51a005a9ad0f72fe1b51c68ed081"
C60_OPERATING_CLOSED_REASON = "terminal-operating-push-with-closed-failure"
C60_OPERATING_CLOSED_SUCCESSOR_REUSABLE = "fd446b6b893bbde54d414df9920c5bca5d86c67c"
C60_OPERATING_CLOSED_SUCCESSOR_WORKFLOW = "9aa0153ca43e010fa7347918ab60a16f46a221291b4acaf5b9448d6a409ebb82"
C60_OPERATING_OBSERVER_MAIN = "764d912d07374f9f1bf6e57cceb72b62459c5f02"
C60_OPERATING_OBSERVER_RUN = 50489308097
C60_OPERATING_OBSERVER_CHECKS = (155790372047, 155800692229, 155802258999, 155802259807)
C60_OPERATING_OBSERVER_GRAPH = "c72263f7984a318dc2a3ce919b139dc3a48b976a19be364129e092eec26d0cf0"
C60_OPERATING_OBSERVER_PROOF = "41eba212a3e315076cdebded54d4bf2a4112f2b2a7b36c29968d56b700ba8757"
C60_OPERATING_OBSERVER_BOOTSTRAP = "1f21c8be767493bccdddf7e80783f96bc117ab400aef8c54066214052f662f27"
C60_OPERATING_OBSERVER_REASON = "terminal-operating-push-with-failed-observer"
# The hosted admission failed before assignment, leaving the observer bank unchanged.
C60_OPERATING_HOSTED_REFUSAL_MAIN = "93dc18010d94d2c09c7f529c20ea1ffd4f76b6d6"
C60_OPERATING_HOSTED_REFUSAL_RUN = 50511082645
C60_OPERATING_OBSERVER_SUCCESSOR_REUSABLE = "007a1f1697068523c94545952ad62926a1d78227"
C60_OPERATING_OBSERVER_SUCCESSOR_WORKFLOW = "6dd86ba20a7836ea148b0964140540afb65f7a22cd393d1977586d2a08fe39bf"


C60_OPERATING_PRESEAL_MAIN = "c3d1db8a9eac54a13200a8eedfc3132eeec76835"
C60_OPERATING_PRESEAL_RUN = 50531903449
C60_OPERATING_PRESEAL_CHECKS = (155922489274, 155932568113, 155933368687, 155933368084)
C60_OPERATING_PRESEAL_GRAPH = "e3430a543df3a3c2e63ac1d613331eda6aedbae00b8614cc501d569bcf38a4ea"
C60_OPERATING_PRESEAL_PROOF = "95f093d47d13153df8c933b6da511f1abfa2b72e6285ff7acd65938212fd00db"
C60_OPERATING_PRESEAL_SUCCESSOR_REUSABLE = "d18721c444ebdbd299bc7bb2514e189c350b6298"
C60_OPERATING_PRESEAL_SUCCESSOR_WORKFLOW = "64d8eadd5f4d002f6b661e5bafad76ee6ca2f7a1825da29bfc6036f351c759ac"


C60_OPERATING_STOP_MAIN = "598475acd9d4a10f3e4defb77f2fba84609be3bd"
C60_OPERATING_STOP_RUN = 50549927324
C60_OPERATING_STOP_CHECKS = (155978953534, 156140729720, 156141935560, 156141936129)
C60_OPERATING_STOP_GRAPH = "88c02e08486324cc8e9940044c10f0d146c024fb3fbbe0995c61b2c00b9b4d0d"
C60_OPERATING_STOP_PROOF = "c999f1a124436887f7cca76ff506d6b0bbc5b3d8673d2ece086d7101f5fabd6f"
C60_OPERATING_STOP_BOOTSTRAP = "a1df9e30b0a76d1978bdb0d23979601d4b8415d0fd46eebe8d55c369f59cd2d4"
C60_OPERATING_STOP_REASON = "terminal-operating-push-with-verified-stop"
C60_OPERATING_STOP_SUCCESSOR_REUSABLE = "56a9c65fb7ed6158613bd66d1adc21e503d51eae"
C60_OPERATING_STOP_SUCCESSOR_WORKFLOW = "64038dc94e6724d8e3290aa9d346f54fa65ae196261b331bb99bdae24bb1dd9d"


C60_OPERATING_RESULT_MAIN = "faf06f3c50267a40f724d546bad37db86e8e1752"
C60_OPERATING_RESULT_RUN = 50619621734
C60_OPERATING_RESULT_CHECKS = (156196422221, 156208243979, 156208835487, 156208839071)
C60_OPERATING_RESULT_GRAPH = "17bab048ea638c2f7db1ba08e1c9904599aabfa63e7b48f61a826ed44fb33281"
C60_OPERATING_RESULT_PROOF = "5e6e6c544c44d58fdf1b69be1f958bc166144face495fedbbd99dd957138e54a"
C60_OPERATING_RESULT_BOOTSTRAP = "3d4316103744516548e12e73ae179d85119c5e8835124e1d93dc2264244baf2c"
C60_OPERATING_RESULT_REASON = "terminal-operating-push-with-failed-result"
C60_OPERATING_RESULT_SUCCESSOR_REUSABLE = "17b9a62a8aa6dfd4de0511b32fadec50c2a6cfb8"
C60_OPERATING_RESULT_SUCCESSOR_WORKFLOW = "0d91e3b24c0ab0b81fab0c6bd74698e36039392cf974b2458c9f129e00e52aeb"
C60_BROKER_TIMEOUT_MAIN = "556cd873dbbd60a529de58f3bce8c35c6d822e7f"
C60_BROKER_TIMEOUT_RUN = 51020609111
C60_BROKER_TIMEOUT_CHECKS = (157525673909, 157549545965, 157551811417, 157551814382)
C60_BROKER_TIMEOUT_GRAPH = "c32d9c8a28625e7592f0bdeb36450b3279533d075a9ebda89feac2a57b6cc95b"
C60_BROKER_TIMEOUT_BOOTSTRAP = "d39ab7e06875e28d83c209418b5b9b8e70cffdc0db99af12b559df6d983fc4d4"
C60_BROKER_TIMEOUT_REASON = "terminal-operating-push-with-expired-broker-cancel"
C60_BROKER_TIMEOUT_PROOF = "3c860d9970a5ccdb65c8f4d6284e8b0567dbbc709823fa3af26881dd40f77198"
C60_BROKER_TIMEOUT_SUCCESSOR_REUSABLE = "a25bf35b5826eafb307fa02b27c9c1eb65d41f6f"
C60_BROKER_TIMEOUT_SUCCESSOR_WORKFLOW = "bccba2df3e6f1f6544007d8a46769db89d66d0867a3828bd975679859234329f"
C60_BROKER_AND_EXPIRY_MAIN = "3863a280471c47aeddde0db9c495221c6c43cc35"
C60_BROKER_AND_EXPIRY_RUN = 51188041652
C60_BROKER_AND_EXPIRY_CHECKS = (158105495171, 158133277477, 158136502435, 158142498534, 158143443824)
C60_BROKER_AND_EXPIRY_GRAPH = "7b3da569abaed4d9d00e448b47d3835ed0078189cf42d05c28cdb30b2393e02c"
C60_BROKER_AND_EXPIRY_BOOTSTRAP = "c2f48070a023452cb68c044b3afb861450ec13c398b312842b07c0231be5b027"
C60_BROKER_AND_EXPIRY_PROOF = "8bf9356f9645662b480bba392f0ba31ae75aaf85ddfd88c53cd7d1b872261893"
C60_BROKER_AND_EXPIRY_REASON = "terminal-operating-push-with-broker-success-and-closed-expiry"
C60_BROKER_AND_EXPIRY_SUCCESSOR_REUSABLE = "dfb64c105845b97ee971636894744ea0c1575a0b"
C60_BROKER_AND_EXPIRY_SUCCESSOR_WORKFLOW = "842008df48a702a861bf7c96ff50b92aa38f6fb4413470af550770569b4e6dea"


def c60_tiny_failure_native_projection(run, inventory, checks):
    """Prove that Tiny stopped the Main push before Runner01 was assigned."""
    graph = _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_TINY_FAILURE_GRAPH, C60_TINY_FAILURE_CHECKS, C60_TINY_FAILURE_MAIN,
        job_count=20)
    terminal = graph["run"]
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_TINY_FAILURE_RUN, 1, C60_TINY_FAILURE_MAIN, "push", "main", "completed", "failure"),
            "continuation-c60-tiny-terminal")
    jobs = {row["id"]: row for row in graph["jobs"]}
    tiny, aggregate, heavy = (jobs[identifier] for identifier in C60_TINY_FAILURE_CHECKS)
    require((tiny["name"], tiny["runner_id"], tiny["runner_group_id"], tiny["conclusion"])
            == ("Tiny matrix / keycloak-tiny / ubuntu-24.04", 80, 5, "failure")
            and (aggregate["name"], aggregate["conclusion"]) == ("Collection / Tiny", "failure")
            and (heavy["name"], heavy["runner_id"], heavy["runner_group_id"], heavy["conclusion"])
            == ("Heavy matrix / central protected validation", None, None, "skipped")
            and all(row["status"] == "completed" and row["runner_id"] != 78 and row["runner_group_id"] != 8
                    for row in jobs.values()), "continuation-c60-tiny-no-runner01-jobs")
    return graph


def c60_unsealed_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_UNSEALED_GRAPH, C60_UNSEALED_CHECKS, C60_UNSEALED_MAIN)
    terminal = graph["run"]
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_UNSEALED_RUN, 1, C60_UNSEALED_MAIN, "push", "main", "completed", "failure")
            and {row["id"] for row in graph["jobs"] if row["runner_id"] == 78 or row["runner_group_id"] == 8}
            == set(C60_UNSEALED_CHECKS), "continuation-c60-unsealed-native")
    return graph


def validate_c60_unsealed_intake(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_qualification_sha256",
                                "previous_closed_renewal_sha256", "previous_bootstrap", "previous_bank",
                                "intake_prefix"})
    require(type(value["schema"]) is int and value["schema"] == 1 and value["state"] == C60_UNSEALED_REASON
            and value["previous_qualification_sha256"] == FIFTY_SEVENTH_QUALIFICATION
            and value["previous_closed_renewal_sha256"] == C60_RENEWED_PROOF
            and ledger.digest(value) == C60_UNSEALED_PROOF
            and ledger.digest(value["native"]) == C60_UNSEALED_GRAPH,
            "continuation-c60-unsealed-evidence")
    return value


def c60_acceptance_unsealed_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_ACCEPTANCE_UNSEALED_GRAPH, C60_ACCEPTANCE_UNSEALED_CHECKS, C60_ACCEPTANCE_UNSEALED_MAIN)
    terminal = graph["run"]
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_ACCEPTANCE_UNSEALED_RUN, 1, C60_ACCEPTANCE_UNSEALED_MAIN, "push", "main", "completed", "failure")
            and {row["id"] for row in graph["jobs"] if row["runner_id"] == 78 or row["runner_group_id"] == 8}
            == set(C60_ACCEPTANCE_UNSEALED_CHECKS), "continuation-c60-acceptance-unsealed-native")
    return graph


def validate_c60_acceptance_unsealed_intake(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_qualification_sha256",
                                "previous_closed_acceptance_capture_sha256", "previous_bootstrap",
                                "previous_bank", "intake_prefix"})
    require(type(value["schema"]) is int and value["schema"] == 1 and value["state"] == C60_UNSEALED_REASON
            and value["previous_qualification_sha256"] == FIFTY_SEVENTH_QUALIFICATION
            and value["previous_closed_acceptance_capture_sha256"] == C60_ACCEPTANCE_CAPTURE_PROOF
            and ledger.digest(value) == C60_ACCEPTANCE_UNSEALED_PROOF
            and ledger.digest(value["native"]) == C60_ACCEPTANCE_UNSEALED_GRAPH,
            "continuation-c60-acceptance-unsealed-evidence")
    return value


def c60_acceptance_sealed_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_ACCEPTANCE_SEALED_GRAPH, C60_ACCEPTANCE_SEALED_CHECKS, C60_ACCEPTANCE_SEALED_MAIN)
    terminal = graph["run"]
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_ACCEPTANCE_SEALED_RUN, 1, C60_ACCEPTANCE_SEALED_MAIN, "push", "main", "completed", "failure")
            and {row["id"] for row in graph["jobs"] if row["runner_id"] == 78 or row["runner_group_id"] == 8}
            == set(C60_ACCEPTANCE_SEALED_CHECKS), "continuation-c60-acceptance-sealed-native")
    return graph


def validate_c60_acceptance_sealed_intake(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_qualification_sha256",
                                "previous_closed_acceptance_upload_sha256", "previous_bootstrap", "previous_bank",
                                "sealed_intake", "catalogues"})
    require(type(value["schema"]) is int and value["schema"] == 1 and value["state"] == C60_ACCEPTANCE_SEALED_REASON
            and value["previous_qualification_sha256"] == FIFTY_SEVENTH_QUALIFICATION
            and value["previous_closed_acceptance_upload_sha256"] == C60_ACCEPTANCE_UPLOAD_PROOF
            and ledger.digest(value) == C60_ACCEPTANCE_SEALED_PROOF
            and ledger.digest(value["native"]) == C60_ACCEPTANCE_SEALED_GRAPH,
            "continuation-c60-acceptance-sealed-evidence")
    return value


def c60_acceptance_final_observer_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_ACCEPTANCE_FINAL_OBSERVER_GRAPH, C60_ACCEPTANCE_FINAL_OBSERVER_CHECKS,
        C60_ACCEPTANCE_FINAL_OBSERVER_MAIN)
    terminal = graph["run"]
    jobs = {row["id"]: row for row in graph["jobs"] if row["runner_id"] == 78 or row["runner_group_id"] == 8}
    execution, observer = C60_ACCEPTANCE_FINAL_OBSERVER_CHECKS
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_ACCEPTANCE_FINAL_OBSERVER_RUN, 1, C60_ACCEPTANCE_FINAL_OBSERVER_MAIN,
                "push", "main", "completed", "failure")
            and set(jobs) == {execution, observer}
            and all((row["runner_id"], row["runner_group_id"], row["status"]) == (78, 8, "completed")
                    for row in jobs.values())
            and jobs[execution]["conclusion"] == "success" and jobs[observer]["conclusion"] == "failure",
            "continuation-c60-acceptance-final-observer-native")
    return graph


def validate_c60_acceptance_final_observer(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_qualification_sha256",
                                "previous_acceptance_sealed_intake_sha256", "retirement", "catalogues",
                                "lease_id", "native_terminal_sha256", "host_ifindex",
                                "uploaded_artifact", "instance_uuid"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_ACCEPTANCE_FINAL_OBSERVER_REASON
            and value["previous_qualification_sha256"] == FIFTY_SEVENTH_QUALIFICATION
            and value["previous_acceptance_sealed_intake_sha256"] == C60_ACCEPTANCE_SEALED_PROOF
            and ledger.digest(value) == C60_ACCEPTANCE_FINAL_OBSERVER_PROOF
            and ledger.digest(value["native"]) == C60_ACCEPTANCE_FINAL_OBSERVER_GRAPH,
            "continuation-c60-acceptance-final-observer-evidence")
    return value


def validate_c60_successful_acceptance(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_qualification_sha256",
                               "previous_closed_acceptance_observer_sha256", "retirement", "catalogues",
                               "final_receipt", "lease_id", "native_terminal_sha256", "host_ifindex"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_ACCEPTANCE_SUCCESS_REASON
            and value["previous_qualification_sha256"] == FIFTY_SEVENTH_QUALIFICATION
            and value["previous_closed_acceptance_observer_sha256"] == C60_ACCEPTANCE_FINAL_OBSERVER_PROOF
            and value["lease_id"] == C60_ACCEPTANCE_SUCCESS_LEASE
            and value["native_terminal_sha256"] == C60_ACCEPTANCE_SUCCESS_TERMINAL
            and ledger.digest(value) == C60_ACCEPTANCE_SUCCESS_PROOF
            and ledger.digest(value["native"]) == C60_ACCEPTANCE_SUCCESS_GRAPH,
            "continuation-c60-successful-acceptance-evidence")
    return value


def c60_successful_acceptance_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_ACCEPTANCE_SUCCESS_GRAPH, C60_ACCEPTANCE_SUCCESS_CHECKS, C60_ACCEPTANCE_SUCCESS_MAIN)
    terminal = graph["run"]
    jobs = {row["id"]: row for row in graph["jobs"] if row["runner_id"] == 78 or row["runner_group_id"] == 8}
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_ACCEPTANCE_SUCCESS_RUN, 1, C60_ACCEPTANCE_SUCCESS_MAIN, "push", "main", "completed", "success")
            and set(jobs) == set(C60_ACCEPTANCE_SUCCESS_CHECKS)
            and all(row["status"] == "completed" for row in graph["jobs"])
            and all((row["runner_id"], row["runner_group_id"], row["conclusion"]) == (78, 8, "success")
                    for row in jobs.values()), "continuation-c60-successful-acceptance-native")
    return graph


def validate_c60_operating_skipped(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_successful_acceptance_sha256",
                                "previous_bootstrap", "previous_bank"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_OPERATING_SKIPPED_REASON
            and value["previous_successful_acceptance_sha256"] == C60_ACCEPTANCE_SUCCESS_PROOF
            and ledger.digest(value) == C60_OPERATING_SKIPPED_PROOF
            and ledger.digest(value["native"]) == C60_OPERATING_SKIPPED_GRAPH,
            "continuation-c60-operating-skipped-evidence")
    return value


def c60_operating_skipped_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, C60_OPERATING_SUCCESSOR_REUSABLE,
        C60_OPERATING_SKIPPED_GRAPH, C60_OPERATING_SKIPPED_CHECKS, C60_OPERATING_SKIPPED_MAIN,
        job_count=C60_OPERATING_SKIPPED_JOB_COUNT)
    terminal = graph["run"]
    expected_cases = {"G06 operating failure", "G06 operating broker cancel", "G06 operating expiry"}
    cases = [row for row in graph["jobs"] if row["id"] in C60_OPERATING_SKIPPED_CHECKS]
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"])
            == (C60_OPERATING_SKIPPED_RUN, 1, C60_OPERATING_SKIPPED_MAIN, "push", "main", "completed")
            and {row["name"] for row in cases} == expected_cases
            and all(row["conclusion"] == "skipped" and row["runner_id"] is None for row in cases)
            and all(row["status"] == "completed" and row["runner_id"] != 78 and row["runner_group_id"] != 8
                    for row in graph["jobs"]), "continuation-c60-operating-skipped-native")
    return graph


def c60_operating_prelease_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, C60_OPERATING_RECOVERY_REUSABLE,
        C60_OPERATING_PRELEASE_GRAPH, C60_OPERATING_PRELEASE_CHECKS, C60_OPERATING_PRELEASE_MAIN)
    terminal = graph["run"]
    assigned = {row["id"]: row for row in graph["jobs"] if row["runner_id"] == 78 or row["runner_group_id"] == 8}
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_OPERATING_PRELEASE_RUN, 1, C60_OPERATING_PRELEASE_MAIN, "push", "main", "completed", "failure")
            and set(assigned) == set(C60_OPERATING_PRELEASE_CHECKS[:2])
            and all(row["status"] == "completed" for row in graph["jobs"])
            and all((row["runner_id"], row["runner_group_id"], row["conclusion"]) == (78, 8, "failure")
                    for row in assigned.values())
            and all((row["runner_id"], row["runner_group_id"], row["conclusion"]) == (None, None, "skipped")
                    for row in graph["jobs"] if row["id"] in C60_OPERATING_PRELEASE_CHECKS[2:]),
            "continuation-c60-operating-prelease-native")
    return graph


def validate_c60_operating_prelease(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_operating_skipped_sha256", "previous_bootstrap",
                                "previous_bank", "entries", "catalogues", "configuration_budget"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_OPERATING_PRELEASE_REASON
            and value["previous_operating_skipped_sha256"] == C60_OPERATING_SKIPPED_PROOF
            and ledger.digest(value) == C60_OPERATING_PRELEASE_PROOF
            and ledger.digest(value["native"]) == C60_OPERATING_PRELEASE_GRAPH,
            "continuation-c60-operating-prelease-evidence")
    return value


def c60_operating_unsealed_native_projection(run, inventory, checks):
    return _operating_preseal_graph(run, inventory, checks, C60_OPERATING_UNSEALED_REUSABLE,
        C60_OPERATING_UNSEALED_GRAPH, C60_OPERATING_UNSEALED_CHECKS, C60_OPERATING_UNSEALED_MAIN,
        C60_OPERATING_UNSEALED_RUN)


def c60_operating_preseal_native_projection(run, inventory, checks):
    return _operating_preseal_graph(run, inventory, checks, C60_OPERATING_OBSERVER_SUCCESSOR_REUSABLE,
        C60_OPERATING_PRESEAL_GRAPH, C60_OPERATING_PRESEAL_CHECKS, C60_OPERATING_PRESEAL_MAIN,
        C60_OPERATING_PRESEAL_RUN)


def _operating_preseal_graph(run, inventory, checks, reusable, digest, ids, source, run_id):
    graph = _terminal_native_projection(
        run, inventory, checks, reusable,
        digest, ids,
        source)
    terminal = graph["run"]
    assigned = {row["id"]: row for row in graph["jobs"]
                if row["runner_id"] == 78 or row["runner_group_id"] == 8}
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (run_id, 1, source,
                "push", "main", "completed", "failure")
            and set(assigned) == set(ids[:2])
            and all(row["status"] == "completed" for row in graph["jobs"])
            and all((row["runner_id"], row["runner_group_id"], row["conclusion"]) == (78, 8, "failure")
                    for row in assigned.values())
            and all((row["runner_id"], row["runner_group_id"], row["conclusion"]) == (None, None, "skipped")
                    for row in graph["jobs"] if row["id"] in ids[2:]),
            "continuation-c60-operating-unsealed-native")
    return graph


def validate_c60_operating_unsealed_intake(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_operating_prelease_sha256",
                                "previous_bootstrap", "previous_bank", "intake_prefix"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_OPERATING_UNSEALED_REASON
            and value["previous_operating_prelease_sha256"] == C60_OPERATING_PRELEASE_PROOF
            and ledger.digest(value) == C60_OPERATING_UNSEALED_PROOF
            and ledger.digest(value["native"]) == C60_OPERATING_UNSEALED_GRAPH,
            "continuation-c60-operating-unsealed-evidence")
    return value


def validate_c60_operating_preseal(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_operating_observer_sha256",
                                "previous_bootstrap", "previous_bank", "intake_prefix"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_OPERATING_UNSEALED_REASON
            and value["previous_operating_observer_sha256"] == C60_OPERATING_OBSERVER_PROOF
            and ledger.digest(value) == C60_OPERATING_PRESEAL_PROOF
            and ledger.digest(value["native"]) == C60_OPERATING_PRESEAL_GRAPH,
            "continuation-c60-operating-preseal-evidence")
    return value


def c60_operating_closed_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, C60_OPERATING_UNSEALED_SUCCESSOR_REUSABLE,
        C60_OPERATING_CLOSED_GRAPH, C60_OPERATING_CLOSED_CHECKS, C60_OPERATING_CLOSED_MAIN)
    terminal = graph["run"]
    assigned = {row["id"] for row in graph["jobs"] if row["runner_id"] == 78 or row["runner_group_id"] == 8}
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_OPERATING_CLOSED_RUN, 1, C60_OPERATING_CLOSED_MAIN, "push", "main", "completed", "failure")
            and assigned == set(C60_OPERATING_CLOSED_CHECKS[:2])
            and all(row["status"] == "completed" for row in graph["jobs"]),
            "continuation-c60-operating-closed-native")
    return graph


def validate_c60_operating_closed_failure(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_operating_unsealed_intake_sha256",
        "retirement", "catalogues", "private_archive", "lease_id", "native_terminal_sha256",
        "instance_uuid", "host_ifindex"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_OPERATING_CLOSED_REASON
            and value["previous_operating_unsealed_intake_sha256"] == C60_OPERATING_UNSEALED_PROOF
            and ledger.digest(value) == C60_OPERATING_CLOSED_PROOF
            and ledger.digest(value["native"]) == C60_OPERATING_CLOSED_GRAPH,
            "continuation-c60-operating-closed-evidence")
    return value


def c60_operating_observer_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, C60_OPERATING_CLOSED_SUCCESSOR_REUSABLE,
        C60_OPERATING_OBSERVER_GRAPH, C60_OPERATING_OBSERVER_CHECKS, C60_OPERATING_OBSERVER_MAIN)
    terminal = graph["run"]
    jobs = {row["id"]: row for row in graph["jobs"]}
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_OPERATING_OBSERVER_RUN, 1, C60_OPERATING_OBSERVER_MAIN, "push", "main", "completed", "failure")
            and {key for key, row in jobs.items() if row["runner_id"] == 78 or row["runner_group_id"] == 8}
            == set(C60_OPERATING_OBSERVER_CHECKS[:2])
            and [jobs[key]["conclusion"] for key in C60_OPERATING_OBSERVER_CHECKS]
            == ["success", "failure", "skipped", "skipped"]
            and all(row["status"] == "completed" for row in jobs.values()),
            "continuation-c60-operating-observer-native")
    return graph


def validate_c60_operating_observer(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_operating_closed_failure_sha256",
        "retirement", "catalogues", "private_archive", "lease_id", "native_terminal_sha256",
        "instance_uuid", "host_ifindex"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_OPERATING_OBSERVER_REASON
            and value["previous_operating_closed_failure_sha256"] == C60_OPERATING_CLOSED_PROOF
            and ledger.digest(value) == C60_OPERATING_OBSERVER_PROOF
            and ledger.digest(value["native"]) == C60_OPERATING_OBSERVER_GRAPH,
            "continuation-c60-operating-observer-evidence")
    return value


def c60_operating_stop_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, C60_OPERATING_PRESEAL_SUCCESSOR_REUSABLE,
        C60_OPERATING_STOP_GRAPH, C60_OPERATING_STOP_CHECKS, C60_OPERATING_STOP_MAIN)
    terminal = graph["run"]
    jobs = {row["id"]: row for row in graph["jobs"]}
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_OPERATING_STOP_RUN, 1, C60_OPERATING_STOP_MAIN, "push", "main", "completed", "failure")
            and {key for key, row in jobs.items() if row["runner_id"] == 78 or row["runner_group_id"] == 8}
            == set(C60_OPERATING_STOP_CHECKS[:2])
            and [jobs[key]["conclusion"] for key in C60_OPERATING_STOP_CHECKS]
            == ["failure", "success", "skipped", "skipped"]
            and all(row["status"] == "completed" for row in jobs.values()),
            "continuation-c60-operating-stop-native")
    return graph


def validate_c60_operating_stop(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_operating_preseal_sha256",
        "retirement", "catalogues", "private_archive", "lease_id", "native_terminal_sha256",
        "instance_uuid", "host_ifindex"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_OPERATING_STOP_REASON
            and value["previous_operating_preseal_sha256"] == C60_OPERATING_PRESEAL_PROOF
            and ledger.digest(value) == C60_OPERATING_STOP_PROOF
            and ledger.digest(value["native"]) == C60_OPERATING_STOP_GRAPH,
            "continuation-c60-operating-stop-evidence")
    return value


def c60_operating_result_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, C60_OPERATING_STOP_SUCCESSOR_REUSABLE,
        C60_OPERATING_RESULT_GRAPH, C60_OPERATING_RESULT_CHECKS, C60_OPERATING_RESULT_MAIN)
    terminal = graph["run"]
    jobs = {row["id"]: row for row in graph["jobs"]}
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_OPERATING_RESULT_RUN, 1, C60_OPERATING_RESULT_MAIN, "push", "main", "completed", "failure")
            and {key for key, row in jobs.items() if row["runner_id"] == 78 or row["runner_group_id"] == 8}
            == set(C60_OPERATING_RESULT_CHECKS[:2])
            and [jobs[key]["conclusion"] for key in C60_OPERATING_RESULT_CHECKS]
            == ["success", "failure", "skipped", "skipped"]
            and all(row["status"] == "completed" for row in jobs.values()),
            "continuation-c60-operating-result-native")
    return graph


def validate_c60_operating_result(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_operating_stop_sha256",
        "retirement", "catalogues", "private_archive", "lease_id", "native_terminal_sha256",
        "instance_uuid", "host_ifindex"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_OPERATING_RESULT_REASON
            and value["previous_operating_stop_sha256"] == C60_OPERATING_STOP_PROOF
            and ledger.digest(value) == C60_OPERATING_RESULT_PROOF
            and ledger.digest(value["native"]) == C60_OPERATING_RESULT_GRAPH,
            "continuation-c60-operating-result-evidence")
    return value


def c60_broker_timeout_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, C60_OPERATING_RESULT_SUCCESSOR_REUSABLE,
        C60_BROKER_TIMEOUT_GRAPH, C60_BROKER_TIMEOUT_CHECKS, C60_BROKER_TIMEOUT_MAIN)
    terminal = graph["run"]
    jobs = {row["id"]: row for row in graph["jobs"]}
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_BROKER_TIMEOUT_RUN, 1, C60_BROKER_TIMEOUT_MAIN, "push", "main", "completed", "failure")
            and {key for key, row in jobs.items() if row["runner_id"] == 78 or row["runner_group_id"] == 8}
            == set(C60_BROKER_TIMEOUT_CHECKS[:2])
            and [jobs[key]["conclusion"] for key in C60_BROKER_TIMEOUT_CHECKS]
            == ["failure", "failure", "skipped", "skipped"]
            and all(row["status"] == "completed" for row in jobs.values()),
            "continuation-c60-broker-timeout-native")
    return graph


def validate_c60_broker_timeout(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_operating_result_sha256",
        "retirement", "catalogues", "private_archive", "lease_id", "native_terminal_sha256",
        "instance_uuid", "host_ifindex"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_BROKER_TIMEOUT_REASON
            and value["previous_operating_result_sha256"] == C60_OPERATING_RESULT_PROOF
            and ledger.digest(value) == C60_BROKER_TIMEOUT_PROOF
            and ledger.digest(value["native"]) == C60_BROKER_TIMEOUT_GRAPH,
            "continuation-c60-broker-timeout-evidence")
    return value


def c60_broker_and_expiry_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, C60_BROKER_TIMEOUT_SUCCESSOR_REUSABLE, C60_BROKER_AND_EXPIRY_GRAPH,
        C60_BROKER_AND_EXPIRY_CHECKS, C60_BROKER_AND_EXPIRY_MAIN, job_count=28)
    original = graph["run"]
    jobs = {row["id"]: row for row in graph["jobs"]}
    require((original["id"], original["run_attempt"], original["head_sha"], original["event"],
             original["head_branch"], original["status"], original["conclusion"])
            == (C60_BROKER_AND_EXPIRY_RUN, 1, C60_BROKER_AND_EXPIRY_MAIN, "push", "main", "completed", "failure")
            and {key for key, row in jobs.items() if row["runner_id"] == 78 or row["runner_group_id"] == 8}
            == set(C60_BROKER_AND_EXPIRY_CHECKS[:4])
            and [jobs[key]["conclusion"] for key in C60_BROKER_AND_EXPIRY_CHECKS]
            == ["success", "success", "failure", "failure", "skipped"]
            and all(row["status"] == "completed" for row in jobs.values()),
            "continuation-c60-broker-and-expiry-native")
    return graph


def validate_c60_broker_and_expiry(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_broker_timeout_sha256", "origin"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_BROKER_AND_EXPIRY_REASON
            and value["previous_broker_timeout_sha256"] == C60_BROKER_TIMEOUT_PROOF
            and ledger.digest(value) == C60_BROKER_AND_EXPIRY_PROOF
            and ledger.digest(value["native"]) == C60_BROKER_AND_EXPIRY_GRAPH,
            "continuation-c60-broker-and-expiry-evidence")
    return value


def fifty_seventh_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_REUSABLE,
        FIFTY_SEVENTH_GRAPH, FIFTY_SEVENTH_CHECKS, FIFTY_SEVENTH_MAIN)


def _validate_fifty_seventh_descriptor(value, workflow_sha256, reusable_sha):
    require(all(type(item) is str for item in (
                FIFTY_SEVENTH_QUALIFICATION, FIFTY_SEVENTH_DELIVERY_MAIN,
                FIFTY_SEVENTH_SUCCESSOR_REUSABLE, FIFTY_SEVENTH_SUCCESSOR_WORKFLOW)),
            "continuation-fifty-seventh-successor-unpublished")
    cell_contract._commit(FIFTY_SEVENTH_DELIVERY_MAIN)
    cell_contract._commit(FIFTY_SEVENTH_SUCCESSOR_REUSABLE)
    engine_policy._hash(FIFTY_SEVENTH_SUCCESSOR_WORKFLOW)
    fields = {"schema", "reason", "qualification", "successor"}
    followup = "failed_delivery" in value
    before_intake = followup and "pre_intake" in value
    closed_vm = before_intake and "closed_vm" in value
    closed_renewal = closed_vm and "closed_renewal" in value
    unsealed_intake = closed_renewal and "unsealed_intake" in value
    closed_heartbeat = unsealed_intake and "closed_heartbeat" in value
    successful_heavy = closed_heartbeat and "successful_heavy" in value
    closed_acceptance = successful_heavy and "closed_acceptance" in value
    closed_acceptance_renewal = closed_acceptance and "closed_acceptance_renewal" in value
    closed_acceptance_pre_engine = closed_acceptance_renewal and "closed_acceptance_pre_engine" in value
    closed_acceptance_capture = closed_acceptance_pre_engine and "closed_acceptance_capture" in value
    acceptance_unsealed = closed_acceptance_capture and "acceptance_unsealed_intake" in value
    closed_acceptance_upload = acceptance_unsealed and "closed_acceptance_upload" in value
    acceptance_sealed = closed_acceptance_upload and "acceptance_sealed_intake" in value
    final_observer_failed = acceptance_sealed and "closed_acceptance_observer" in value
    successful_acceptance = final_observer_failed and "successful_acceptance" in value
    operating_skipped = successful_acceptance and "operating_skipped" in value
    operating_prelease = operating_skipped and "operating_prelease" in value
    operating_unsealed = operating_prelease and "operating_unsealed_intake" in value
    operating_closed = operating_unsealed and "closed_operating_failure" in value
    operating_observer = operating_closed and "closed_operating_observer" in value
    preseal = operating_observer and "operating_preseal" in value
    stopped = preseal and "closed_operating_stop" in value
    failed_result = stopped and "closed_operating_result" in value
    broker_timeout = failed_result and "closed_broker_timeout" in value
    broker_and_expiry = broker_timeout and "closed_broker_and_expiry" in value
    if followup:
        fields.add("failed_delivery")
    if before_intake:
        fields.add("pre_intake")
    if closed_vm:
        fields.add("closed_vm")
    if closed_renewal:
        fields.add("closed_renewal")
    if unsealed_intake:
        fields.add("unsealed_intake")
    if closed_heartbeat:
        fields.add("closed_heartbeat")
    if successful_heavy:
        fields.add("successful_heavy")
    if closed_acceptance:
        fields.add("closed_acceptance")
    if closed_acceptance_renewal:
        fields.add("closed_acceptance_renewal")
    if closed_acceptance_pre_engine:
        fields.add("closed_acceptance_pre_engine")
    if closed_acceptance_capture:
        fields.add("closed_acceptance_capture")
    if acceptance_unsealed:
        fields.add("acceptance_unsealed_intake")
    if closed_acceptance_upload:
        fields.add("closed_acceptance_upload")
    if acceptance_sealed:
        fields.add("acceptance_sealed_intake")
    if final_observer_failed:
        fields.add("closed_acceptance_observer")
    if successful_acceptance:
        fields.add("successful_acceptance")
    if operating_skipped:
        fields.add("operating_skipped")
    if operating_prelease:
        fields.add("operating_prelease")
    if operating_unsealed:
        fields.add("operating_unsealed_intake")
    if operating_closed:
        fields.add("closed_operating_failure")
    if operating_observer:
        fields.add("closed_operating_observer")
    if preseal:
        fields.add("operating_preseal")
    if stopped:
        fields.add("closed_operating_stop")
    if failed_result:
        fields.add("closed_operating_result")
    if broker_timeout:
        fields.add("closed_broker_timeout")
    if broker_and_expiry:
        fields.add("closed_broker_and_expiry")
    engine_policy._keys(value, fields)
    ref = engine_policy._keys(value["qualification"], {"path", "sha256"})
    engine_policy._path(ref["path"])
    reason = C60_PRELEASE_REASON if followup else FIFTY_SEVENTH_REASON
    if before_intake:
        reason = C60_PRE_INTAKE_REASON
    if closed_vm:
        reason = C60_CLOSED_REASON
    if unsealed_intake and not closed_heartbeat:
        reason = C60_UNSEALED_REASON
    if successful_heavy:
        reason = C60_HEAVY_SUCCESS_REASON
    if closed_acceptance:
        reason = C60_ACCEPTANCE_CLOSED_REASON
    if closed_acceptance_renewal:
        reason = C60_ACCEPTANCE_RENEWAL_REASON
    if closed_acceptance_pre_engine:
        reason = C60_ACCEPTANCE_PRE_ENGINE_REASON
    if closed_acceptance_capture:
        reason = C60_ACCEPTANCE_CAPTURE_REASON
    if acceptance_unsealed:
        reason = C60_UNSEALED_REASON
    if closed_acceptance_upload:
        reason = C60_ACCEPTANCE_UPLOAD_REASON
    if acceptance_sealed:
        reason = C60_ACCEPTANCE_SEALED_REASON
    if final_observer_failed:
        reason = C60_ACCEPTANCE_FINAL_OBSERVER_REASON
    if successful_acceptance:
        reason = C60_ACCEPTANCE_SUCCESS_REASON
    if operating_skipped:
        reason = C60_OPERATING_SKIPPED_REASON
    if operating_prelease:
        reason = C60_OPERATING_PRELEASE_REASON
    if operating_unsealed:
        reason = C60_OPERATING_UNSEALED_REASON
    if operating_closed:
        reason = C60_OPERATING_CLOSED_REASON
    if operating_observer:
        reason = C60_OPERATING_OBSERVER_REASON
    if preseal:
        reason = C60_OPERATING_UNSEALED_REASON
    if stopped:
        reason = C60_OPERATING_STOP_REASON
    if failed_result:
        reason = C60_OPERATING_RESULT_REASON
    if broker_timeout:
        reason = C60_BROKER_TIMEOUT_REASON
    if broker_and_expiry:
        reason = C60_BROKER_AND_EXPIRY_REASON
    require(type(value["schema"]) is int and value["schema"] == 57
            and value["reason"] == reason
            and ref["sha256"] == FIFTY_SEVENTH_QUALIFICATION,
            "continuation-fifty-seventh-qualification")
    if followup:
        failed = engine_policy._keys(value["failed_delivery"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_PRELEASE_PROOF, "continuation-c60-terminal-proof")
    if before_intake:
        failed = engine_policy._keys(value["pre_intake"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_PRE_INTAKE_PROOF, "continuation-c60-before-intake-proof")
    if closed_vm:
        failed = engine_policy._keys(value["closed_vm"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_CLOSED_PROOF, "continuation-c60-closed-vm-proof")
    if closed_renewal:
        failed = engine_policy._keys(value["closed_renewal"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_RENEWED_PROOF, "continuation-c60-closed-renewal-proof")
    if unsealed_intake:
        failed = engine_policy._keys(value["unsealed_intake"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_UNSEALED_PROOF, "continuation-c60-unsealed-proof")
    if closed_heartbeat:
        failed = engine_policy._keys(value["closed_heartbeat"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_HEARTBEAT_PROOF, "continuation-c60-closed-heartbeat-proof")
    if successful_heavy:
        success = engine_policy._keys(value["successful_heavy"], {"path", "sha256"})
        engine_policy._path(success["path"])
        require(success["sha256"] == C60_HEAVY_SUCCESS_PROOF, "continuation-c60-successful-heavy-proof")
    if closed_acceptance:
        failed = engine_policy._keys(value["closed_acceptance"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_ACCEPTANCE_CLOSED_PROOF, "continuation-c60-closed-acceptance-proof")
    if closed_acceptance_renewal:
        failed = engine_policy._keys(value["closed_acceptance_renewal"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_ACCEPTANCE_RENEWAL_PROOF, "continuation-c60-acceptance-renewal-proof")
    if closed_acceptance_pre_engine:
        failed = engine_policy._keys(value["closed_acceptance_pre_engine"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_ACCEPTANCE_PRE_ENGINE_PROOF, "continuation-c60-acceptance-pre-engine-proof")
    if closed_acceptance_capture:
        failed = engine_policy._keys(value["closed_acceptance_capture"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_ACCEPTANCE_CAPTURE_PROOF, "continuation-c60-acceptance-capture-proof")
    if acceptance_unsealed:
        failed = engine_policy._keys(value["acceptance_unsealed_intake"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_ACCEPTANCE_UNSEALED_PROOF, "continuation-c60-acceptance-unsealed-proof")
    if closed_acceptance_upload:
        failed = engine_policy._keys(value["closed_acceptance_upload"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_ACCEPTANCE_UPLOAD_PROOF, "continuation-c60-acceptance-upload-proof")
    if acceptance_sealed:
        failed = engine_policy._keys(value["acceptance_sealed_intake"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_ACCEPTANCE_SEALED_PROOF, "continuation-c60-acceptance-sealed-proof")
    if final_observer_failed:
        failed = engine_policy._keys(value["closed_acceptance_observer"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_ACCEPTANCE_FINAL_OBSERVER_PROOF,
                "continuation-c60-acceptance-final-observer-proof")
    expected_reusable = FIFTY_SEVENTH_SUCCESSOR_REUSABLE
    successor = value["successor"]
    first_parent = C60_PRELEASE_MAIN if followup else FIFTY_SEVENTH_DELIVERY_MAIN
    previous_run = C60_PRELEASE_RUN if followup else FIFTY_SEVENTH_RUN
    expected_workflow = C60_PRELEASE_WORKFLOW if followup else FIFTY_SEVENTH_SUCCESSOR_WORKFLOW
    if before_intake:
        first_parent, previous_run, expected_workflow = (
            C60_PRE_INTAKE_MAIN, C60_PRE_INTAKE_RUN, C60_PRE_INTAKE_WORKFLOW)
    if closed_vm:
        first_parent, previous_run, expected_workflow = (
            C60_CLOSED_MAIN, C60_CLOSED_RUN, C60_CLOSED_WORKFLOW)
    if closed_renewal:
        first_parent, previous_run, expected_workflow = (
            C60_RENEWED_MAIN, C60_RENEWED_RUN, C60_RENEWED_WORKFLOW)
        if workflow_sha256 == C60_TINY_FAILURE_WORKFLOW:
            first_parent, previous_run, expected_workflow = (
                C60_TINY_FAILURE_MAIN, C60_TINY_FAILURE_RUN, C60_TINY_FAILURE_WORKFLOW)
    if unsealed_intake:
        first_parent, previous_run, expected_workflow = (
            C60_UNSEALED_MAIN, C60_UNSEALED_RUN, C60_UNSEALED_WORKFLOW)
    if closed_heartbeat:
        first_parent, previous_run, expected_workflow = (
            C60_HEARTBEAT_MAIN, C60_HEARTBEAT_RUN, C60_HEARTBEAT_WORKFLOW)
    if successful_heavy:
        first_parent, previous_run, expected_workflow = (
            C60_HEAVY_SUCCESS_MAIN, C60_HEAVY_SUCCESS_RUN, C60_HEAVY_SUCCESS_WORKFLOW)
    if closed_acceptance:
        first_parent, previous_run, expected_workflow = (
            C60_ACCEPTANCE_CLOSED_MAIN, C60_ACCEPTANCE_CLOSED_RUN, C60_ACCEPTANCE_RETRY_WORKFLOW)
    if closed_acceptance_renewal:
        first_parent, previous_run, expected_workflow = (
            C60_ACCEPTANCE_RENEWAL_MAIN, C60_ACCEPTANCE_RENEWAL_RUN, C60_ACCEPTANCE_RENEWAL_WORKFLOW)
    if closed_acceptance_pre_engine:
        first_parent, previous_run, expected_workflow = (
            C60_ACCEPTANCE_PRE_ENGINE_MAIN, C60_ACCEPTANCE_PRE_ENGINE_RUN, C60_ACCEPTANCE_PRE_ENGINE_WORKFLOW)
    if closed_acceptance_capture:
        first_parent, previous_run, expected_workflow = (
            C60_ACCEPTANCE_CAPTURE_MAIN, C60_ACCEPTANCE_CAPTURE_RUN, C60_ACCEPTANCE_CAPTURE_WORKFLOW)
    if acceptance_unsealed:
        first_parent, previous_run, expected_workflow = (
            C60_ACCEPTANCE_UNSEALED_MAIN, C60_ACCEPTANCE_UNSEALED_RUN, C60_ACCEPTANCE_UNSEALED_WORKFLOW)
    if closed_acceptance_upload:
        first_parent, previous_run, expected_workflow = (
            C60_ACCEPTANCE_UPLOAD_MAIN, C60_ACCEPTANCE_UPLOAD_RUN, C60_ACCEPTANCE_UPLOAD_WORKFLOW)
    if acceptance_sealed:
        first_parent, previous_run, expected_workflow = (
            C60_ACCEPTANCE_SEALED_MAIN, C60_ACCEPTANCE_SEALED_RUN, C60_ACCEPTANCE_SEALED_WORKFLOW)
    if final_observer_failed:
        first_parent, previous_run, expected_workflow = (
            C60_ACCEPTANCE_FINAL_OBSERVER_MAIN, C60_ACCEPTANCE_FINAL_OBSERVER_RUN,
            C60_ACCEPTANCE_FINAL_OBSERVER_WORKFLOW)
    if successful_acceptance:
        success = engine_policy._keys(value["successful_acceptance"], {"path", "sha256"})
        engine_policy._path(success["path"])
        require(success["sha256"] == C60_ACCEPTANCE_SUCCESS_PROOF, "continuation-c60-successful-acceptance-proof")
        require(type(C60_OPERATING_SUCCESSOR_REUSABLE) is str and type(C60_OPERATING_SUCCESSOR_WORKFLOW) is str,
                "continuation-c60-operating-successor-unpublished")
        expected_reusable = cell_contract._commit(C60_OPERATING_SUCCESSOR_REUSABLE)
        require(expected_reusable not in {FIFTY_SEVENTH_SUCCESSOR_REUSABLE, "0" * 40},
                "continuation-c60-operating-successor-reusable")
        first_parent, previous_run, expected_workflow = (
            C60_ACCEPTANCE_SUCCESS_MAIN, C60_ACCEPTANCE_SUCCESS_RUN,
            engine_policy._hash(C60_OPERATING_SUCCESSOR_WORKFLOW))
    if operating_skipped:
        skipped = engine_policy._keys(value["operating_skipped"], {"path", "sha256"})
        engine_policy._path(skipped["path"])
        require(type(C60_OPERATING_SKIPPED_PROOF) is str and skipped["sha256"] == C60_OPERATING_SKIPPED_PROOF
                and type(C60_OPERATING_RECOVERY_REUSABLE) is str and type(C60_OPERATING_RECOVERY_WORKFLOW) is str,
                "continuation-c60-operating-recovery-proof")
        expected_reusable = cell_contract._commit(C60_OPERATING_RECOVERY_REUSABLE)
        require(expected_reusable not in {FIFTY_SEVENTH_SUCCESSOR_REUSABLE, C60_OPERATING_SUCCESSOR_REUSABLE, "0" * 40},
                "continuation-c60-operating-recovery-reusable")
        first_parent, previous_run, expected_workflow = (
            C60_OPERATING_SKIPPED_MAIN, C60_OPERATING_SKIPPED_RUN,
            engine_policy._hash(C60_OPERATING_RECOVERY_WORKFLOW))
    if operating_prelease:
        terminal = engine_policy._keys(value["operating_prelease"], {"path", "sha256"})
        engine_policy._path(terminal["path"])
        require(terminal["sha256"] == C60_OPERATING_PRELEASE_PROOF
                and type(C60_OPERATING_BUDGET_REUSABLE) is str and type(C60_OPERATING_BUDGET_WORKFLOW) is str,
                "continuation-c60-operating-prelease-proof")
        expected_reusable = cell_contract._commit(C60_OPERATING_BUDGET_REUSABLE)
        require(expected_reusable not in {FIFTY_SEVENTH_SUCCESSOR_REUSABLE, C60_OPERATING_SUCCESSOR_REUSABLE,
                                          C60_OPERATING_RECOVERY_REUSABLE, "0" * 40},
                "continuation-c60-operating-budget-reusable")
        first_parent, previous_run, expected_workflow = (
            C60_OPERATING_PRELEASE_MAIN, C60_OPERATING_PRELEASE_RUN,
            engine_policy._hash(C60_OPERATING_BUDGET_WORKFLOW))
    if operating_unsealed:
        failed = engine_policy._keys(value["operating_unsealed_intake"], {"path", "sha256"})
        engine_policy._path(failed["path"])
        require(failed["sha256"] == C60_OPERATING_UNSEALED_PROOF,
                "continuation-c60-operating-unsealed-proof")
        expected_reusable = cell_contract._commit(C60_OPERATING_UNSEALED_SUCCESSOR_REUSABLE)
        first_parent, previous_run, expected_workflow = (
            C60_OPERATING_UNSEALED_MAIN, C60_OPERATING_UNSEALED_RUN,
            engine_policy._hash(C60_OPERATING_UNSEALED_SUCCESSOR_WORKFLOW))
    if operating_closed:
        closed = engine_policy._keys(value["closed_operating_failure"], {"path", "sha256"})
        engine_policy._path(closed["path"])
        require(closed["sha256"] == C60_OPERATING_CLOSED_PROOF
                and type(C60_OPERATING_CLOSED_SUCCESSOR_REUSABLE) is str
                and type(C60_OPERATING_CLOSED_SUCCESSOR_WORKFLOW) is str,
                "continuation-c60-operating-closed-proof")
        expected_reusable = cell_contract._commit(C60_OPERATING_CLOSED_SUCCESSOR_REUSABLE)
        first_parent, previous_run, expected_workflow = (
            C60_OPERATING_CLOSED_MAIN, C60_OPERATING_CLOSED_RUN,
            engine_policy._hash(C60_OPERATING_CLOSED_SUCCESSOR_WORKFLOW))
    if operating_observer:
        observer = engine_policy._keys(value["closed_operating_observer"], {"path", "sha256"})
        engine_policy._path(observer["path"])
        require(observer["sha256"] == C60_OPERATING_OBSERVER_PROOF, "continuation-c60-operating-observer-proof")
        expected_reusable = cell_contract._commit(C60_OPERATING_OBSERVER_SUCCESSOR_REUSABLE)
        first_parent, previous_run, expected_workflow = (
            C60_OPERATING_HOSTED_REFUSAL_MAIN, C60_OPERATING_HOSTED_REFUSAL_RUN,
            engine_policy._hash(C60_OPERATING_OBSERVER_SUCCESSOR_WORKFLOW))
    if preseal:
        pending = engine_policy._keys(value["operating_preseal"], {"path", "sha256"})
        engine_policy._path(pending["path"])
        require(pending["sha256"] == C60_OPERATING_PRESEAL_PROOF, "continuation-c60-operating-preseal-proof")
        expected_reusable = cell_contract._commit(C60_OPERATING_PRESEAL_SUCCESSOR_REUSABLE)
        first_parent, previous_run, expected_workflow = (
            C60_OPERATING_PRESEAL_MAIN, C60_OPERATING_PRESEAL_RUN,
            engine_policy._hash(C60_OPERATING_PRESEAL_SUCCESSOR_WORKFLOW))
    if stopped:
        stop = engine_policy._keys(value["closed_operating_stop"], {"path", "sha256"})
        engine_policy._path(stop["path"])
        require(stop["sha256"] == C60_OPERATING_STOP_PROOF, "continuation-c60-operating-stop-proof")
        expected_reusable = cell_contract._commit(C60_OPERATING_STOP_SUCCESSOR_REUSABLE)
        first_parent, previous_run, expected_workflow = (
            C60_OPERATING_STOP_MAIN, C60_OPERATING_STOP_RUN,
            engine_policy._hash(C60_OPERATING_STOP_SUCCESSOR_WORKFLOW))
    if failed_result:
        result = engine_policy._keys(value["closed_operating_result"], {"path", "sha256"})
        engine_policy._path(result["path"])
        require(result["sha256"] == C60_OPERATING_RESULT_PROOF, "continuation-c60-operating-result-proof")
        require(type(C60_OPERATING_RESULT_SUCCESSOR_REUSABLE) is str
                and type(C60_OPERATING_RESULT_SUCCESSOR_WORKFLOW) is str,
                "continuation-c60-operating-result-unpublished")
        expected_reusable = cell_contract._commit(C60_OPERATING_RESULT_SUCCESSOR_REUSABLE)
        first_parent, previous_run, expected_workflow = (
            C60_OPERATING_RESULT_MAIN, C60_OPERATING_RESULT_RUN,
            engine_policy._hash(C60_OPERATING_RESULT_SUCCESSOR_WORKFLOW))
    if broker_timeout:
        result = engine_policy._keys(value["closed_broker_timeout"], {"path", "sha256"})
        engine_policy._path(result["path"])
        require(type(C60_BROKER_TIMEOUT_PROOF) is str and result["sha256"] == C60_BROKER_TIMEOUT_PROOF, "continuation-c60-broker-timeout-proof")
        require(type(C60_BROKER_TIMEOUT_SUCCESSOR_REUSABLE) is str
                and type(C60_BROKER_TIMEOUT_SUCCESSOR_WORKFLOW) is str,
                "continuation-c60-broker-timeout-unpublished")
        expected_reusable = cell_contract._commit(C60_BROKER_TIMEOUT_SUCCESSOR_REUSABLE)
        first_parent, previous_run, expected_workflow = (
            C60_BROKER_TIMEOUT_MAIN, C60_BROKER_TIMEOUT_RUN,
            engine_policy._hash(C60_BROKER_TIMEOUT_SUCCESSOR_WORKFLOW))
    if broker_and_expiry:
        closed = engine_policy._keys(value["closed_broker_and_expiry"], {"path", "sha256"})
        engine_policy._path(closed["path"])
        require(closed["sha256"] == C60_BROKER_AND_EXPIRY_PROOF, "continuation-c60-broker-and-expiry-proof")
        expected_reusable = cell_contract._commit(C60_BROKER_AND_EXPIRY_SUCCESSOR_REUSABLE)
        first_parent, previous_run, expected_workflow = (
            C60_BROKER_AND_EXPIRY_MAIN, C60_BROKER_AND_EXPIRY_RUN,
            engine_policy._hash(C60_BROKER_AND_EXPIRY_SUCCESSOR_WORKFLOW))
    _validate_pinned_operating_successor(
        successor, workflow_sha256, reusable_sha,
        first_parent=first_parent,
        expected_workflow=expected_workflow,
        expected_reusable=expected_reusable,
        reason="continuation-fifty-seventh-successor")
    require(successor["source_sha"] != first_parent and successor["run_id"] > previous_run,
            "continuation-fifty-seventh-replay")
    return value


def validate_c60_prelease_delivery(value):
    """Keep the original terminal GitHub graph and both Root seals immutable."""
    engine_policy._keys(value, {"schema", "state", "previous_qualification_sha256", "native", "retirement"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_PRELEASE_REASON
            and value["previous_qualification_sha256"] == FIFTY_SEVENTH_QUALIFICATION
            and ledger.digest(value) == C60_PRELEASE_PROOF
            and ledger.digest(value["native"]) == C60_PRELEASE_GRAPH,
            "continuation-c60-terminal-evidence")
    return value


def c60_prelease_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_PRELEASE_GRAPH, C60_PRELEASE_CHECKS, C60_PRELEASE_MAIN,
    )


def validate_c60_before_intake(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_qualification_sha256",
                                "previous_failed_delivery_sha256", "previous_bootstrap", "previous_bank"})
    require(type(value["schema"]) is int and value["schema"] == 1 and value["state"] == C60_PRE_INTAKE_REASON
            and value["previous_qualification_sha256"] == FIFTY_SEVENTH_QUALIFICATION
            and value["previous_failed_delivery_sha256"] == C60_PRELEASE_PROOF
            and ledger.digest(value) == C60_PRE_INTAKE_PROOF
            and ledger.digest(value["native"]) == C60_PRE_INTAKE_GRAPH,
            "continuation-c60-before-intake-evidence")
    return value


def c60_before_intake_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_PRE_INTAKE_GRAPH, C60_PRE_INTAKE_CHECKS, C60_PRE_INTAKE_MAIN,
    )


def validate_c60_closed_vm(value, *, renewed=False, after_unsealed=False, after_heavy_success=False,
                           after_closed_acceptance=False, after_capture_delivery=False,
                           after_upload_delivery=False):
    """Bind a failed run's closed VM and original private archive."""
    reason = C60_CLOSED_REASON
    if after_upload_delivery:
        previous = {"previous_acceptance_unsealed_intake_sha256": C60_ACCEPTANCE_UNSEALED_PROOF}
        lease, terminal, proof, graph = (C60_ACCEPTANCE_UPLOAD_LEASE, C60_ACCEPTANCE_UPLOAD_TERMINAL,
                                        C60_ACCEPTANCE_UPLOAD_PROOF, C60_ACCEPTANCE_UPLOAD_GRAPH)
        reason = C60_ACCEPTANCE_UPLOAD_REASON
    elif after_capture_delivery:
        previous = {"previous_closed_acceptance_pre_engine_sha256": C60_ACCEPTANCE_PRE_ENGINE_PROOF}
        lease, terminal, proof, graph = (C60_ACCEPTANCE_CAPTURE_LEASE, C60_ACCEPTANCE_CAPTURE_TERMINAL,
                                        C60_ACCEPTANCE_CAPTURE_PROOF, C60_ACCEPTANCE_CAPTURE_GRAPH)
        reason = C60_ACCEPTANCE_CAPTURE_REASON
    elif after_closed_acceptance:
        previous = {"previous_closed_acceptance_sha256": C60_ACCEPTANCE_CLOSED_PROOF}
        lease, terminal, proof, graph = (
            C60_ACCEPTANCE_RENEWAL_LEASE, C60_ACCEPTANCE_RENEWAL_TERMINAL,
            C60_ACCEPTANCE_RENEWAL_PROOF, C60_ACCEPTANCE_RENEWAL_GRAPH)
        reason = C60_ACCEPTANCE_RENEWAL_REASON
    elif after_heavy_success:
        previous = {"previous_successful_heavy_sha256": C60_HEAVY_SUCCESS_PROOF}
        lease, terminal, proof, graph = (C60_ACCEPTANCE_CLOSED_LEASE, C60_ACCEPTANCE_CLOSED_TERMINAL,
                                        C60_ACCEPTANCE_CLOSED_PROOF, C60_ACCEPTANCE_CLOSED_GRAPH)
        reason = C60_ACCEPTANCE_CLOSED_REASON
    elif after_unsealed:
        previous = {"previous_unsealed_intake_sha256": C60_UNSEALED_PROOF}
        lease, terminal, proof, graph = C60_HEARTBEAT_LEASE, C60_HEARTBEAT_TERMINAL, C60_HEARTBEAT_PROOF, C60_HEARTBEAT_GRAPH
    elif renewed:
        previous = {"previous_closed_vm_sha256": C60_CLOSED_PROOF}
        lease, terminal, proof, graph = C60_RENEWED_LEASE, C60_RENEWED_TERMINAL, C60_RENEWED_PROOF, C60_RENEWED_GRAPH
    else:
        previous = {}
        lease, terminal, proof, graph = C60_CLOSED_LEASE, C60_CLOSED_TERMINAL, C60_CLOSED_PROOF, C60_CLOSED_GRAPH
    engine_policy._keys(value, {"schema", "state", "native", "previous_qualification_sha256",
                                "retirement", "catalogues", "private_archive", "lease_id",
                                "native_terminal_sha256", "host_ifindex"} | previous.keys())
    require(type(value["schema"]) is int and value["schema"] == 1 and value["state"] == reason
            and value["previous_qualification_sha256"] == FIFTY_SEVENTH_QUALIFICATION
            and all(value[key] == expected for key, expected in previous.items())
            and value["lease_id"] == lease and value["native_terminal_sha256"] == terminal
            and ledger.digest(value) == proof and ledger.digest(value["native"]) == graph,
            "continuation-c60-closed-vm-evidence")
    return value


def validate_c60_closed_acceptance_pre_engine(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_qualification_sha256",
        "previous_closed_acceptance_renewal_sha256", "retirement", "catalogues", "private_archive",
        "lease_id", "native_terminal_sha256", "host_ifindex"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_ACCEPTANCE_PRE_ENGINE_REASON
            and value["previous_qualification_sha256"] == FIFTY_SEVENTH_QUALIFICATION
            and value["previous_closed_acceptance_renewal_sha256"] == C60_ACCEPTANCE_RENEWAL_PROOF
            and value["lease_id"] == C60_ACCEPTANCE_PRE_ENGINE_LEASE
            and value["native_terminal_sha256"] == C60_ACCEPTANCE_PRE_ENGINE_TERMINAL
            and ledger.digest(value) == C60_ACCEPTANCE_PRE_ENGINE_PROOF
            and ledger.digest(value["native"]) == C60_ACCEPTANCE_PRE_ENGINE_GRAPH,
            "continuation-c60-acceptance-pre-engine-evidence")
    return value


def c60_acceptance_pre_engine_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_ACCEPTANCE_PRE_ENGINE_GRAPH, C60_ACCEPTANCE_PRE_ENGINE_CHECKS, C60_ACCEPTANCE_PRE_ENGINE_MAIN,
    )


def c60_acceptance_upload_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_ACCEPTANCE_UPLOAD_GRAPH, C60_ACCEPTANCE_UPLOAD_CHECKS, C60_ACCEPTANCE_UPLOAD_MAIN,
    )


def c60_acceptance_capture_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_ACCEPTANCE_CAPTURE_GRAPH, C60_ACCEPTANCE_CAPTURE_CHECKS, C60_ACCEPTANCE_CAPTURE_MAIN,
    )


def c60_closed_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_CLOSED_GRAPH, C60_CLOSED_CHECKS, C60_CLOSED_MAIN,
    )


def c60_renewed_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_RENEWED_GRAPH, C60_RENEWED_CHECKS, C60_RENEWED_MAIN,
    )


def c60_heartbeat_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_HEARTBEAT_GRAPH, C60_HEARTBEAT_CHECKS, C60_HEARTBEAT_MAIN,
    )


def c60_closed_acceptance_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_ACCEPTANCE_CLOSED_GRAPH, C60_ACCEPTANCE_CLOSED_CHECKS, C60_ACCEPTANCE_CLOSED_MAIN,
    )


def c60_acceptance_renewal_native_projection(run, inventory, checks):
    return _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_ACCEPTANCE_RENEWAL_GRAPH, C60_ACCEPTANCE_RENEWAL_CHECKS, C60_ACCEPTANCE_RENEWAL_MAIN,
    )


def validate_c60_successful_heavy(value):
    engine_policy._keys(value, {"schema", "state", "native", "previous_qualification_sha256",
                                "previous_closed_heartbeat_sha256", "retirement", "catalogues",
                                "final_receipt", "lease_id", "native_terminal_sha256", "host_ifindex"})
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["state"] == C60_HEAVY_SUCCESS_REASON
            and value["previous_qualification_sha256"] == FIFTY_SEVENTH_QUALIFICATION
            and value["previous_closed_heartbeat_sha256"] == C60_HEARTBEAT_PROOF
            and value["lease_id"] == C60_HEAVY_SUCCESS_LEASE
            and value["native_terminal_sha256"] == C60_HEAVY_SUCCESS_TERMINAL
            and ledger.digest(value) == C60_HEAVY_SUCCESS_PROOF
            and ledger.digest(value["native"]) == C60_HEAVY_SUCCESS_GRAPH,
            "continuation-c60-successful-heavy-evidence")
    return value


def c60_successful_heavy_native_projection(run, inventory, checks):
    graph = _terminal_native_projection(
        run, inventory, checks, FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
        C60_HEAVY_SUCCESS_GRAPH, C60_HEAVY_SUCCESS_CHECKS, C60_HEAVY_SUCCESS_MAIN,
    )
    terminal = graph["run"]
    require((terminal["id"], terminal["run_attempt"], terminal["head_sha"], terminal["event"],
             terminal["head_branch"], terminal["status"], terminal["conclusion"])
            == (C60_HEAVY_SUCCESS_RUN, 1, C60_HEAVY_SUCCESS_MAIN, "push", "main", "completed", "success")
            and {row["id"] for row in graph["jobs"] if row["runner_id"] == 78 or row["runner_group_id"] == 8}
            == set(C60_HEAVY_SUCCESS_CHECKS)
            and all(row["status"] == "completed" for row in graph["jobs"])
            and all(row["conclusion"] == "success" for row in graph["jobs"]
                    if row["id"] in C60_HEAVY_SUCCESS_CHECKS), "continuation-c60-successful-heavy-native")
    return graph


def _validate_fifty_seventh_qualification(value):
    require(type(FIFTY_SEVENTH_GRAPH) is str
            and type(FIFTY_SEVENTH_QUALIFICATION) is str,
            "continuation-fifty-seventh-history-unpublished")
    engine_policy._keys(value, {"schema", "purpose", "native_fifty_seventh",
                                "previous_qualification", "previous_bootstrap",
                                "previous_bank", "sealed_intake", "catalogues"})
    require(type(value["schema"]) is int and value["schema"] == 57
            and value["purpose"] == FIFTY_SEVENTH_REASON
            and ledger.digest(value) == FIFTY_SEVENTH_QUALIFICATION
            and ledger.digest(value["native_fifty_seventh"]) == FIFTY_SEVENTH_GRAPH,
            "continuation-fifty-seventh-history")
    previous = value["previous_qualification"]
    require(type(previous) is dict and previous.get("schema") == 56,
            "continuation-fifty-seventh-previous-schema")
    identities = _validate_fifty_sixth_qualification(previous)
    _validate_sealed_intake_only_catalogues(
        value, previous["retirement"]["catalogues"],
        "continuation-fifty-seventh")
    bootstrap, bank = value["previous_bootstrap"], value["previous_bank"]
    require(bootstrap["sha256"] == FIFTY_SEVENTH_BOOTSTRAP
            and PurePosixPath(bootstrap["path"]).parent == PurePosixPath(bank["path"]).parent,
            "continuation-fifty-seventh-original-locators")
    return identities
