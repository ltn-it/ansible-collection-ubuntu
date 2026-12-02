"""Root-only verification primitives for the enrolled fixed G06 Runner01 lane.

The adapter must obtain every native observation with Root's GitHub client.
None of these observations can be supplied by a workflow input or runner job.
This module is intentionally not called by the existing continuation bridge.
"""
from dataclasses import asdict, dataclass
import base64
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import time
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import generation_acquisition as acquisition, generation_publisher, identity, installation, ledger
from .ledger import Denied, require

SUPPLEMENTARY = "ltn-it/ansible-collection-supplementary"
VALIDATION = "ltn-it/modulix-validation"
MANAGEMENT = "ltn-it/github-management-lit"
FIXED_PATH = ".github/workflows/g06-runner01.yml"
MANAGEMENT_PATH = ".github/workflows/terraform-github-management.yml"
MANAGEMENT_JOB = "Complete Runner01 admission"
MANAGEMENT_ENVIRONMENT = "github-management-administration"
MANAGEMENT_WORKFLOW_ID = 298457015
MANAGEMENT_REPO_ID = 1273655215
SUPPLEMENTARY_REPO_ID = 1103407173
OWNER_ID = 54334171
RUNNER = {"id": 78, "group_id": 8, "label": "incus-runner-01", "platform": "ubuntu-24.04"}
JOB_LABEL = "ciwkr01"
ACTORS = {76040632: "litroc", 247824904: "litdeg"}
SUITE = ("keycloak-heavy", "keycloak-application-acceptance", "failure", "broker-cancel",
         "expiry-controller-loss")
NATIVE_JOB_PREFIX = "Runner01 suite / "
BUSINESS_JOBS = (
    ("heavy / keycloak-heavy / ubuntu-24.04", "Final quality / heavy / keycloak-heavy / ubuntu-24.04"),
    ("application_acceptance / keycloak-application-acceptance / ubuntu-24.04",
     "Final quality / application_acceptance / keycloak-application-acceptance / ubuntu-24.04"),
    *((f"Operating custody / {case}", f"Operating result / {case}") for case in SUITE[2:]),
)
CLOSURE_JOB = NATIVE_JOB_PREFIX + "Publish closed Runner01 custody"
NATIVE_JOB_NAMES = frozenset({CLOSURE_JOB, *(NATIVE_JOB_PREFIX + name for pair in BUSINESS_JOBS for name in pair)})
CLOSURE_OPERATION = "observe-suite-closure"
CLOSURE_CELL = "g06-runner01-suite"
CLOSURE_DOMAIN = b"lit:g06:runner01:closure:v1\0"
HEX40 = re.compile(r"[a-f0-9]{40}\Z")
HEX64 = re.compile(r"[a-f0-9]{64}\Z")
MAX_RECEIPT_BYTES = 16 * 1024


@dataclass(frozen=True)
class Enrollment:
    management_source_sha: str
    management_workflow_sha256: str
    management_environment_id: int
    dispatcher_workflow_id: int
    dispatcher_workflow_sha256: str
    gateway_sha: str
    gateway_workflow_sha256: str
    package_sha256: str
    closure_public_key: bytes


@dataclass(frozen=True)
class ClosedGeneration:
    """Root's independently observed prior local state and protected closure."""
    generation: int
    admission_sha256: str
    source_sha: str
    run_id: int
    boot_anchor_sha256: str
    bank_sha256: str
    terminal_sha256: str
    archive_sha256: str


@dataclass(frozen=True)
class ManagementReadback:
    """Observation assembled only by the Root provider from native GitHub data."""
    run: dict
    attempt: dict
    jobs: dict
    approvals: list
    workflow: bytes
    artifact: dict
    archive: bytes


@dataclass(frozen=True)
class VerifiedAdmission:
    generation: int
    receipt_sha256: str
    management_run_id: int
    source_sha: str
    dispatcher_run_id: int
    dispatcher_workflow_id: int
    gateway_sha: str
    package_sha256: str
    candidate_artifact: acquisition.FixedCandidateArtifactRequest


@dataclass(frozen=True)
class SuiteCustodyReadback:
    """Fresh Root reads made under preparation lock after the last operation."""
    run: dict
    attempt: dict
    jobs: dict
    lease_records: tuple[dict, ...]
    boot_anchor_sha256: str
    bank_sha256: str
    archive_sha256: str
    resource_absence_sha256: str


@dataclass(frozen=True)
class NativeReaderConfig:
    """Root-enrolled read credential and a bound for one no-effect intake."""
    credential_path: str
    credential_sha256: str
    timeout_seconds: int


def _fields(value, expected, reason):
    require(type(value) is dict and value.keys() == set(expected.split()), reason)
    return value


def _sha(value, pattern, reason):
    require(type(value) is str and pattern.fullmatch(value) is not None, reason)
    return value


def _id(value, reason, *, minimum=1):
    require(type(value) is int and minimum <= value <= 2**63 - 1, reason)
    return value


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _validate_enrollment(enrollment):
    require(type(enrollment) is Enrollment, "g06-enrollment")
    for value in (enrollment.management_source_sha, enrollment.gateway_sha):
        _sha(value, HEX40, "g06-enrollment-ref")
    for value in (enrollment.management_workflow_sha256, enrollment.dispatcher_workflow_sha256,
                  enrollment.gateway_workflow_sha256, enrollment.package_sha256):
        _sha(value, HEX64, "g06-enrollment-digest")
    _id(enrollment.management_environment_id, "g06-enrollment-environment")
    _id(enrollment.dispatcher_workflow_id, "g06-enrollment-dispatcher")
    require(type(enrollment.closure_public_key) is bytes and len(enrollment.closure_public_key) == 32,
            "g06-enrollment-closure-key")


def _native_repository(value, repo, repo_id):
    return (type(value) is dict and type(value.get("id")) is int and value["id"] == repo_id
            and value.get("full_name") == repo)


def _native_run(value, *, repo, repo_id, run_id, workflow_id, path, sha, event, status, conclusion):
    require(type(value) is dict and _id(value.get("id"), "g06-native-run") == run_id
            and _id(value.get("run_attempt"), "g06-native-attempt") == 1
            and _id(value.get("workflow_id"), "g06-native-workflow") == workflow_id
            and value.get("head_branch") == "main" and value.get("head_sha") == sha
            and value.get("path") == path and value.get("event") == event
            and value.get("status") == status and value.get("conclusion") == conclusion
            and _native_repository(value.get("repository"), repo, repo_id)
            and _native_repository(value.get("head_repository"), repo, repo_id), "g06-native-run")


def _operator(value):
    require(type(value) is dict and type(value.get("id")) is int and value["id"] in ACTORS
            and value.get("login") == ACTORS[value["id"]] and value.get("type") == "User",
            "g06-native-operator")
    return value["id"]


def _operator_for_run(run):
    actor = _operator(run.get("actor"))
    require(_operator(run.get("triggering_actor")) == actor, "g06-native-triggering-actor")
    return actor


def _require_dispatcher_locator(run, management_run_id):
    require(run.get("display_title") == f"G06 Runner01 / admission {management_run_id}",
            "g06-native-dispatcher-locator")


def _artifact(value, *, run_id, repo_id, sha, artifact_id, name, digest, size_limit):
    require(type(value) is dict and _id(value.get("id"), "g06-native-artifact-id") == artifact_id
            and value.get("name") == name and value.get("expired") is False
            and value.get("digest") == "sha256:" + digest, "g06-native-artifact")
    link = value.get("workflow_run")
    require(type(link) is dict and _id(link.get("id"), "g06-artifact-run") == run_id
            and _id(link.get("repository_id"), "g06-artifact-repository") == repo_id
            and _id(link.get("head_repository_id"), "g06-artifact-head-repository") == repo_id
            and link.get("head_branch") == "main" and link.get("head_sha") == sha, "g06-artifact-run")
    size = _id(value.get("size_in_bytes"), "g06-native-artifact-size")
    require(size <= size_limit, "g06-native-artifact-size")
    return size


def _job_inventory(jobs):
    require(type(jobs) is dict and type(jobs.get("jobs")) is list
            and type(jobs.get("total_count")) is int
            and 0 < jobs["total_count"] == len(jobs["jobs"]) <= 1000, "g06-native-job-inventory")
    rows = jobs["jobs"]
    require(all(type(row) is dict for row in rows), "g06-native-job-inventory")
    identifiers = {_id(row.get("id"), "g06-native-job-id") for row in rows}
    require(len(identifiers) == len(rows), "g06-native-job-inventory")
    return rows


def _one_job(rows, name, *, run_id, sha):
    selected = [row for row in rows if row.get("name") == name]
    require(len(selected) == 1, "g06-native-job-name")
    row = selected[0]
    require(_id(row.get("run_id"), "g06-native-job-run") == run_id and row.get("head_sha") == sha
            and _id(row.get("run_attempt"), "g06-native-job-attempt") == 1, "g06-native-job-run")
    return row


def _successful_job(jobs, *, run_id, sha, name):
    row = _one_job(_job_inventory(jobs), name, run_id=run_id, sha=sha)
    require(row.get("status") == "completed" and row.get("conclusion") == "success"
            and type(row.get("runner_group_id")) is int and row["runner_group_id"] == 0
            and type(row.get("runner_id")) is int and row["runner_id"] > 0, "g06-native-hosted-job")


def _approved(approvals, environment_id):
    require(type(approvals) is list and 0 < len(approvals) <= 100, "g06-native-approval-inventory")
    matching = []
    for review in approvals:
        require(type(review) is dict and type(review.get("environments")) is list,
                "g06-native-approval-inventory")
        for environment in review["environments"]:
            require(type(environment) is dict and type(environment.get("id")) is int,
                    "g06-native-approval-inventory")
            if environment["id"] == environment_id:
                require(environment.get("name") == MANAGEMENT_ENVIRONMENT, "g06-native-approval-environment")
                matching.append(review)
    require(len(matching) == 1 and matching[0].get("state") == "approved", "g06-native-approval")
    _operator(matching[0].get("user"))


def _read_receipt(observed, enrollment, run_id):
    require(type(observed) is ManagementReadback, "g06-native-management-readback")
    for run in (observed.run, observed.attempt):
        _native_run(run, repo=MANAGEMENT, repo_id=MANAGEMENT_REPO_ID, run_id=run_id,
                    workflow_id=MANAGEMENT_WORKFLOW_ID, path=MANAGEMENT_PATH,
                    sha=enrollment.management_source_sha, event="workflow_dispatch",
                    status="completed", conclusion="success")
        _operator_for_run(run)
    require(observed.run["actor"]["id"] == observed.attempt["actor"]["id"], "g06-native-management-actor")
    require(type(observed.workflow) is bytes and _digest(observed.workflow) == enrollment.management_workflow_sha256,
            "g06-native-management-workflow")
    _successful_job(observed.jobs, run_id=run_id, sha=enrollment.management_source_sha, name=MANAGEMENT_JOB)
    _approved(observed.approvals, enrollment.management_environment_id)
    archive = observed.archive
    require(type(archive) is bytes and 0 < len(archive) <= MAX_RECEIPT_BYTES, "g06-receipt-archive-size")
    artifact = observed.artifact
    require(type(artifact) is dict, "g06-native-receipt-artifact")
    size = _artifact(artifact, run_id=run_id, repo_id=MANAGEMENT_REPO_ID,
                     sha=enrollment.management_source_sha, artifact_id=artifact.get("id"),
                     name=f"g06-runner01-ready-{run_id}-1", digest=_digest(archive), size_limit=MAX_RECEIPT_BYTES)
    require(size == len(archive), "g06-native-receipt-size")
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            members = bundle.infolist()
            require(len(members) == 1 and members[0].filename == "g06-runner01-ready.json"
                    and 0 < members[0].file_size <= MAX_RECEIPT_BYTES, "g06-receipt-archive-members")
            return bundle.read(members[0])
    except Denied:
        raise
    except (OSError, ValueError, RuntimeError, EOFError, zipfile.BadZipFile):
        raise Denied("g06-receipt-archive") from None


def _closure_payload(prior):
    require(type(prior) is ClosedGeneration, "g06-closure-checkpoint")
    return ledger.canonical(
        {"schema": 1, "state": "closed", "generation": _id(prior.generation, "g06-closure-generation", minimum=0),
                "admission_sha256": _sha(prior.admission_sha256, HEX64, "g06-closure-admission"),
                "source_sha": _sha(prior.source_sha, HEX40, "g06-closure-source"),
                "run_id": _id(prior.run_id, "g06-closure-run"), "attempt": 1,
                "runner_id": RUNNER["id"], "group_id": RUNNER["group_id"],
                "boot_anchor_sha256": _sha(prior.boot_anchor_sha256, HEX64, "g06-closure-anchor"),
                "bank_sha256": _sha(prior.bank_sha256, HEX64, "g06-closure-bank"),
                "terminal_sha256": _sha(prior.terminal_sha256, HEX64, "g06-closure-terminal"),
                "archive_sha256": _sha(prior.archive_sha256, HEX64, "g06-closure-archive"), "resources_absent": True})


def verify_closure(payload, signature, enrollment, prior):
    """Match the signed closure against the independently loaded Root prior state."""
    _validate_enrollment(enrollment)
    require(type(payload) is bytes and 0 < len(payload) <= MAX_RECEIPT_BYTES
            and type(signature) is bytes and len(signature) == 64, "g06-closure-input")
    try:
        Ed25519PublicKey.from_public_bytes(enrollment.closure_public_key).verify(signature, CLOSURE_DOMAIN + payload)
    except (InvalidSignature, ValueError):
        raise Denied("g06-closure-signature") from None
    require(payload == _closure_payload(prior), "g06-closure-root-state")
    return _digest(payload)


def _verify_receipt(receipt, enrollment, *, run_id, prior, closure_sha256):
    value = _fields(identity.decode_json(receipt),
                    "schema state management candidate gateway caller predecessor runtime generation runner suite effect",
                    "g06-receipt-fields")
    require(_id(value["schema"], "g06-receipt-schema") == 1 and value["state"] == "runner01-ready",
            "g06-receipt-schema")
    management = _fields(value["management"],
                         "repository workflow_path sha run_id attempt job environment operation_run_id plan_sha256",
                         "g06-receipt-management-fields")
    require(management["repository"] == MANAGEMENT and management["workflow_path"] == MANAGEMENT_PATH
            and management["sha"] == enrollment.management_source_sha
            and _id(management["run_id"], "g06-receipt-management-run") == run_id
            and _id(management["attempt"], "g06-receipt-management-attempt") == 1
            and management["job"] == MANAGEMENT_JOB and management["environment"] == MANAGEMENT_ENVIRONMENT,
            "g06-receipt-management")
    _id(management["operation_run_id"], "g06-receipt-operation")
    _sha(management["plan_sha256"], HEX64, "g06-receipt-plan")
    candidate = _fields(value["candidate"], "repository source_sha run_id attempt artifact_id artifact_sha256",
                        "g06-receipt-candidate-fields")
    require(candidate["repository"] == SUPPLEMENTARY
            and _id(candidate["attempt"], "g06-receipt-candidate-attempt") == 1, "g06-receipt-candidate")
    source = _sha(candidate["source_sha"], HEX40, "g06-receipt-candidate-source")
    _id(candidate["run_id"], "g06-receipt-candidate-run")
    _id(candidate["artifact_id"], "g06-receipt-candidate-artifact-id")
    _sha(candidate["artifact_sha256"], HEX64, "g06-receipt-candidate-digest")
    gateway = {"repository": VALIDATION, "workflow_path": FIXED_PATH, "sha": enrollment.gateway_sha,
               "workflow_sha256": enrollment.gateway_workflow_sha256}
    caller = {"repository": SUPPLEMENTARY, "workflow_path": FIXED_PATH, "sha": source,
              "workflow_sha256": enrollment.dispatcher_workflow_sha256}
    require(value["gateway"] == gateway and value["caller"] == caller, "g06-receipt-workflow")
    predecessor = _fields(value["predecessor"], "generation sha256", "g06-receipt-predecessor")
    generation = _id(value["generation"], "g06-receipt-generation")
    require(_id(predecessor["generation"], "g06-receipt-predecessor-generation", minimum=0) == prior.generation
            and generation == prior.generation + 1 and predecessor["sha256"] == closure_sha256,
            "g06-receipt-predecessor")
    require(value["runtime"] == {"package_sha256": enrollment.package_sha256}, "g06-receipt-package")
    runner = _fields(value["runner"], "id group_id label platform", "g06-receipt-runner")
    require(runner == RUNNER and type(runner["id"]) is int and type(runner["group_id"]) is int
            and value["suite"] == list(SUITE), "g06-receipt-runner-suite")
    effect = _fields(value["effect"],
                     "reservation_ref reservation_commit reservation_tag_sha protection_id selector selector_changed verified",
                     "g06-receipt-effect-fields")
    require(effect["reservation_ref"] == f"refs/tags/g06-runner01/v1/{generation}/reservation"
            and effect["selector"] == gateway and type(effect["selector_changed"]) is bool
            and effect["verified"] is True, "g06-receipt-effect")
    _sha(effect["reservation_commit"], HEX40, "g06-receipt-reservation-commit")
    _sha(effect["reservation_tag_sha"], HEX40, "g06-receipt-reservation-tag")
    _id(effect["protection_id"], "g06-receipt-reservation-protection")
    return value


def verify(*, enrollment, prior, closure_payload, closure_signature, management_run_id, management,
           dispatcher, dispatcher_branch, dispatcher_workflow, gateway_workflow, installed_package_sha256,
           candidate_run, candidate_attempt, candidate_jobs, candidate_artifact):
    """Join trusted native reads and sealed local state, then derive admission.

    The native caller is rechecked by the existing OIDC verifier at admission.
    The admission can only be consumed by the Root-selected job of that run.
    """
    _id(management_run_id, "g06-management-locator")
    closure = verify_closure(closure_payload, closure_signature, enrollment, prior)
    raw = _read_receipt(management, enrollment, management_run_id)
    record = _verify_receipt(raw, enrollment, run_id=management_run_id, prior=prior, closure_sha256=closure)
    return _join_admission(enrollment, prior, raw, record, management_run_id, dispatcher, dispatcher_branch,
                           dispatcher_workflow, gateway_workflow, installed_package_sha256, candidate_run,
                           candidate_attempt, candidate_jobs, candidate_artifact)


def _join_admission(enrollment, prior, raw, record, management_run_id, dispatcher, dispatcher_branch,
                    dispatcher_workflow, gateway_workflow, installed_package_sha256, candidate_run,
                    candidate_attempt, candidate_jobs, candidate_artifact):
    source = record["candidate"]["source_sha"]
    require(type(dispatcher) is dict, "g06-dispatcher")
    dispatcher_run_id = _id(dispatcher.get("id"), "g06-dispatcher-run")
    require(dispatcher_run_id != prior.run_id, "g06-dispatcher-prior-run")
    _native_run(dispatcher, repo=SUPPLEMENTARY, repo_id=SUPPLEMENTARY_REPO_ID, run_id=dispatcher_run_id,
                workflow_id=enrollment.dispatcher_workflow_id, path=FIXED_PATH, sha=source,
                event="workflow_dispatch", status="in_progress", conclusion=None)
    _operator_for_run(dispatcher)
    _require_dispatcher_locator(dispatcher, management_run_id)
    require(type(dispatcher_branch) is dict and dispatcher_branch.get("name") == "main"
            and dispatcher_branch.get("protected") is True and type(dispatcher_branch.get("commit")) is dict
            and dispatcher_branch["commit"].get("sha") == source, "g06-dispatcher-main")
    require(type(dispatcher_workflow) is bytes and _digest(dispatcher_workflow) == enrollment.dispatcher_workflow_sha256
            and type(gateway_workflow) is bytes and _digest(gateway_workflow) == enrollment.gateway_workflow_sha256
            and installed_package_sha256 == enrollment.package_sha256, "g06-enrolled-runtime-drift")
    item = record["candidate"]
    candidate = acquisition.fixed_candidate_from_native(
        run_id=item["run_id"], head_sha=source, artifact_id=item["artifact_id"], digest_sha256=item["artifact_sha256"],
        run=candidate_run, attempt=candidate_attempt, jobs=candidate_jobs, artifact=candidate_artifact,
    )
    return VerifiedAdmission(record["generation"], _digest(raw), management_run_id, source, dispatcher_run_id,
                             enrollment.dispatcher_workflow_id, enrollment.gateway_sha, enrollment.package_sha256,
                             candidate)


def _workflow_bytes(read, repository, path, source_sha):
    value = read(f"/repos/{repository}/contents/{path}?ref={source_sha}")
    require(type(value) is dict and value.get("type") == "file" and value.get("path") == path
            and value.get("encoding") == "base64" and type(value.get("content")) is str
            and 0 < len(value["content"]) <= 512 * 1024, "g06-native-workflow-content")
    try:
        raw = base64.b64decode(value["content"].replace("\n", ""), validate=True)
    except ValueError:
        raise Denied("g06-native-workflow-encoding") from None
    require(len(raw) == _id(value.get("size"), "g06-native-workflow-size"), "g06-native-workflow-size")
    return raw


def _download_receipt(token, deadline, artifact):
    artifact_id = _id(artifact.get("id"), "g06-native-receipt-artifact")
    size = _id(artifact.get("size_in_bytes"), "g06-native-receipt-size")
    require(size <= MAX_RECEIPT_BYTES, "g06-native-receipt-size")
    location = acquisition._redirect(f"/repos/{MANAGEMENT}/actions/artifacts/{artifact_id}/zip", token, deadline)
    response = acquisition._request(location, None, deadline)
    try:
        require(response.response.status == 200 and response.response.headers.get("Content-Encoding") in (None, "identity"),
                "g06-native-receipt-download")
        raw = bytearray()
        while chunk := response.read(size + 1 - len(raw)):
            raw.extend(chunk)
            require(len(raw) <= size, "g06-native-receipt-size")
        require(len(raw) == size, "g06-native-receipt-size")
        return bytes(raw)
    finally:
        response.close()


def verify_live(*, enrollment, native_reader, prior, closure_payload, closure_signature, management_run_id,
                dispatcher_run_id, installed_package_sha256):
    """Acquire bounded readbacks using only the sealed Root-side GitHub reader.

    The two run IDs are locators. The caller must still prove the exact current
    Job/OIDC scope before consuming the returned admission or using a lease.
    """
    require(os.geteuid() == 0 and type(native_reader) is NativeReaderConfig, "g06-native-reader-root")
    _id(management_run_id, "g06-management-locator")
    _id(dispatcher_run_id, "g06-dispatcher-locator")
    closure_digest = verify_closure(closure_payload, closure_signature, enrollment, prior)
    timeout = _id(native_reader.timeout_seconds, "g06-native-reader-timeout")
    require(timeout <= 45, "g06-native-reader-timeout")
    deadline = time.monotonic() + timeout
    try:
        proof, secret, stamp = installation._file(native_reader.credential_path, 16384, private=True, keep=True)
        require(proof.sha256 == _sha(native_reader.credential_sha256, HEX64, "g06-native-reader-pin"),
                "g06-native-reader-drift")
        token = secret.decode("ascii").removesuffix("\n")
        require(0 < len(token) <= 16384 and all(32 < ord(char) < 127 for char in token), "g06-native-reader-secret")

        def read(path):
            return acquisition._json(path, token, deadline)

        prefix = f"/repos/{MANAGEMENT}"
        trace = f"{prefix}/actions/runs/{management_run_id}"
        filename = f"g06-runner01-ready-{management_run_id}-1"
        listing = read(f"{trace}/artifacts?name={filename}&per_page=100")
        require(type(listing) is dict and type(listing.get("total_count")) is int and listing["total_count"] == 1
                and type(listing.get("artifacts")) is list and len(listing["artifacts"]) == 1
                and type(listing["artifacts"][0]) is dict and listing["artifacts"][0].get("name") == filename,
                "g06-native-receipt-catalogue")
        artifact_id = _id(listing["artifacts"][0].get("id"), "g06-native-receipt-catalogue")
        artifact = read(f"{prefix}/actions/artifacts/{artifact_id}")
        require(type(artifact) is dict and _id(artifact.get("id"), "g06-native-receipt-artifact") == artifact_id,
                "g06-native-receipt-artifact")
        observed = ManagementReadback(
            read(trace), read(f"{trace}/attempts/1"), acquisition._attempt_jobs(prefix, management_run_id, token, deadline),
            read(f"{trace}/approvals"), _workflow_bytes(read, MANAGEMENT, MANAGEMENT_PATH, enrollment.management_source_sha),
            artifact, _download_receipt(token, deadline, artifact),
        )
        raw = _read_receipt(observed, enrollment, management_run_id)
        record = _verify_receipt(raw, enrollment, run_id=management_run_id, prior=prior, closure_sha256=closure_digest)
        effect = record["effect"]
        ref = read(f"{prefix}/git/ref/{effect['reservation_ref'].removeprefix('refs/')}")
        tag = read(f"{prefix}/git/tags/{effect['reservation_tag_sha']}")
        require(type(ref) is dict and ref.get("ref") == effect["reservation_ref"]
                and type(ref.get("object")) is dict and ref["object"].get("type") == "tag"
                and ref["object"].get("sha") == effect["reservation_tag_sha"]
                and type(tag) is dict and tag.get("sha") == effect["reservation_tag_sha"]
                and tag.get("tag") == effect["reservation_ref"].removeprefix("refs/tags/")
                and type(tag.get("object")) is dict and tag["object"].get("type") == "commit"
                and tag["object"].get("sha") == effect["reservation_commit"], "g06-native-reservation-drift")
        item = record["candidate"]
        prefix = f"/repos/{SUPPLEMENTARY}"
        trace = f"{prefix}/actions/runs/{item['run_id']}"
        verified = _join_admission(
            enrollment, prior, raw, record, management_run_id, read(f"{prefix}/actions/runs/{dispatcher_run_id}"),
            read(f"{prefix}/branches/main"), _workflow_bytes(read, SUPPLEMENTARY, FIXED_PATH, item["source_sha"]),
            _workflow_bytes(read, VALIDATION, FIXED_PATH, enrollment.gateway_sha), installed_package_sha256,
            read(trace), read(f"{trace}/attempts/1"), acquisition._attempt_jobs(prefix, item["run_id"], token, deadline),
            read(f"{prefix}/actions/artifacts/{item['artifact_id']}"),
        )
        current, _, current_stamp = installation._file(native_reader.credential_path, 16384, private=True)
        require(current == proof and current_stamp == stamp, "g06-native-reader-drift")
        acquisition._remaining(deadline)
        return verified
    except Denied:
        raise
    except Exception:
        raise Denied("g06-native-reader-held") from None


def identity_policy(admission, *, runner_name, service_uid, native_job_name):
    """Construct the exact policy for a Root-selected replay-free fixed-lane job."""
    require(type(admission) is VerifiedAdmission and type(native_job_name) is str and native_job_name in NATIVE_JOB_NAMES,
            "g06-admission-proof")
    policy = identity.FixedRunner01Policy(
        repository=SUPPLEMENTARY, repository_id=SUPPLEMENTARY_REPO_ID, owner_id=OWNER_ID,
        caller_sha=admission.source_sha, workflow_id=admission.dispatcher_workflow_id, workflow_path=FIXED_PATH,
        reusable_repository=VALIDATION, reusable_path=FIXED_PATH, reusable_sha=admission.gateway_sha,
        runner_id=RUNNER["id"], runner_name=runner_name, service_uid=service_uid, actor_ids=frozenset(ACTORS),
        subject="repo:" + SUPPLEMENTARY + ":environment:heavy-isolated-pilot", visibility="public",
        required_native_job_name=native_job_name, fixed_runner01_run_id=admission.dispatcher_run_id,
    )
    policy.validate()
    return policy


def require_current_job(admission, claims_identity, policy):
    require(type(policy) is identity.FixedRunner01Policy and policy == identity_policy(
                admission, runner_name=policy.runner_name, service_uid=policy.service_uid,
                native_job_name=policy.required_native_job_name)
            and type(claims_identity) is identity.Identity
            and claims_identity.run_id == admission.dispatcher_run_id
            and _id(claims_identity.job_id, "g06-admission-current-job") > 0
            and _id(claims_identity.check_run_id, "g06-admission-current-job") > 0
            and claims_identity.caller_sha == admission.source_sha
            and claims_identity.reusable_sha == admission.gateway_sha
            and claims_identity.runner_id == RUNNER["id"]
            and claims_identity.service_uid == policy.service_uid
            and claims_identity.policy_sha256 == identity.policy_digest(policy), "g06-admission-current-job")


def consume(admission, *, claims_identity, policy, state_dir):
    """Claim a generation once before the opener, under the preparation lock."""
    require(os.geteuid() == 0 and type(admission) is VerifiedAdmission, "g06-admission-root")
    require_current_job(admission, claims_identity, policy)
    require(policy.required_native_job_name == NATIVE_JOB_PREFIX + BUSINESS_JOBS[0][0], "g06-admission-opener")
    generation = _id(admission.generation, "g06-admission-generation")
    state = Path(state_dir)
    directory = installation._open_directory(str(state))
    try:
        require(stat.S_IMODE(os.fstat(directory).st_mode) == 0o700, "g06-admission-private-state")
    finally:
        os.close(directory)
    try:
        return generation_publisher._json(state / f"generation-{generation}.json", {
            "schema": 1, "generation": generation, "receipt_sha256": admission.receipt_sha256,
            "management_run_id": admission.management_run_id, "run_id": claims_identity.run_id,
            "job_id": claims_identity.job_id, "admission": asdict(admission),
        })
    except FileExistsError:
        raise Denied("g06-admission-already-consumed") from None


def _runner_job(job):
    return (type(job.get("runner_id")) is int and job["runner_id"] == RUNNER["id"]
            and type(job.get("runner_group_id")) is int and job["runner_group_id"] == RUNNER["group_id"]
            and type(job.get("labels")) is list and JOB_LABEL in job["labels"])


def _terminal_jobs(admission, who, readback):
    for run in (readback.run, readback.attempt):
        _native_run(run, repo=SUPPLEMENTARY, repo_id=SUPPLEMENTARY_REPO_ID, run_id=admission.dispatcher_run_id,
                    workflow_id=admission.dispatcher_workflow_id, path=FIXED_PATH, sha=admission.source_sha,
                    event="workflow_dispatch", status="in_progress", conclusion=None)
        _operator_for_run(run)
    _require_dispatcher_locator(readback.run, admission.management_run_id)
    rows = _job_inventory(readback.jobs)
    match = dict(run_id=admission.dispatcher_run_id, sha=admission.source_sha)
    requester = _one_job(rows, CLOSURE_JOB, **match)
    require(requester["id"] == who.job_id and requester.get("status") == "in_progress"
            and requester.get("conclusion") is None and _runner_job(requester), "g06-closure-current-job")
    terminal, started = [], {}
    for execution, observation in BUSINESS_JOBS:
        job = _one_job(rows, NATIVE_JOB_PREFIX + execution, **match)
        observe = _one_job(rows, NATIVE_JOB_PREFIX + observation, **match)
        require(job.get("status") == observe.get("status") == "completed", "g06-closure-jobs-not-terminal")
        for item in (job, observe):
            conclusion = item.get("conclusion")
            if conclusion == "skipped":
                require(item.get("runner_id") is None and item.get("runner_group_id") is None,
                        "g06-closure-skipped-assignment")
            else:
                require(conclusion in {"success", "failure", "cancelled", "timed_out"} and _runner_job(item),
                        "g06-closure-job-assignment")
            terminal.append({"id": item["id"], "name": item["name"], "conclusion": conclusion})
        if job["conclusion"] != "skipped":
            started[job["id"]] = job["conclusion"]
        else:
            require(observe["conclusion"] == "skipped", "g06-closure-unexpected-observer")
    require(terminal[0]["id"] in started, "g06-closure-opener-never-started")
    return terminal, started


def closure_checkpoint(admission, who, policy, readback):
    """Project complete terminal custody; no data from the worker payload."""
    require(os.geteuid() == 0 and type(readback) is SuiteCustodyReadback, "g06-closure-root-readback")
    require_current_job(admission, who, policy)
    require(policy.required_native_job_name == CLOSURE_JOB, "g06-closure-observer")
    terminal, started = _terminal_jobs(admission, who, readback)
    require(type(readback.lease_records) is tuple and len(readback.lease_records) == len(started),
            "g06-closure-lease-inventory")
    proven = {}
    for record in readback.lease_records:
        require(type(record) is dict and record.get("state") == "closed", "g06-closure-active-lease")
        actor, closure = record.get("identity"), record.get("native_terminal")
        require(type(actor) is dict and type(closure) is dict, "g06-closure-lease-identity")
        job_id = _id(actor.get("job_id"), "g06-closure-lease-job")
        require(job_id in started and job_id not in proven and actor.get("run_id") == who.run_id
                and actor.get("runner_id") == RUNNER["id"] and actor.get("caller_sha") == admission.source_sha
                and actor.get("reusable_sha") == admission.gateway_sha and closure.get("run_id") == who.run_id
                and closure.get("run_attempt") == 1 and closure.get("job_id") == job_id
                and closure.get("check_run_id") == actor.get("check_run_id")
                and closure.get("conclusion") == started[job_id] and type(record.get("effects")) is dict,
                "g06-closure-lease-identity")
        ledger.Ledger._cleanup_complete(list(record["effects"].values()))
        ledger.Ledger._owned_instance_deleted(record)
        proven[job_id] = ledger.digest(record)
    absence = _sha(readback.resource_absence_sha256, HEX64, "g06-closure-live-resource-absence")
    return ClosedGeneration(admission.generation, admission.receipt_sha256, admission.source_sha, who.run_id,
                            readback.boot_anchor_sha256, readback.bank_sha256,
                            ledger.digest({"native": terminal, "leases": proven, "resource_absence_sha256": absence}),
                            readback.archive_sha256)
