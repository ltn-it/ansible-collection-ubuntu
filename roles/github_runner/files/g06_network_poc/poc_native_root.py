"""One fixed native G06 network POC assignment over a systemd-owned socket."""

import base64
import hashlib
import os
from pathlib import Path
import secrets
import socket
import struct
import sys
import time


PACKAGE = Path("/usr/local/lib/lit-g06-network-poc")
RUNTIME = "/usr/local/lib/lit-incus-runtime-v2"
CONFIG = "/etc/lit/incus-lease-issuer/g06-network-poc.json"
AUDIENCE = "urn:lightning-it:g06:network-poc:"
REPO = "ltn-it/ansible-collection-supplementary"
REPO_ID = 1103407173
OWNER_ID = 54334171
ENVIRONMENT = "heavy-isolated-pilot"
REUSABLE = "ltn-it/modulix-validation"
CALLER_PATH = ".github/workflows/collection-ci.yml"
REUSABLE_PATH = ".github/workflows/g06-network-poc.yml"
JOB_NAME = "G06 network POC / G06 network POC"
PREVIOUS = "3dc0001a2e1a9bc5e34795341ff7f16ec23a8a2f"
REFERENCE = "c2a8a4094ba9150352752eb128222021ac5b921e3a39b1ce4637d5faf6e8531a"
EXPECTED = {
    "211f6864f67a82d68d439b08ec3c3538": "ffc4e986432adbf3d5ae0d96c31564894e0cb9b67b869f4aa37b25abbd95d799",
    "8e42abc29ddc6b9987eb395bfaf8e5c0": "c66f777c22d51e9f1d60e75ab568e450bdf02aef5a052e77656b9881e7fc24f8",
}

sys.path.insert(0, RUNTIME)
from incus_lease_issuer import admission, collector, generation_publisher, host_api_fence, identity, installation
from incus_lease_issuer import kernel, ledger, root_session, run_factory, runtime_entry, runtime_rpc

sys.path.insert(0, str(PACKAGE))
import poc_policy_contract


def bound_file(path, digest, maximum=65536):
    proof, raw, _ = installation._file(str(path), maximum, private=True, keep=True)
    identity.require(proof.sha256 == digest, "g06-network-poc-installed-input-drift")
    return raw


def configuration():
    proof, raw, _ = installation._file(CONFIG, 16384, private=True, keep=True)
    return poc_policy_contract.validate(identity.decode_json(raw)), proof.sha256


def verified_origin(config):
    pointer = runtime_entry._anchor()
    identity.require((pointer[1].sha256, pointer[0]["bootstrap_sha256"]) ==
                     (config["anchor_sha256"], config["bootstrap_sha256"]), "g06-network-poc-origin-anchor")
    active = run_factory.load_bootstrap(pointer[0]["bootstrap_path"], config["bootstrap_sha256"])
    origin = active.value["operating_continuation"]["successor"]
    identity.require((origin["run_id"], origin["source_sha"]) == (51321482091, PREVIOUS), "g06-network-poc-origin")
    refs, scope = run_factory._read_complete(Path(run_factory.ROOT) / REFERENCE)
    inv = scope["invocation"]
    identity.require((inv["run_id"], inv["job_id"], inv["check_run_id"]) ==
                     (51321482091, 158583685875, 158583685875), "g06-network-poc-snapshot")
    return pointer, active, refs


def bank(active, pointer, session):
    identity.require(runtime_entry._anchor() == pointer, "g06-network-poc-anchor-drift")
    root = root_session._require_session(session)
    policy = host_api_fence._bound(root.host_api_fence_policy_path, root.host_api_fence_policy_sha256, root)
    with host_api_fence._host(policy):
        host_api_fence._local(policy)
        marker = host_api_fence._readback(policy)
        identity.require(marker[:3] == (111, 3, 0) and marker[3] < time.time(), "g06-network-poc-fence-not-deny-only")
    proof, raw, _ = installation._file(str(Path(active.value["ledger_path"]) / "state.json"),
                                        run_factory.MAX_POLICY, private=True, keep=True)
    leases = identity.decode_json(raw)["leases"]
    identity.require(set(leases) == set(EXPECTED) and all(leases[key]["state"] == "closed"
                     and ledger.digest(leases[key]) == digest for key, digest in EXPECTED.items()),
                     "g06-network-poc-predecessor-not-closed")
    return proof.sha256


def send(peer, document):
    raw = ledger.canonical(document)
    identity.require(0 < len(raw) <= 1024, "g06-network-poc-result-size")
    peer.settimeout(8)
    peer.sendall(struct.pack("!I", len(raw)) + raw)


def source_policy(config, service_uid):
    owner, repository = REPO.split("/")
    subject = f"repo:{owner}@{OWNER_ID}/{repository}@{REPO_ID}:environment:{ENVIRONMENT}"
    return identity.Policy(REPO, REPO_ID, OWNER_ID, config["caller_sha"], config["workflow_id"], CALLER_PATH,
                           REUSABLE, REUSABLE_PATH, config["reusable_sha"], 78, "incus-runner-01", service_uid,
                           frozenset({76040632, 247824904}), subject, required_native_job_name=JOB_NAME)


def authorization(peer, config, active):
    uid = kernel.read_peer(peer).uid
    native = source_policy(config, uid)
    worker, acquisition = collector.begin_worker_acquisition(peer, active.collector)
    try:
        nonce = secrets.token_hex(32)
        send(peer, {"schema": 1, "nonce": nonce})
        request = runtime_rpc._read(peer, 32768, 45)
        identity.require(set(request) == {"schema", "nonce", "token", "api_token"} and type(request["schema"]) is int
                         and request["schema"] == 1 and request["nonce"] == nonce, "g06-network-poc-challenge")
        assignment, workflow = identity.verify_github_workflow_assignment(
            admission._secret(request["token"]), native, audience=AUDIENCE + nonce, peer_uid=uid,
            access_token=admission._secret(request["api_token"]), queued_parent_retry_until=int(time.time()) + 15)
        del request
        content = base64.b64decode(workflow["content"].replace("\n", ""), validate=True)
        identity.require((assignment.run_id, assignment.job_id, assignment.runner_id)
                         == (config["run_id"], config["job_id"], 78)
                         and workflow.get("path") == CALLER_PATH and workflow.get("encoding") == "base64"
                         and hashlib.sha256(content).hexdigest() == config["caller_workflow_sha256"],
                         "g06-network-poc-assignment-mismatch")
        identity.require(collector.finish_worker_acquisition(acquisition, peer, active.collector) == worker,
                         "g06-network-poc-peer-drift")
        return assignment
    finally:
        collector.discard_worker_acquisition(acquisition)


def operation_location(active, config):
    lease = ledger.digest({"domain": "g06-network-poc-native-v1", "run_id": config["run_id"],
                           "job_id": config["job_id"], "caller_sha": config["caller_sha"]})[:32]
    return lease, Path(active.path).parent.parent / ("g06-ipv6-poc-native-" + lease)


def worker(config):
    for name in ("poc_bridge_policy.py", "poc_vm_guest.py", "poc_vm_job.py"):
        bound_file(PACKAGE / name, config["files"][name])
    import poc_vm_job

    return poc_vm_job


def read_job_document(directory, name):
    try:
        _, raw, _ = installation._file(str(directory / name), 65536, private=True, keep=True)
    except FileNotFoundError:
        return None
    document = identity.decode_json(raw)
    identity.require(type(document) is dict and ledger.canonical(document) == raw,
                     "g06-network-poc-job-document")
    return document


def reconcile_after_exit():
    config, config_digest = configuration()
    pointer, active, refs = verified_origin(config)
    lease, directory = operation_location(active, config)
    with root_session._session(refs.preparation_config_path, refs.preparation_config_sha256, wait_seconds=15) as session:
        identity.require(configuration() == (config, config_digest), "g06-network-poc-policy-drift")
        claim = read_job_document(directory, "claim.json")
        intent = read_job_document(directory, "resource-intent.json")
        if intent is None:
            return
        before = bank(active, pointer, session)
        claim_binding = {"lease": lease, "run_id": config["run_id"], "job_id": config["job_id"], "runner_id": 78,
                         "policy_sha256": config_digest, "bank_sha256": before}
        identity.require(claim is not None and all(claim.get(key) == value for key, value in claim_binding.items()),
                         "g06-network-poc-stop-post-claim-mismatch")
        probe = worker(config)
        scope = probe.resource_scope(lease, config["files"]["poc_vm_guest.py"])
        identity.require(type(intent.get("valid_until")) is int and intent == scope | {"valid_until": intent["valid_until"]},
                         "g06-network-poc-stop-post-intent-mismatch")
        closed = read_job_document(directory, "resources-absent.json")
        stop_post = read_job_document(directory, "stop-post-absence.json")
        if closed is None and stop_post is None:
            probe.reconcile(lease, lambda _event: None)
        observed = probe.independent_readback(lease)
        identity.require(all(previous is None or previous == observed for previous in (closed, stop_post))
                         and bank(active, pointer, session) == before, "g06-network-poc-stop-post-readback-drift")
        if stop_post is None:
            generation_publisher._json(directory / "stop-post-absence.json", observed)


@identity._diagnostic_step("runtime-selected")
def execute(peer):
    config, config_digest = configuration()
    pointer, active, refs = verified_origin(config)
    assignment = authorization(peer, config, active)
    identity.require(configuration() == (config, config_digest), "g06-network-poc-policy-drift")
    probe = worker(config)
    guest = bound_file(PACKAGE / "poc_vm_guest.py", config["files"]["poc_vm_guest.py"]).decode()
    lease, directory = operation_location(active, config)

    # A running custody tick can briefly own the preparation lock. Wait
    # before the first claim, then recheck the bank and remaining grant.
    with root_session._session(refs.preparation_config_path, refs.preparation_config_sha256, wait_seconds=15) as session:
        before = bank(active, pointer, session)
        identity.require(assignment.valid_until - time.time() >= 150, "g06-network-poc-admission-expired")
        probe.assert_exclusive(lease)
        generation_publisher._mkdir(directory)
        generation_publisher._json(directory / "claim.json", {"lease": lease, "run_id": assignment.run_id,
                                   "job_id": assignment.job_id, "check_run_id": assignment.check_run_id,
                                   "runner_id": assignment.runner_id, "policy_sha256": config_digest,
                                   "authorization_sha256": assignment.token_id_sha256, "bank_sha256": before})
        started = False
        n = 0

        def intent(value):
            nonlocal started
            generation_publisher._json(directory / "resource-intent.json", value)
            started = True

        def record(event, value=None):
            nonlocal n
            n += 1
            generation_publisher._json(directory / f"phase-{n}.json", {"event": event, "value": value})

        try:
            evidence = probe.run(lease, assignment.valid_until, guest, intent, record)
        except Exception as error:
            record("runtime-failed", {"type": type(error).__name__, "phase": str(error)[:160]})
            raise
        finally:
            if started:
                probe.reconcile(lease, record)
            cleaned = probe.independent_readback(lease)
            generation_publisher._json(directory / "resources-absent.json", cleaned)
            identity.require(bank(active, pointer, session) == before, "g06-network-poc-origin-mutated")
        summary = {"run_id": assignment.run_id, "job_id": assignment.job_id, "runner_id": 78,
                   "state": "network-poc-closed", "evidence": evidence, "absence": cleaned}
        digest = generation_publisher._json(directory / "result.json", summary)
    return {"schema": 1, "run_id": assignment.run_id, "job_id": assignment.job_id,
            "runner_id": 78, "state": "network-poc-closed", "result_sha256": digest}


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["reconcile"]:
            reconcile_after_exit()
        elif not sys.argv[1:]:
            with socket.socket(fileno=os.dup(0)) as connected, identity._diagnostic_request():
                send(connected, execute(connected))
        else:
            raise SystemExit(2)
    except Exception:
        raise SystemExit(1) from None
