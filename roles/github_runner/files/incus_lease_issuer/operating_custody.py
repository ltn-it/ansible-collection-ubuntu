"""Root-only custody gate; native terminal/upload proof is not test success.

Public job input cannot waive custody. Unknown outcome or missing independent
job completion holds all destructive release. Safety withdrawal is separate.
"""
from dataclasses import dataclass
import datetime as dt
import os
import threading
import time
import weakref

from . import identity, policy_registry

from . import ledger
from .identity import require


def require_cleanup_allowed(store, lease_id):
    """Deny destructive release until actual terminal policy is satisfied.

    The original actual execution job is authoritative, not a later observer.
    This gate never extends engine/job authority or retries an unknown effect.
    """
    require(os.geteuid() == 0 and type(store) is ledger.Ledger, "custody-root-required")
    record = store.read(lease_id)
    return cleanup_allowed_record(record, store.read_policy(record["policy_sha256"]), store._now())


def cleanup_allowed_record(record, policy, now):
    """Pure policy gate for the existing Root transaction; grants no effects."""
    require(not any(row["state"] in {"intent", "unknown"} for row in record["effects"].values()),
            "custody-unresolved-effect")
    require(record.get("upload_verification", {}).get("state") != "intent", "custody-upload-verification-held")
    terminal = record.get("native_terminal")
    require(type(terminal) is dict, "custody-native-terminal-required")
    starts = [row for row in record["effects"].values() if row["operation"] == "engine-start"]
    actual = starts[0].get("engine_exit") if len(starts) == 1 else None
    success = (record.get("cancel_reason") is None and actual is not None
               and actual["exit_code"] == 0 and actual["signal"] is None
               and all(actual[key + "_state"] == "complete" for key in ("stdout", "stderr"))
               and terminal.get("conclusion") == "success" and type(record.get("uploaded_evidence")) is dict
               and record["uploaded_evidence"].get("execution_success") is True
               and record.get("upload_transport", {}).get("state") == "verified")
    if not success:
        custody = record.get("custody")
        require(type(custody) is dict and custody["terminal_at"] == terminal["completed_at"]
                and custody["retain_until"] >= custody["terminal_at"] + policy["retention_seconds"]
                and custody["retain_until"] <= custody["terminal_at"] + 86400
                and now >= custody["retain_until"], "custody-retention-not-elapsed")
    return success


_TERMINAL_FIELDS = frozenset({"schema", "repository", "repository_id", "run_id", "run_attempt",
    "job_id", "check_run_id", "source_sha", "controller_sha", "conclusion", "completed_at", "observed_at",
    "native_sha256", "cell_sha256"})
_CONCLUSIONS = frozenset({"success", "failure", "cancelled", "timed_out", "action_required", "skipped",
                         "neutral", "stale", "startup_failure"})


def _terminal_record(value, record):
    who = record["identity"]
    require(type(value) is dict and set(value) == _TERMINAL_FIELDS and type(value["schema"]) is int
            and value["schema"] == 1 and value["run_attempt"] == 1
            and all(type(value[k]) is int and value[k] > 0 for k in
                ("repository_id", "run_id", "job_id", "check_run_id", "completed_at", "observed_at"))
            and value["run_id"] == who["run_id"] and value["job_id"] == who["job_id"]
            and value["check_run_id"] == who["check_run_id"] and value["source_sha"] == who["caller_sha"]
            and value["controller_sha"] == who["reusable_sha"] and value["cell_sha256"] == record["cell_sha256"]
            and value["conclusion"] in _CONCLUSIONS and value["completed_at"] <= value["observed_at"]
            and type(value["native_sha256"]) is str and ledger.HEX.fullmatch(value["native_sha256"]),
            "custody-native-terminal-binding")


@dataclass(frozen=True, eq=False)
class _NativeTerminalProof:
    lease_id: str
    lease_sha256: str
    payload: bytes
    pid: int
    thread: int
    until: float


_TERMINAL_PROOFS = weakref.WeakSet()
_TERMINAL_GUARD = threading.Lock()


def _completion(value, now):
    require(type(value) is str and len(value) == 20 and value.endswith("Z"), "custody-native-completion")
    try:
        stamp = int(dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp())
    except ValueError:
        raise ledger.Denied("custody-native-completion") from None
    require(0 < stamp <= now, "custody-native-completion")
    return stamp



class NativeJobPending(ledger.Denied):
    """Known original job has not ended; not an incident or a cleanup grant."""


def observe_native_terminal(registry, selector, store, lease_id, *, api_token=None):
    """Fixed public HTTPS readback of the ORIGINAL execution job, never a hint.

    No retained API credential, callback, job-selected URL, retry, or inference
    of terminal success on an inaccessible/rate-limited provider is permitted.
    """
    require(os.geteuid() == 0 and type(registry) is policy_registry.Registry
            and type(store) is ledger.Ledger, "custody-root-required")
    selected = registry.select(selector)
    record = store.read(lease_id)
    who, policy = record["identity"], selected.identity
    require(record["cell_sha256"] == selected.cell_sha256 and record["policy_sha256"] == selected.custody_policy_sha256
            and who["policy_sha256"] == identity.policy_digest(policy) and policy.visibility == "public",
            "custody-native-root-binding")
    if "native_terminal" in record:
        # Immutable original terminal is authenticated once and durably cached;
        # no new provider-read freshness is claimed by this registered locator.
        proof = _NativeTerminalProof(lease_id, ledger.digest(record), ledger.canonical(record["native_terminal"]),
            os.getpid(), threading.get_ident(), time.monotonic() + 5)
        with _TERMINAL_GUARD:
            _TERMINAL_PROOFS.add(proof)
        return proof
    if api_token is None and store._now() < record.get("native_poll_after", 0):
        raise NativeJobPending("custody-native-poll-deferred")
    prefix = identity.API + "/repos/" + policy.repository
    reader = identity.HTTPSReader()
    if api_token is not None:
        from . import admission
        admission._secret(api_token)
    def read(path):
        raw = reader.read(prefix + path) if api_token is None else reader.read(prefix + path, bearer=api_token)
        return identity.decode_json(raw)
    started = int(time.time())
    job = read("/actions/jobs/" + str(who["job_id"]))
    require(job.get("id") == who["job_id"] and job.get("run_id") == who["run_id"]
            and job.get("head_sha") == who["caller_sha"] and job.get("runner_id") == who["runner_id"]
            and job.get("name") == policy.required_native_job_name and job.get("run_attempt") == 1,
            "custody-native-job")
    if job.get("status") in {"queued", "in_progress"} and job.get("conclusion") is None:
        store.defer_terminal_poll(lease_id)
        raise NativeJobPending("custody-original-job-not-terminal")
    run = read("/actions/runs/" + str(who["run_id"]))
    check = read("/check-runs/" + str(who["check_run_id"]))
    repo = run.get("repository", {})
    owner = repo.get("owner", {})
    require(run.get("id") == who["run_id"] and type(run.get("run_attempt")) is int and run["run_attempt"] == 1
            and run.get("event") == ("workflow_dispatch" if type(policy) is identity.FixedRunner01Policy else "push")
            and run.get("head_branch") == "main"
            and run.get("head_sha") == policy.caller_sha == who["caller_sha"]
            and run.get("workflow_id") == policy.workflow_id and run.get("path") == policy.workflow_path
            and repo.get("id") == policy.repository_id and repo.get("full_name") == policy.repository
            and repo.get("private") is False and owner.get("id") == policy.owner_id,
            "custody-native-run")
    if type(policy) is identity.FixedRunner01Policy:
        require(who["run_id"] == policy.fixed_runner01_run_id
                and type(run.get("head_repository")) is dict
                and run["head_repository"].get("id") == policy.repository_id
                and type(job.get("runner_group_id")) is int and job["runner_group_id"] == 8,
                "custody-fixed-runner01-assignment")
    actors = [run.get(key, {}) for key in ("actor", "triggering_actor")]
    require(all(type(actor.get("id")) is int and actor["id"] in policy.actor_ids
                and actor.get("type") == "User" for actor in actors) and actors[0] == actors[1],
            "custody-native-actors")
    refs = run.get("referenced_workflows")
    expected_ref = policy.reusable_repository + "/" + policy.reusable_path + "@" + policy.reusable_sha
    require(type(refs) is list and len([r for r in refs if type(r) is dict and r.get("path") == expected_ref
            and r.get("sha") == policy.reusable_sha]) == 1, "custody-native-controller")
    require(job.get("id") == who["job_id"] and job.get("run_id") == who["run_id"]
            and type(job.get("run_attempt")) is int and job["run_attempt"] == 1
            and job.get("head_sha") == who["caller_sha"] and job.get("runner_id") == who["runner_id"]
            and job.get("name") == policy.required_native_job_name and job.get("status") == "completed"
            and job.get("conclusion") in _CONCLUSIONS
            and job.get("check_run_url") == prefix + "/check-runs/" + str(who["check_run_id"]),
            "custody-native-job")
    completed = _completion(job.get("completed_at"), started)
    require(check.get("id") == who["check_run_id"] and check.get("head_sha") == who["caller_sha"]
            and check.get("status") == "completed" and check.get("conclusion") == job["conclusion"],
            "custody-native-check")
    require(read("/actions/jobs/" + str(who["job_id"])) == job and int(time.time()) - started <= 45,
            "custody-native-terminal-drift")
    value = {"schema": 1, "repository": policy.repository, "repository_id": policy.repository_id,
        "run_id": who["run_id"], "run_attempt": 1, "job_id": who["job_id"], "check_run_id": who["check_run_id"],
        "source_sha": who["caller_sha"], "controller_sha": who["reusable_sha"], "conclusion": job["conclusion"],
        "completed_at": completed, "observed_at": started, "native_sha256": ledger.digest({"run": run, "job": job, "check": check}),
        "cell_sha256": record["cell_sha256"]}
    _terminal_record(value, record)
    proof = _NativeTerminalProof(lease_id, ledger.digest(record), ledger.canonical(value), os.getpid(),
                                threading.get_ident(), time.monotonic() + 5)
    with _TERMINAL_GUARD:
        _TERMINAL_PROOFS.add(proof)
    return proof


def require_terminal_proof(proof, lease_id, record):
    require(type(proof) is _NativeTerminalProof, "custody-native-proof")
    with _TERMINAL_GUARD:
        require(proof in _TERMINAL_PROOFS, "custody-native-proof")
    require(proof.lease_id == lease_id and proof.lease_sha256 == ledger.digest(record)
            and proof.pid == os.getpid() and proof.thread == threading.get_ident()
            and time.monotonic() < proof.until, "custody-native-proof-drift")
    value = identity.decode_json(proof.payload)
    _terminal_record(value, record)
    return value


def final_receipt_payload(registry, selector, store, lease_id, public_key_hex, *, issued_at=None):
    """Derive the final signed frame solely from closed original Root proof."""
    from . import cell_contract
    require(os.geteuid() == 0 and type(registry) is policy_registry.Registry and type(store) is ledger.Ledger,
            "final-receipt-root-required")
    record = store.read(lease_id)
    require(record["state"] == "closed", "final-receipt-not-closed")
    ledger.Ledger._cleanup_complete(list(record["effects"].values()))
    require(require_cleanup_allowed(store, lease_id), "final-receipt-execution-failed")
    selected = registry.select(selector)
    owner = cell_contract.owned_cell_for_cleanup(registry, selector, store, lease_id)
    descriptor = identity.decode_json(owner.engine_descriptor_bytes)
    env = descriptor["environment"]
    terminal, upload = record["native_terminal"], record["uploaded_evidence"]
    # Capture binding was verified against actual provider ZIP bytes before
    # upload recording; absence or arbitrary manifest flags cannot replace it.
    require(type(upload) is dict and upload["capture_receipt_sha256"] == record["capture_receipt_sha256"]
            and terminal["conclusion"] == "success" and record["closed_at"] >= terminal["completed_at"],
            "final-receipt-capture-native-binding")
    now = int(time.time())
    issued = now if issued_at is None else issued_at
    require(type(issued) is int and record["closed_at"] <= issued <= now
            and type(public_key_hex) is str and ledger.HEX.fullmatch(public_key_hex), "final-receipt-time-key")
    actual = next(row["engine_exit"] for row in record["effects"].values() if row["operation"] == "engine-start")
    clean = {key: value for key, value in record["effects"].items()
             if value["operation"] in ledger.CLEANUPS | ledger.WITHDRAWALS}
    return {"schema": 1, "purpose": "urn:lightning-it:g06:final-quality:v1", "state": "closed", "lease_id": lease_id,
        "repository": selected.identity.repository, "repository_id": selected.identity.repository_id,
        "run_id": record["identity"]["run_id"], "run_attempt": 1, "source_sha": record["identity"]["caller_sha"],
        "controller_sha": record["identity"]["reusable_sha"], "profile": env["QUALITY_INPUT_PROFILE"],
        "scenario": env["QUALITY_INPUT_SCENARIO"], "target": env["QUALITY_INPUT_TARGET"],
        "execution": {"job_id": terminal["job_id"], "check_run_id": terminal["check_run_id"],
                      "conclusion": terminal["conclusion"], "completed_at": terminal["completed_at"]},
        "artifact": {key: upload[key] for key in ("id", "name", "digest_sha256", "size_in_bytes")},
        "capture_receipt_sha256": upload["capture_receipt_sha256"],
        "cleanup": {"state": "verified", "ledger_sha256": ledger.digest(record), "closed_at": record["closed_at"],
                    "resource_absence_sha256": ledger.digest(clean)},
        "custody_policy_sha256": record["policy_sha256"], "cell_sha256": record["cell_sha256"],
        "engine_policy_sha256": actual["manifest_sha256"], "signer_public_key_hex": public_key_hex, "issued_at": issued}


_CUSTODY_FIELDS = frozenset({"schema", "terminal_at", "retain_until", "retained_at", "policy_sha256",
    "worker_released", "storage_reservation_bytes", "safety_sha256", "instance_uuid", "pool"})


def _custody_record(value, record, policy):
    require(type(value) is dict and set(value) == _CUSTODY_FIELDS and type(value["schema"]) is int
            and value["schema"] == 1 and record.get("native_terminal") is not None
            and all(type(value[k]) is int and value[k] > 0 for k in
                ("terminal_at", "retain_until", "retained_at", "storage_reservation_bytes"))
            and value["terminal_at"] == record["native_terminal"]["completed_at"]
            and value["terminal_at"] <= value["retained_at"]
            and value["terminal_at"] + policy["retention_seconds"] <= value["retain_until"]
            <= value["terminal_at"] + 86400 and value["policy_sha256"] == record["policy_sha256"]
            and type(value["pool"]) is str and 0 < len(value["pool"]) <= 63
            and value["worker_released"] is True and type(value["safety_sha256"]) is str
            and ledger.HEX.fullmatch(value["safety_sha256"]) and ledger._native_uuid(value["instance_uuid"]),
            "custody-retained-binding")
    require(record.get("upload_verification", {}).get("state") != "intent", "custody-retained-upload-held")
    effects = list(record["effects"].values())
    require(all(any(row["operation"] == name and row["state"] == "verified" for row in effects)
                for name in ("engine-stop", "fence-disable", "fence-remove", "certificate-revoke")),
            "custody-retained-safety-unconfirmed")
    starts = [row for row in effects if row["operation"] == "engine-start"]
    actual = starts[0].get("engine_exit") if len(starts) == 1 else None
    require(actual is not None and all(actual[key + "_state"] == "complete" for key in ("stdout", "stderr")),
            "custody-retained-exit-unconfirmed")


def known_retention(record):
    """Known private reservation is not an active/reattachable engine lease."""
    return (record["state"] == "retained" and record.get("upload_transport", {}).get("state") != "intent"
            and record.get("upload_verification", {}).get("state") != "intent"
            and not any(row["state"] in {"intent", "unknown"}
                                                    for row in record["effects"].values()))


@dataclass(frozen=True, eq=False)
class _RetainedProof:
    lease_id: str
    lease_sha256: str
    payload: bytes
    pid: int
    thread: int
    until: float


_RETAINED_PROOFS = weakref.WeakSet()


def retain_stopped(runtime_config_path, runtime_config_sha256, registry, selector, store, lease_id):
    """Stop/revoke now, retain only genuinely known stopped owned resources.

    No new authority is granted after job end. The native terminal observation
    and original process wait remain prerequisites; uncertainty quarantines.
    """
    from . import cell_contract, emergency_stop, incus_admin, incus_mutation, network_fence, root_session
    stop = emergency_stop.RootEmergencyStop(runtime_config_path, runtime_config_sha256).stop(registry, selector, store, lease_id)
    require(stop.disposition == "stopped_observed", "custody-failed-instance-not-retained")
    with root_session._session(*_preparation_reference(runtime_config_path, runtime_config_sha256)) as session:
        config = root_session._require_session(session)
        owner = cell_contract.owned_cell_for_cleanup(registry, selector, store, lease_id)
        record = store.read(lease_id)
        require("native_terminal" in record and record["state"] != "closed"
                and not any(row["state"] in {"intent", "unknown"} for row in record["effects"].values()),
                "custody-retained-unknown")
        worker = ledger.Worker(**record["worker"])
        network_fence.verify_disabled(owner, store, worker, config)
        target = owner.incus
        fingerprint = owner.creator_targets["certificate-create"].removeprefix("certificate:")
        client = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path, target["project"],
            target["network"], "default", target["pool"], (fingerprint,), target["instance"]))
        cleanup = incus_mutation.RootIncusCleanup(client, owner, store)
        observed = cleanup.stop_inventory()
        require(observed["state"] == "stopped_observed" and cleanup.certificates_absent(), "custody-retained-not-safe")
        vm = client.instance()
        uuid = vm.get("config", {}).get("volatile.uuid")
        require(ledger._native_uuid(uuid), "custody-instance-uuid")
        require(cleanup.stop_inventory() == observed and client.instance() == vm, "custody-instance-drift")
        if "owned_instance" not in record:
            store.bind_observed_instance(lease_id, observe_owned_instance(config, registry, selector, store, lease_id))
        network_fence.remove(config.network_fence_policy_path, config.network_fence_policy_sha256,
                             owner, store, worker, config)
        record = store.read(lease_id)
        policy = store.read_policy(record["policy_sha256"])
        value = {"schema": 1, "terminal_at": record["native_terminal"]["completed_at"],
            "retain_until": record["native_terminal"]["completed_at"] + policy["retention_seconds"],
            "retained_at": store._now(), "policy_sha256": record["policy_sha256"], "worker_released": True,
            "storage_reservation_bytes": target["project_limits"]["disk_bytes"], "pool": target["pool"],
            "safety_sha256": ledger.digest({"stop": observed, "instance": vm, "certificate_absent": True}),
            "instance_uuid": uuid}
        _custody_record(value, record, policy)
        proof = _RetainedProof(lease_id, ledger.digest(record), ledger.canonical(value), os.getpid(),
                               threading.get_ident(), time.monotonic() + 5)
        with _TERMINAL_GUARD:
            _RETAINED_PROOFS.add(proof)
        return store.bind_retained_custody(lease_id, proof)


def _preparation_reference(path, sha):
    from . import runtime_rpc
    config = runtime_rpc._configuration(path, sha)
    return config.preparation_config_path, config.preparation_config_sha256


def require_retained_proof(proof, lease_id, record, policy):
    require(type(proof) is _RetainedProof, "custody-retained-proof")
    with _TERMINAL_GUARD:
        require(proof in _RETAINED_PROOFS, "custody-retained-proof")
    require(proof.lease_id == lease_id and proof.lease_sha256 == ledger.digest(record)
            and proof.pid == os.getpid() and proof.thread == threading.get_ident()
            and time.monotonic() < proof.until, "custody-retained-proof-drift")
    value = identity.decode_json(proof.payload)
    _custody_record(value, record, policy)
    return value


_INSTANCE_FIELDS = frozenset({"schema", "lease_id", "cell_sha256", "name", "project", "uuid", "observed_at", "inventory_sha256"})
_INSTANCE_PROOFS = weakref.WeakSet()


@dataclass(frozen=True, eq=False)
class _InstanceProof:
    lease_id: str
    lease_sha256: str
    payload: bytes
    pid: int
    thread: int
    until: float


def validate_instance_record(value, record, lease_id):
    require(type(value) is dict and set(value) == _INSTANCE_FIELDS and value["schema"] == 1
            and type(value["schema"]) is int and value["lease_id"] == lease_id and value["cell_sha256"] == record["cell_sha256"]
            and all(type(value[k]) is str and 0 < len(value[k]) <= 63 for k in ("name", "project"))
            and ledger._native_uuid(value["uuid"]) and type(value["observed_at"]) is int and value["observed_at"] > 0
            and type(value["inventory_sha256"]) is str and ledger.HEX.fullmatch(value["inventory_sha256"])
            and any(row["operation"] == "project-create" and row["state"] == "verified"
                    and row["target"] == "project:" + value["project"] for row in record["effects"].values()),
            "custody-owned-instance-binding")


def observe_owned_instance(config, registry, selector, store, lease_id):
    """Read exact live native VM ownership; never fabricate instance-create."""
    from . import cell_contract, incus_admin, incus_mutation, preparation
    require(type(config) is preparation.RootConfiguration, "custody-instance-root-config")
    record = store.read(lease_id)
    starts = [row for row in record["effects"].values() if row["operation"] == "engine-start"]
    live = len(starts) == 1 and "engine_exit" not in starts[0]
    factory = cell_contract.owned_cell_for_observation if live else cell_contract.owned_cell_for_cleanup
    owner = factory(registry, selector, store, lease_id)
    target = owner.incus
    fingerprint = owner.creator_targets["certificate-create"].removeprefix("certificate:")
    client = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path, target["project"],
        target["network"], "default", target["pool"], (fingerprint,), target["instance"]))
    cleanup = incus_mutation.RootIncusCleanup(client, owner, store)
    observed = cleanup.stop_inventory()
    require(observed["state"] in {"running_observed", "stopped_observed"}, "custody-owned-instance-absent")
    vm = client.instance()
    uuid = vm.get("config", {}).get("volatile.uuid")
    require(ledger._native_uuid(uuid) and cleanup.stop_inventory() == observed and client.instance() == vm,
            "custody-owned-instance-drift")
    record = store.read(lease_id)
    value = {"schema": 1, "lease_id": lease_id, "cell_sha256": owner.cell_sha256, "name": target["instance"],
        "project": target["project"], "uuid": uuid, "observed_at": store._now(),
        "inventory_sha256": ledger.digest({"instance": vm, "state": observed})}
    validate_instance_record(value, record, lease_id)
    prior = record.get("owned_instance")
    if prior is not None:
        require(all(prior[k] == value[k] for k in ("lease_id", "cell_sha256", "name", "project", "uuid")),
                "custody-owned-instance-replaced")
    proof = _InstanceProof(lease_id, ledger.digest(record), ledger.canonical(value), os.getpid(),
                           threading.get_ident(), time.monotonic() + 5)
    with _TERMINAL_GUARD:
        _INSTANCE_PROOFS.add(proof)
    return proof


def require_instance_proof(proof, lease_id, record):
    require(type(proof) is _InstanceProof, "custody-owned-instance-proof")
    with _TERMINAL_GUARD:
        require(proof in _INSTANCE_PROOFS, "custody-owned-instance-proof")
    require(proof.lease_id == lease_id and proof.lease_sha256 == ledger.digest(record)
            and proof.pid == os.getpid() and proof.thread == threading.get_ident() and time.monotonic() < proof.until,
            "custody-owned-instance-proof-drift")
    value = identity.decode_json(proof.payload)
    validate_instance_record(value, record, lease_id)
    return value


def _prune_retained_graph(path, sha256, registry, selector, store, lease_id):
    from . import cell_contract, engine_graph_prune, root_session
    record = store.read(lease_id)
    previous = [row for row in record["effects"].values() if row["operation"] == "engine-graph-prune"]
    if previous:
        require(len(previous) == 1 and previous[0]["state"] == "verified", "custody-cache-prune-held")
        return  # Never replay a once effect or silently repair a changed cache.
    with root_session._session(*_preparation_reference(path, sha256)) as session:
        config = root_session._require_session(session)
        owner = cell_contract.owned_cell_for_cleanup(registry, selector, store, lease_id)
        descriptor = identity.decode_json(owner.engine_descriptor_bytes)
        if descriptor["environment"].get("QUALITY_INPUT_PROFILE") == "operating":
            engine_graph_prune.prune_graph(owner, store, config, session=session)


def _retire_opted_in_engine_failure(finalizer, registry, selector, store, lease_id):
    permit = finalizer.prepare_post_engine_permit(registry, selector, store, lease_id)
    if permit is None:
        return False
    permit_sha256 = permit["permit_sha256"]
    finalizer.finalize_post_engine_failure(registry, selector, store, lease_id, permit_sha256)
    readback = finalizer.readback_post_engine_failure(registry, selector, store, lease_id, permit_sha256)
    finalizer.close_post_engine_failure(registry, selector, store, lease_id, permit_sha256,
                                        readback["readback_sha256"])
    return True


def tick_runtime(root_config_path, expected_sha256, snapshot_manifest_sha256, *, fixed_gateway=None):
    """One bounded independent pass over this immutable runtime's leases.

    Only the original live supervisor owns process wait/reap. Its absence never
    authorizes a replacement waiter, destruction, or a synthetic exit receipt.
    Locks remain nonblocking and every remote observation may fail closed.
    """
    from . import finalization, operating_watchdog, runtime_rpc
    require(os.geteuid() == 0 and type(snapshot_manifest_sha256) is str
            and ledger.HEX.fullmatch(snapshot_manifest_sha256), "custody-watchdog-root-binding")
    runtime_rpc._configuration(root_config_path, expected_sha256)
    machine, boot = operating_watchdog._machine_boot()
    events = []

    def alarm(kind, lease_id, state):
        events.append(operating_watchdog.alarm_envelope(source_machine_id=machine, source_boot_id=boot,
            runtime_config_sha256=expected_sha256, snapshot_manifest_sha256=snapshot_manifest_sha256,
            lease_id=lease_id, kind=kind, state_sha256=ledger.digest(state), observed_at=int(time.time())))

    try:
        if fixed_gateway is None:
            runtime = runtime_rpc.RuntimeRPC(root_config_path, expected_sha256)
        else:
            from . import fixed_gateway as enrolled_gateway

            require(type(fixed_gateway) is enrolled_gateway.Gateway, "custody-fixed-gateway")
            fixed_gateway._check()
            runtime = fixed_gateway._runtime
            require((runtime._config.path, runtime._config.sha256) == (root_config_path, expected_sha256)
                    and fixed_gateway._enrolled.sha256 == snapshot_manifest_sha256, "custody-fixed-gateway-binding")
    except Exception:
        alarm("supervisor-observation-held", None, {"state": "bounded-runtime-observation-held"})
        return {"state": "HELD", "events": events, "native_acceptance": False}
    grouped = {}
    for selector, selected in runtime._registry.policies.items():
        grouped.setdefault(selected.ledger_path, []).append((selector, selected))
    require(len(grouped) <= 256, "custody-watchdog-runtime-bound")
    visited = 0
    for path, policies in grouped.items():
        try:
            with ledger.Ledger(path, clock=time.time) as store:
                for lease_id in store.lease_ids():
                    record = store.read(lease_id)
                    matches = [(selector, selected) for selector, selected in policies
                        if record["cell_sha256"] == selected.cell_sha256
                        and record["policy_sha256"] == selected.custody_policy_sha256]
                    if not matches:
                        continue
                    closed = record["state"] == "closed"
                    retained = record.get("custody")
                    if retained is not None:
                        policy = store.read_policy(record["policy_sha256"])
                        if policy["retention_seconds"] == 0:
                            # The previous spool write can have failed after
                            # custody was saved. Return its same event even
                            # when this tick closes the lease before publishing.
                            _custody_record(retained, record, policy)
                            alarm("failed-cell-retained", lease_id, {"custody": retained})
                    if closed:
                        pre_vm = record.get("partial_preparation_custody", {}).get("pre_vm_retirement")
                        if pre_vm is None:
                            continue
                        from . import startup_retirement
                        try:
                            locator = startup_retirement.private_archive_locator(store, lease_id)
                            require(locator is not None and locator[1] == pre_vm["archive_sha256"],
                                    "startup-retirement-archive-locator")
                            if startup_retirement.readback_confirmed(locator[0], lease_id, record, pre_vm):
                                continue
                        except (ledger.Denied, OSError):
                            alarm("cleanup-unknown", lease_id, {"state": "startup-retirement-readback-held"})
                            continue
                    require(len(matches) == 1, "custody-watchdog-selector-ambiguous")
                    visited += 1
                    require(visited <= 256, "custody-watchdog-lease-bound")
                    selector, _ = matches[0]
                    if closed:
                        try:
                            finalizer = finalization.RootFinalizer(root_config_path, expected_sha256)
                            finalizer.reconcile_pre_vm_readback(runtime._registry, selector, store, lease_id)
                        except Exception:
                            alarm("cleanup-unknown", lease_id, {"state": "startup-retirement-readback-held"})
                        continue
                    reconciled_start = ledger._reconciled_pre_capture_start(record)
                    starts = [row for row in record["effects"].values()
                              if row["operation"] == "engine-start" and row is not reconciled_start]
                    actual_exit = starts[0].get("engine_exit") if len(starts) == 1 else None
                    if not starts:
                        # A published cell can legitimately wait for its original
                        # engine owner. Only the separately authenticated partial
                        # creator prefix is eligible for pre-engine withdrawal.
                        from . import cell_contract
                        try:
                            cell_contract.partial_preparation_withdrawal_owner(runtime._registry, selector, store, lease_id)
                        except Exception:
                            if ("native_terminal" in record
                                    or store._now() >= min(record["expires_at"], record["authorizations"][-1]["valid_until"])
                                    or any(row["state"] in {"intent", "unknown"} for row in record["effects"].values())):
                                alarm("cleanup-unknown", lease_id, {"state": "unsupported-pre-engine-preparation-held"})
                            continue
                        try:
                            finalizer = finalization.RootFinalizer(root_config_path, expected_sha256)
                            finalizer.withdraw_partial_preparation(runtime._registry, selector, store, lease_id)
                            if "native_terminal" not in store.read(lease_id):
                                store.bind_native_terminal(lease_id, observe_native_terminal(
                                    runtime._registry, selector, store, lease_id))
                            record = store.read(lease_id)
                            policy = store.read_policy(record["policy_sha256"])
                            from . import startup_retirement

                            if (startup_retirement.pre_vm_archive_enabled(policy)
                                    and "partial_preparation_custody" not in record):
                                ordinary_floor = record["native_terminal"]["completed_at"] + policy["retention_seconds"]
                                if policy["retention_seconds"] == 0 or store._now() < ordinary_floor:
                                    locator = startup_retirement.private_archive_locator(store, lease_id)
                                    if locator is None:
                                        locator = finalizer.archive_before_vm_authority(
                                            runtime._registry, selector, store, lease_id)
                                    if locator is not None:
                                        finalizer.retire_before_vm_authority(runtime._registry, selector, store,
                                                                          lease_id, *locator)
                                    else:
                                        alarm("failed-cell-retained", lease_id, {"retain_until": ordinary_floor})
                                    continue
                            retained = retain_partial_preparation(runtime._registry, selector, store, lease_id)
                            if store._now() < retained["retain_until"]:
                                alarm("failed-cell-retained", lease_id, {"partial_preparation": retained})
                            else:
                                finalizer.finalize_partial_preparation(runtime._registry, selector, store, lease_id)
                        except NativeJobPending:
                            pass
                        except Exception:
                            alarm("cleanup-unknown", lease_id, {"state": "partial-preparation-held"})
                        continue
                    if actual_exit is None:
                        if store._now() >= min(record["expires_at"], record["authorizations"][-1]["valid_until"]):
                            alarm("expired-supervisor-held", lease_id, {"state": "original-owner-exit-unavailable"})
                        continue
                    if any(row["state"] in {"intent", "unknown"} for row in record["effects"].values()):
                        alarm("cleanup-unknown", lease_id, {"effects": record["effects"]})
                        continue
                    verification = record.get("upload_verification")
                    if verification is not None and verification["state"] == "intent":
                        from . import operating_upload
                        if not operating_upload.verification_active(verification):
                            alarm("cleanup-unknown", lease_id, {"state": "private-upload-verification-held"})
                        continue
                    # No terminal API polling while the actual engine runs.
                    # The factory caches an authenticated completed snapshot and
                    # durably bounds anonymous known-pending polls to one/min.
                    if "native_terminal" not in record:
                        try:
                            proof = observe_native_terminal(runtime._registry, selector, store, lease_id)
                            store.bind_native_terminal(lease_id, proof)
                        except NativeJobPending:
                            continue
                        except Exception:
                            alarm("native-status-unavailable", lease_id, {"state": "original-terminal-unavailable"})
                            continue
                    record = store.read(lease_id)
                    from . import startup_retirement

                    policy = store.read_policy(record["policy_sha256"])
                    failures = startup_retirement.FAILURES if ledger.G06_NO_WAIT_MARKER in policy else {"failure"}
                    if (record["native_terminal"]["conclusion"] in failures
                            and not {"owned_instance", "custody"} & record.keys()
                            and startup_retirement._post_engine_enabled(policy, selector)):
                        try:
                            finalizer = finalization.RootFinalizer(root_config_path, expected_sha256)
                            if _retire_opted_in_engine_failure(finalizer, runtime._registry, selector, store, lease_id):
                                continue
                        except Exception:
                            alarm("cleanup-unknown", lease_id, {"state": "post-engine-retirement-not-proven"})
                            continue
                    try:
                        require_cleanup_allowed(store, lease_id)
                    except ledger.Denied:
                        if record.get("custody") is not None:
                            try:
                                _custody_record(record["custody"], record, store.read_policy(record["policy_sha256"]))
                                retained = record["custody"]
                            except Exception:
                                alarm("retention-state-drift", lease_id, {"state": "retention-binding-invalid"})
                                continue
                        else:
                            try:
                                retained = retain_stopped(root_config_path, expected_sha256, runtime._registry, selector, store, lease_id)
                            except Exception:
                                alarm("safety-withdrawal-held", lease_id, {"state": "stopped-retention-not-proven"})
                                continue
                        if policy["retention_seconds"] != 0 or record.get("custody") is None:
                            alarm("failed-cell-retained", lease_id, {"custody": retained})
                        if policy["retention_seconds"] != 0:
                            try:
                                _prune_retained_graph(root_config_path, expected_sha256, runtime._registry, selector, store, lease_id)
                            except Exception:
                                alarm("cleanup-unknown", lease_id, {"state": "retained-cache-prune-not-proven"})
                        continue
                    try:
                        finalization.RootFinalizer(root_config_path, expected_sha256).finalize(
                            runtime._registry, selector, store, lease_id)
                    except Exception:
                        alarm("cleanup-unknown", lease_id, {"state": "destructive-finalization-not-proven"})
        except Exception:
            # In particular ledger-busy/root-session contention cannot make
            # this independent timer wait indefinitely or bypass the lock.
            alarm("supervisor-observation-held", None, {"state": "bounded-ledger-observation-held"})
    return {"state": "HELD" if any(event["kind"] != "failed-cell-retained" for event in events) else "CUSTODY_TICK_COMPLETE", "events": events,
            "native_acceptance": False}


@identity._diagnostic_step("operating-outcome")
def operating_outcome(root_config_path, expected_sha256, registry, selector, store, lease_id, *, retained=False, session=None):
    """Closed-case negative proof, never a business quality/PASS receipt."""
    from . import cell_contract, operating_cells, preparation, root_session
    from contextlib import nullcontext
    require(type(retained) is bool, "operating-outcome-purpose")
    reference = _preparation_reference(root_config_path, expected_sha256)
    with (root_session._session(*reference, wait_seconds=preparation.OPERATING_COMPLETION_LOCK_WAIT_SECONDS)
          if session is None else nullcontext(session)) as session:
        config = root_session._require_session(session)
        require((config.path, config.sha256) == reference, "operating-outcome-session-domain")
        owner = cell_contract.owned_cell_for_cleanup(registry, selector, store, lease_id)
        descriptor = identity.decode_json(owner.engine_descriptor_bytes)
        env = descriptor["environment"]
        require(env.get("QUALITY_INPUT_PROFILE") == "operating", "operating-outcome-kind")
        case = env["QUALITY_OPERATING_CASE"]
        require(selector == operating_cells.selector(case), "operating-outcome-selector")
        record = store.read(lease_id)
        require(not any(row["state"] in {"intent", "unknown"} for row in record["effects"].values()),
                "operating-outcome-unknown")
        starts = [row for row in record["effects"].values() if row["operation"] == "engine-start"]
        require(len(starts) == 1 and "engine_exit" in starts[0], "operating-outcome-original-exit")
        actual = starts[0]["engine_exit"]
        require(all(actual[name + "_state"] == "complete" for name in ("stdout", "stderr")),
                "operating-outcome-capture")
        if case == "failure":
            require(actual["exit_code"] == 23 and actual["signal"] is None
                    and record.get("cancel_reason") is None, "operating-outcome-not-expected-failure")
        elif case == "broker-cancel":
            require(record.get("cancel_reason") == "cancelled"
                    and record["cancelled_at"] < min(record["expires_at"], record["authorizations"][-1]["valid_until"])
                    and (actual["signal"] is not None or actual["exit_code"] != 0),
                    "operating-outcome-not-broker-cancel")
        else:
            require(case == "expiry-controller-loss" and record.get("cancel_reason") == "authorization_expired"
                    and record.get("authorization_expired_at") == min(record["expires_at"], record["authorizations"][-1]["valid_until"])
                    and store._now() >= record["authorization_expired_at"]
                    and (actual["signal"] is not None or actual["exit_code"] != 0),
                    "operating-outcome-not-real-expiry")
        _require_stopped_operating_resources(config, owner, store, record, lease_id, case)
        custody = record.get("custody")
        if retained:
            require(record["state"] == "retained" and custody is not None, "operating-outcome-not-retained")
            _custody_record(custody, record, store.read_policy(record["policy_sha256"]))
        else:
            require(record["state"] in {"prepared", "cancelled", "retained"}, "operating-outcome-closed")
        return _operating_receipt(record, lease_id, selector, case, actual,
                                  store.read_policy(record["policy_sha256"]), retained=retained)


def _require_stopped_operating_resources(config, owner, store, record, lease_id, case):
    """Observe the original stopped VM, Root readiness and withdrawn access."""
    from . import incus_admin, incus_mutation, network_fence
    require("owned_instance" in record, "operating-outcome-ready-not-bound")
    observed_owner = record["owned_instance"]
    validate_instance_record(observed_owner, record, lease_id)
    ready_frame = {"schema": 1, "state": "operating-ready", "case": case, "lease_id": lease_id,
                   "instance_uuid": observed_owner["uuid"]}
    require(any(row["operation"] == "operating-ready" and row["target"] == "operating:" + lease_id
                and row["state"] == "verified" and row.get("evidence_sha256") == ledger.digest(ready_frame)
                for row in record["effects"].values()), "operating-outcome-root-ready-required")
    target = owner.incus
    fingerprint = owner.creator_targets["certificate-create"].removeprefix("certificate:")
    client = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path, target["project"],
        target["network"], "default", target["pool"], (fingerprint,), target["instance"]))
    cleanup = incus_mutation.RootIncusCleanup(client, owner, store)
    native = cleanup.stop_inventory(include_uuid=True, completed_record=record)
    require(native["state"] == "stopped_observed" and native["instance_uuid"] == observed_owner["uuid"]
            and cleanup.certificates_absent() and client.instance().get("config", {}).get("volatile.uuid") == observed_owner["uuid"],
            "operating-outcome-unsafe")
    network_fence.verify_disabled(owner, store, ledger.Worker(**record["worker"]), config)
    for operation, target_name in (("engine-stop", "engine:lit-lease-" + lease_id),
                                  ("fence-disable", "fence:" + lease_id)):
        require(any(row["operation"] == operation and row["target"] == target_name and row["state"] == "verified"
                    for row in record["effects"].values()), "operating-outcome-withdrawal")


def _operating_receipt(record, lease_id, selector, case, actual, policy, *, retained):
    """Project the stopped snapshot fields bound to the original ledger."""
    who = record["identity"]
    custody = record.get("custody")
    return {"schema": 1, "kind": "operating", "case": case, "selector": selector,
        "run_id": who["run_id"], "run_attempt": 1, "source_sha": who["caller_sha"],
        "controller_sha": who["reusable_sha"], "lease_id": lease_id,
        "instance_uuid": record["owned_instance"]["uuid"],
        "raw_exit": {"code": actual["exit_code"], "signal": actual["signal"]},
        "vm_state": "stopped", "access": "withdrawn", "retention_seconds": policy["retention_seconds"],
        "terminal_at": custody["terminal_at"] if retained else None,
        "retain_until": custody["retain_until"] if retained else None,
        "cutoff": ({"kind": "authorization" if record["authorizations"][-1]["valid_until"] <= record["expires_at"] else "lease",
                    "deadline": record["authorization_expired_at"], "observed_at": record["cancelled_at"]}
                   if case == "expiry-controller-loss" else None),
        "state": "retained" if retained else "safety-proved-retention-armed"}


def operating_ready_tick(config_path, config_sha256, registry, selector, store, lease_id, receipt):
    """Synchronize only after independent Root reads of the created owned VM.

    The controller's exclusive create hint is a polling trigger, never proof.
    The Root-written ACK contains public identity metadata only.
    """
    from contextlib import ExitStack
    import errno
    import stat
    from . import cell_contract, engine_executor, engine_policy, evidence_export, incus_admin, incus_mutation, root_session
    with ExitStack() as stack:
        try:
            session = stack.enter_context(root_session._session(config_path, config_sha256))
        except BlockingIOError as error:
            if error.errno != errno.EAGAIN:
                raise
            # The engine's next poll can try again. No READY effect has begun.
            return None
        config = root_session._require_session(session)
        manifest, _, _ = engine_executor._retained(config, registry, selector, store, lease_id, receipt)
        details = identity.decode_json(manifest.canonical_bytes)
        if details["environment"].get("QUALITY_INPUT_PROFILE") != "operating":
            return None
        owner = cell_contract.owned_cell_for_observation(registry, selector, store, lease_id)
        descriptor = identity.decode_json(owner.engine_descriptor_bytes)
        case = descriptor["environment"]["QUALITY_OPERATING_CASE"]
        output = engine_policy._directory(descriptor["output_path"], private=True)
        control = None
        effect = None
        try:
            try:
                control = os.open("control", engine_policy.DIR, dir_fd=output)
            except FileNotFoundError:
                return None
            info = os.fstat(control)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                    "operating-ready-control-directory")
            try:
                raw = evidence_export._read(control, "operating-created.json", 4096)
            except FileNotFoundError:
                return None
            hint = identity.decode_json(raw)
            target = owner.incus
            require(type(hint) is dict and set(hint) == {"schema", "case", "instance_name", "instance_uuid"}
                    and type(hint["schema"]) is int and hint["schema"] == 1 and hint["case"] == case
                    and hint["instance_name"] == target["instance"] and ledger._native_uuid(hint["instance_uuid"]),
                    "operating-ready-untrusted-hint")
            record = store.read(lease_id)
            prior = [row for row in record["effects"].values() if row["operation"] == "operating-ready"]
            frame = {"schema": 1, "state": "operating-ready", "case": case, "lease_id": lease_id,
                     "instance_uuid": hint["instance_uuid"]}
            if prior:
                require(len(prior) == 1 and prior[0]["state"] == "verified"
                        and record.get("owned_instance", {}).get("uuid") == hint["instance_uuid"]
                        and evidence_export._read(control, "root-operating-ready.json", 4096) == ledger.canonical(frame),
                        "operating-ready-prior-held")
                return frame
            require(not os.path.lexists(descriptor["output_path"] + "/control/root-operating-ready.json"),
                    "operating-ready-ack-preexisting")
            fingerprint = owner.creator_targets["certificate-create"].removeprefix("certificate:")
            client = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path, target["project"],
                target["network"], "default", target["pool"], (fingerprint,), target["instance"]))
            cleanup = incus_mutation.RootIncusCleanup(client, owner, store)
            observed = cleanup.stop_inventory()
            vm = client.instance()
            spec = identity.decode_json(descriptor["environment"]["QUALITY_OPERATING_SPEC"].encode())
            devices = vm.get("expanded_devices")
            expanded = vm.get("expanded_config")
            require(observed["state"] == "running_observed" and type(devices) is dict
                    and set(devices) == {"root", "eth0"} and type(expanded) is dict
                    and expanded.get("limits.cpu") == "1" and expanded.get("limits.memory") == "2GiB"
                    and vm.get("config", {}).get("volatile.base_image") == spec["image"]
                    and vm.get("config", {}).get("volatile.uuid") == hint["instance_uuid"],
                    "operating-ready-native-platform")
            root, nic = devices["root"], devices["eth0"]
            require(type(root) is dict and root.get("type") == "disk" and root.get("path") == "/"
                    and root.get("pool") == target["pool"] and root.get("size") == "5GiB"
                    and root.get("size.state", "500MiB") == "500MiB"
                    and type(nic) is dict and nic.get("type") == "nic" and nic.get("network") == target["network"],
                    "operating-ready-native-devices")
            require(client.instance() == vm and cleanup.stop_inventory() == observed, "operating-ready-native-drift")
            store.bind_observed_instance(lease_id, observe_owned_instance(config, registry, selector, store, lease_id))
            effect = store.begin(lease_id, "operating-ready", "operating:" + lease_id)
            fd = os.open("root-operating-ready.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=control)
            try:
                os.fchmod(fd, 0o600)
                content = memoryview(ledger.canonical(frame))
                while content:
                    count = os.write(fd, content)
                    require(count > 0, "operating-ready-short-write")
                    content = content[count:]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(control)
            require(evidence_export._read(control, "root-operating-ready.json", 4096) == ledger.canonical(frame),
                    "operating-ready-readback")
            store.record(lease_id, effect, "verified", evidence_sha256=ledger.digest(frame))
            return frame
        except Exception as error:
            if (effect is None and isinstance(error, identity.Denied)
                    and str(error) == "mutation-instance-operation-held"):
                # The next poll must still prove an acceptable complete Incus
                # operation inventory before acknowledging the VM.
                return None
            if effect is not None:
                try:
                    store.record(lease_id, effect, "unknown", evidence_sha256=ledger.digest({"state": "ready-ack-unknown"}))
                except Exception:
                    pass
            raise
        finally:
            if control is not None:
                os.close(control)
            os.close(output)


@dataclass(frozen=True, eq=False)
class _PartialRetentionProof:
    lease_id: str
    record_sha256: str
    canonical: bytes
    pid: int
    thread: int
    expires: float


_PARTIAL_PROOFS = weakref.WeakSet()


def _partial_fence_withdrawal(record):
    fences = [row for row in record["effects"].values() if row["operation"] == "fence-create"]
    if not fences:
        return {}
    withdraw = [row for row in record["effects"].values() if row["operation"] == "fence-disable"]
    require(len(fences) == len(withdraw) == 1 and fences[0]["state"] == withdraw[0]["state"] == "verified"
            and fences[0]["target"] == withdraw[0]["target"]
            and fences[0].get("host_api", {}).get("baseline_sha256") is not None
            and withdraw[0].get("host_api_withdrawal", {}).get("baseline_sha256")
                == fences[0]["host_api"]["baseline_sha256"], "partial-custody-fence-live")
    return {"fence_disable_sha256": ledger.digest(withdraw[0])}


def _partial_custody_record(value, record, policy):
    """A pre-engine failure is never normal stopped-VM custody or success."""
    fence_binding = _partial_fence_withdrawal(record)
    early = "pre_vm_retirement" in value if type(value) is dict else False
    optional = {"pre_vm_retirement"} if early else set()
    require(type(value) is dict and set(value) == {"schema", "kind", "terminal_at", "retain_until",
            "creator_sha256", "certificate_revoke_sha256"} | fence_binding.keys() | optional
            and type(value["schema"]) is int and value["schema"] == 1
            and value["kind"] == "failed-partial-preparation" and "owned_instance" not in record
            and "custody" not in record and "native_terminal" in record,
            "partial-custody-shape")
    reconciled_start = (ledger._reconciled_pre_capture_start(record)
                        if ledger.G06_NO_WAIT_MARKER in policy else None)
    require(not any(e["operation"] == "engine-start" and e is not reconciled_start
                    or e["operation"] == "context-publish" and e["state"] != "verified"
                    for e in record["effects"].values()), "partial-custody-entered")
    creators = {k: ledger.digest(e) for k, e in record["effects"].items()
                if e["operation"] in ledger.PROVISIONING}
    revoke = [e for e in record["effects"].values() if e["operation"] == "certificate-revoke"]
    require(all(value[key] == observed for key, observed in fence_binding.items())
            and value["creator_sha256"] == ledger.digest(creators)
            and value["certificate_revoke_sha256"] == ledger.digest(revoke)
            and all(e["state"] == "verified" for e in revoke)
            and (not any(e["operation"] == "certificate-create" for e in record["effects"].values()) or len(revoke) == 1)
            and type(value["terminal_at"]) is int and type(value["retain_until"]) is int
            and value["terminal_at"] == record["native_terminal"]["completed_at"],
            "partial-custody-binding")
    if early:
        from . import startup_retirement
        evidence = value["pre_vm_retirement"]
        require(startup_retirement.pre_vm_archive_enabled(policy)
                and type(evidence) is dict and set(evidence) == {"archive_sha256", "inventory_sha256", "original_sha256", "observed_at"}
                and all(type(evidence[key]) is str and ledger.HEX.fullmatch(evidence[key])
                        for key in ("archive_sha256", "inventory_sha256", "original_sha256"))
                and type(evidence["observed_at"]) is int
                and record["native_terminal"]["observed_at"] <= evidence["observed_at"]
                and value["retain_until"] == evidence["observed_at"],
                "partial-custody-pre-vm-binding")
        if fence_binding and ledger.G06_NO_WAIT_MARKER in policy:
            startup_retirement.published_pre_engine_failure(record)
        else:
            require(not fence_binding and not revoke
                    and all(row["operation"] in startup_retirement.PRE_AUTHORITY_CREATORS
                            for row in record["effects"].values() if row["operation"] in ledger.PROVISIONING),
                    "partial-custody-pre-vm-binding")
    else:
        require(value["retain_until"] == value["terminal_at"] + policy["retention_seconds"],
                "partial-custody-retention")
    return value


def require_partial_retained_proof(proof, lease_id, record, policy):
    require(type(proof) is _PartialRetentionProof, "partial-custody-proof")
    with _TERMINAL_GUARD:
        require(proof in _PARTIAL_PROOFS, "partial-custody-proof")
        _PARTIAL_PROOFS.remove(proof)
    require(proof.lease_id == lease_id and proof.record_sha256 == ledger.digest(record)
            and proof.pid == os.getpid() and proof.thread == threading.get_ident()
            and time.monotonic() < proof.expires, "partial-custody-proof-drift")
    return _partial_custody_record(identity.decode_json(proof.canonical), record, policy)


def retain_partial_preparation(registry, selector, store, lease_id):
    """Bind the original terminal policy after separate safety withdrawal."""
    return _retain_partial_preparation(registry, selector, store, lease_id)


def _retain_partial_preparation(registry, selector, store, lease_id, *, pre_vm=None):
    from . import cell_contract
    owner = cell_contract.partial_preparation_owner(registry, selector, store, lease_id)
    record = store.read(lease_id)
    reconciled_start = ledger._reconciled_pre_capture_start(record)
    require("native_terminal" in record and all(e["state"] == "verified" or e is reconciled_start
                                                 for e in record["effects"].values()),
            "partial-custody-terminal-or-unknown")
    if "partial_preparation_custody" in record:
        require(pre_vm is None, "partial-custody-must-preserve-existing")
        return _partial_custody_record(record["partial_preparation_custody"], record,
                                       store.read_policy(record["policy_sha256"]))
    policy = store.read_policy(record["policy_sha256"])
    creators = {k: ledger.digest(e) for k, e in record["effects"].items() if e["operation"] in ledger.PROVISIONING}
    revoke = [e for e in record["effects"].values() if e["operation"] == "certificate-revoke"]
    value = {"schema": 1, "kind": "failed-partial-preparation",
        "terminal_at": record["native_terminal"]["completed_at"],
        "retain_until": record["native_terminal"]["completed_at"] + policy["retention_seconds"],
        "creator_sha256": ledger.digest(creators), "certificate_revoke_sha256": ledger.digest(revoke),
        **_partial_fence_withdrawal(record)}
    if pre_vm is not None:
        require(pre_vm["original_sha256"] == ledger.digest(record), "partial-custody-pre-vm-original")
        value.update(retain_until=pre_vm["observed_at"], pre_vm_retirement={
            key: pre_vm[key] for key in ("archive_sha256", "inventory_sha256", "original_sha256", "observed_at")})
    _partial_custody_record(value, record, policy)
    require(cell_contract.partial_preparation_owner(registry, selector, store, lease_id) == owner,
            "partial-custody-owner-drift")
    proof = _PartialRetentionProof(lease_id, ledger.digest(record), ledger.canonical(value), os.getpid(),
                                   threading.get_ident(), time.monotonic() + 5)
    with _TERMINAL_GUARD:
        _PARTIAL_PROOFS.add(proof)
    return store.bind_partial_preparation_custody(lease_id, proof)


def require_partial_cleanup_allowed(store, lease_id):
    record = store.read(lease_id)
    store.require_cleanup_postchecks(lease_id)
    reconciled_start = ledger._reconciled_pre_capture_start(record)
    require(all(e["state"] == "verified" or e is reconciled_start for e in record["effects"].values()),
            "partial-cleanup-unresolved")
    if reconciled_start is not None:
        from . import startup_retirement
        startup_retirement.verify_pre_capture_reconciliation(store, lease_id, record)
    value = _partial_custody_record(record.get("partial_preparation_custody"), record,
                                    store.read_policy(record["policy_sha256"]))
    require(store._now() >= value["retain_until"], "partial-retention-not-elapsed")
    return value
