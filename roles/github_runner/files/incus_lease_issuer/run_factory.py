"""Root bootstrap verification and private per-job runtime configuration.

Unverified caller SHA is only a locator until genuine signed/native assignment
verification. No dummy admission cell, global anchor replacement, offline
publisher call, TLS/signing-key read, lease initialization or engine effect is
performed here. Existing native custody/lease admission remains mandatory.
"""
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass
from concurrent.futures import ThreadPoolExecutor
import base64
import datetime as dt
import hashlib
import os
from pathlib import Path
import re
import secrets
import threading
import time
import weakref

from . import (admission, collector, engine_policy as engine, identity, installation, ledger,
               cell_contract, generation_publisher as sealing, operating_cells, policy_registry, preparation, runtime_rpc, run_intake)
from .identity import Denied, require

ROOT = "/var/lib/lightning-it/incus-run-configurations"
MAX_POLICY = 4 * 1024 * 1024
SOURCE = "ltn-it/ansible-collection-supplementary"
VALIDATION = "ltn-it/modulix-validation"
PREPARATION_KEYS = frozenset({"incus_socket_path", "signing_key_path", "signing_public_key_hex", "publication_staging_parent",
    "lock_path", "operation_wait_seconds", "network_fence_policy_path", "network_fence_policy_sha256",
    "storage_quota_policy_path", "storage_quota_policy_sha256", "host_api_fence_policy_path", "host_api_fence_policy_sha256"})
RUNTIME_KEYS = frozenset({"authentication_timeout_seconds", "initial_transition_timeout_seconds",
                        "heartbeat_lead_seconds", "cleanup_timeout_seconds", "capture"})


@dataclass(frozen=True)
class RootBootstrapPolicy:
    path: str
    sha256: str
    canonical_bytes: bytes
    collector: collector.CollectorPolicy
    file_stamp: tuple

    @property
    def value(self):
        return identity.decode_json(self.canonical_bytes)


@dataclass(frozen=True)
class RootBootstrapSelection:
    bootstrap: RootBootstrapPolicy
    selector: str
    purpose: str
    identity: identity.Policy
    collector: collector.CollectorPolicy
    ledger_path: str
    custody_policy_sha256: str
    template_sha256: str
    template_bytes: bytes
    lease_seconds: int
    job_timeout_seconds: int


@dataclass(frozen=True, eq=False)
class BootstrapNativeProof:
    worker: ledger.Worker
    identity: identity.Identity
    nonce: str
    policy: RootBootstrapSelection
    controls_sha256: str
    challenge_sha256: str
    connected: object
    fd: int
    pid: int
    thread: int
    expires_monotonic: float
    job_started_at: int
    snapshot_receipt_sha256: str | None = None
    observer_request: tuple | None = None


@dataclass(frozen=True)
class RootRunConfiguration:
    directory: str
    runtime_config_path: str
    runtime_config_sha256: str
    registry_path: str
    registry_sha256: str
    preparation_config_path: str
    preparation_config_sha256: str
    deadline: int
    manifest_sha256: str


@dataclass(frozen=True)
class _RetainedHostGate:
    canonical_record: bytes
    source_identity: tuple
    lease_id: str
    host_ifindex: int


@dataclass(frozen=True)
class _BoundSuccessor:
    """Keep the verified current failed-delivery gate on historical reads."""

    canonical_successor: bytes
    retained_host_gate: _RetainedHostGate

    def __getitem__(self, key):
        return identity.decode_json(self.canonical_successor)[key]


_PROOFS = weakref.WeakSet()
_OBSERVER_CHALLENGES = weakref.WeakKeyDictionary()
_GUARD = threading.Lock()


def _root():
    require(os.geteuid() == 0, "run-factory-root-required")


def load_bootstrap(path, expected_sha256, *, heartbeat=False, observer_until=None):
    from . import startup_retirement

    _root()
    proof, raw, stamp = installation._file(engine._path(path), MAX_POLICY, private=True, keep=True)
    require(proof.sha256 == engine._hash(expected_sha256), "bootstrap-policy-drift")
    value = identity.decode_json(raw)
    engine._keys(value, {"schema", "source_identity", "source_workflow_sha256", "collector", "ledger_path",
                        "custody_policy_sha256", "controller", "preparation", "runtime", "capacity", "cells"}
                        | ({"operating_continuation", "business_startup_policy_sha256",
                            startup_retirement.G06_NO_WAIT_POLICY_FIELD} & value.keys()))
    require(type(value["schema"]) is int and value["schema"] == 1 and ledger.canonical(value) == raw,
            "bootstrap-policy-schema")
    base = engine._keys(value["source_identity"], policy_registry.IDENTITY_KEYS - {"caller_sha"})
    require(base["repository"] == SOURCE and base["repository_id"] == 1103407173 and base["owner_id"] == 54334171
            and base["workflow_id"] == 214182490 and base["workflow_path"] == ".github/workflows/collection-ci.yml"
            and base["visibility"] == "public" and base["reusable_repository"] == VALIDATION
            and base["reusable_path"] == ".github/workflows/collection-quality-profile-isolated.yml"
            and type(base["actor_ids"]) is list and set(base["actor_ids"]) == {76040632, 247824904}
            and len(base["actor_ids"]) == 2, "bootstrap-source-domain")
    engine._hash(value["source_workflow_sha256"])
    controller = engine._keys(value["controller"], {"repository", "repository_id", "reusable_path", "reusable_sha"})
    require(controller == {"repository": VALIDATION, "repository_id": 1269461997,
            "reusable_path": base["reusable_path"], "reusable_sha": base["reusable_sha"]}, "bootstrap-controller-domain")
    require(type(base["reusable_sha"]) is str and re.fullmatch("[0-9a-f]{40}", base["reusable_sha"])
            and base["reusable_sha"] != "0" * 40, "bootstrap-controller-sha")
    collected = policy_registry._collector(value["collector"])
    require(collected.service.installation.runner_id == base["runner_id"]
            and collected.service.installation.service_uid == base["service_uid"], "bootstrap-runner-domain")
    engine._path(value["ledger_path"])
    custody = engine._hash(value["custody_policy_sha256"])
    prep = engine._keys(value["preparation"], PREPARATION_KEYS)
    for key in PREPARATION_KEYS:
        if key.endswith("sha256") or key == "signing_public_key_hex": engine._hash(prep[key])
        elif key == "operation_wait_seconds": engine._integer(prep[key], 1, 60)
        else: engine._path(prep[key])
    optional_runtime = {"initial_transition_minimum_seconds", "renewal_lead_seconds"} & set(value["runtime"])
    runtime = engine._keys(value["runtime"], RUNTIME_KEYS | optional_runtime)
    for key, maximum in (("authentication_timeout_seconds", 60), ("initial_transition_timeout_seconds", 300),
                         ("heartbeat_lead_seconds", 120), ("cleanup_timeout_seconds", 1800)):
        engine._integer(runtime[key], 1, maximum)
    if "initial_transition_minimum_seconds" in runtime:
        engine._integer(runtime["initial_transition_minimum_seconds"], 1,
                        runtime["initial_transition_timeout_seconds"])
    runtime_rpc._validate_early_renewal(runtime)
    continuation = value.get("operating_continuation")
    if type(continuation) is dict and continuation.get("schema") in {25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57}:
        expected = (runtime_rpc.CONTINUOUS_FENCE_RENEWAL_LEAD_SECONDS if "closed_renewal" in continuation
                    else runtime_rpc.EARLY_RENEWAL_LEAD_SECONDS)
        require(runtime.get("renewal_lead_seconds") == expected, "bootstrap-twenty-fifth-renewal-policy")
    require(type(runtime["capture"]) is dict, "bootstrap-runtime-capture")
    runtime_rpc._capacity_policy(value["capacity"])
    cells = value["cells"]
    require(type(cells) is dict and 0 < len(cells) <= 256, "bootstrap-cells")
    if type(continuation) is dict and "successful_acceptance" in continuation:
        require(set(cells) == {operating_cells.selector(case) for case in operating_cells.CASES}
                and startup_retirement.G06_NO_WAIT_POLICY_FIELD in value,
                "bootstrap-c60-operating-selectors")
    elif type(continuation) is dict and "successful_heavy" in continuation:
        require(set(cells) == {policy_registry.profile_selector(
            "application_acceptance", "keycloak-application-acceptance", "ubuntu-24.04")},
            "bootstrap-c60-application-acceptance-selector")
    names = set()
    for name, template in cells.items():
        require(type(name) is str and policy_registry.SELECTOR.fullmatch(name), "bootstrap-selector")
        kind = template.get("kind") if type(template) is dict else None
        keys = {"kind", "native_job_name", "native_observer_job_name", "github", "engine", "incus",
                "lease_seconds", "job_timeout_seconds", "operating" if kind == "operating" else "matrix"}
        if type(template) is dict and startup_retirement.POST_ENGINE_POLICY_FIELD in template:
            keys.add(startup_retirement.POST_ENGINE_POLICY_FIELD)
        engine._keys(template, keys)
        require(kind in {"business", "operating"}, "bootstrap-cell-kind")
        for field in ("native_job_name", "native_observer_job_name"):
            text = template[field]
            require(type(text) is str and 0 < len(text) <= 1024 and not any(ord(c) < 32 for c in text)
                    and text not in names, "bootstrap-native-name")
            names.add(text)
        engine._integer(template["lease_seconds"], 1, 5400)
        engine._integer(template["job_timeout_seconds"], 1, 5400)
        require(type(template["engine"]) is dict and "archives" not in template["engine"]
                and "trees" not in template["engine"], "bootstrap-engine-template")
        if kind == "operating":
            require(template["lease_seconds"] == 900 and template["engine"].get("limits", {}).get("timeout_seconds") == 600,
                    "bootstrap-operating-reviewed-budgets")
            if type(continuation) is dict and "operating_prelease" in continuation:
                require(template["job_timeout_seconds"] == operating_cells.OPERATING_JOB_TIMEOUT_SECONDS,
                        "bootstrap-operating-job-budget")
            case = template["operating"].get("case")
            require(name == operating_cells.selector(case), "bootstrap-operating-selector")
            suffix = "Operating result / " + case
        else:
            matrix = template["matrix"]
            require(type(matrix) is dict and name == policy_registry.profile_selector(
                matrix.get("profile"), matrix.get("scenario"), matrix.get("target")), "bootstrap-business-selector")
            suffix = "Final quality / " + matrix["profile"] + " / " + matrix["scenario"] + " / " + matrix["target"]
        observer = template["native_observer_job_name"]
        require(observer == suffix or observer.endswith(" / " + suffix), "bootstrap-observer-name")
    # Only the read-only policy acquisition may retry. A watchdog collision
    # never restarts the challenge, identity verification or a ledger write.
    wait = ledger._ShortLockWait() if heartbeat or observer_until is not None else None
    while True:
        try:
            with ledger.Ledger(value["ledger_path"], clock=time.time) as store:
                original = store.read_policy(custody)
                rows = startup_retirement._bootstrap_custody_rows(value, original)
                for policy_sha256, policy in rows.items():
                    if policy_sha256 != custody:
                        require(store.read_policy(policy_sha256) == policy, "bootstrap-custody-policy-archive")
            break
        except Denied as error:
            if wait is None:
                raise
            if observer_until is not None:
                if wait.deadline is None:
                    wait.deadline = min(observer_until, time.monotonic() + wait.seconds)
            if not wait.retry(error):
                raise
    _continuation_receipt(value)
    return RootBootstrapPolicy(path, expected_sha256, raw, collected, stamp)


def derive_selection(bootstrap, selector, caller_sha_locator, *, purpose="execution", observer_until=None):
    from .startup_retirement import G06_NO_WAIT_POLICY_FIELD, POST_ENGINE_POLICY_FIELD

    _root()
    require(type(bootstrap) is RootBootstrapPolicy
            and load_bootstrap(bootstrap.path, bootstrap.sha256, observer_until=observer_until) == bootstrap,
            "bootstrap-trusted-policy")
    require(type(caller_sha_locator) is str and re.fullmatch("[0-9a-f]{40}", caller_sha_locator)
            and purpose in {"execution", "observer"}, "bootstrap-selection")
    value = bootstrap.value
    require(type(selector) is str and selector in value["cells"], "bootstrap-selector")
    template = value["cells"][selector]
    base = {**value["source_identity"], "caller_sha": caller_sha_locator}
    native = policy_registry._identity(base, template["native_job_name" if purpose == "execution" else "native_observer_job_name"])
    custody = value.get(G06_NO_WAIT_POLICY_FIELD, value["custody_policy_sha256"])
    if template["kind"] == "business":
        custody = template.get(POST_ENGINE_POLICY_FIELD, value.get("business_startup_policy_sha256", custody))
    return RootBootstrapSelection(bootstrap, selector, purpose, native, bootstrap.collector, value["ledger_path"],
        custody, ledger.digest(template), ledger.canonical(template),
        template["lease_seconds"], template["job_timeout_seconds"])


@identity._diagnostic_step("native-worker")
def _worker(connected, bootstrap):
    admission._socket(connected)
    value = collector.collect_worker(connected, bootstrap.collector)
    require(type(value) is ledger.Worker, "bootstrap-native-worker")
    value.validate()
    base = bootstrap.value["source_identity"]
    require(value.runner_id == base["runner_id"] and value.uid == base["service_uid"], "bootstrap-native-worker")
    return value


@identity._diagnostic_step("native-controls")
def _controls(bootstrap, *, observer_until=None):
    require(load_bootstrap(bootstrap.path, bootstrap.sha256, observer_until=observer_until) == bootstrap,
            "bootstrap-policy-changed")
    controls = {"bootstrap_sha256": bootstrap.sha256, "stamp": list(bootstrap.file_stamp),
        "collector": {key: asdict(value) for key, value in collector._controls(bootstrap.collector).items()}}
    qualified = _continuation_receipt(bootstrap.value)
    if qualified is not None:
        controls["operating_continuation"] = {"qualification_sha256": qualified[0]["qualification"]["sha256"],
                                             "file_stamp": list(qualified[3])}
        if qualified[0]["schema"] in {47, 55} or _c60_prelease_followup(qualified[0]):
            failed, _, failed_stamp = _failed_delivery_receipt(qualified[0])
            controls["operating_continuation"].update(
                failed_delivery_sha256=ledger.digest(failed), failed_delivery_file_stamp=list(failed_stamp))
        if "pre_intake" in qualified[0]:
            pre_intake, pre_intake_stamp = _c60_before_intake_receipt(qualified[0])
            controls["operating_continuation"].update(
                pre_intake_sha256=ledger.digest(pre_intake), pre_intake_file_stamp=list(pre_intake_stamp))
        if "operating_skipped" in qualified[0]:
            skipped, skipped_stamp = _c60_operating_skipped_receipt(qualified[0])
            controls["operating_continuation"].update(
                operating_skipped_sha256=ledger.digest(skipped), operating_skipped_file_stamp=list(skipped_stamp))
        if "operating_prelease" in qualified[0]:
            prelease, prelease_stamp = _c60_operating_prelease_receipt(qualified[0])
            controls["operating_continuation"].update(
                operating_prelease_sha256=ledger.digest(prelease), operating_prelease_file_stamp=list(prelease_stamp))
        for field in ("unsealed_intake", "acceptance_unsealed_intake", "operating_unsealed_intake", "operating_preseal"):
            if field in qualified[0]:
                unsealed, unsealed_stamp = _c60_unsealed_intake_receipt(qualified[0], field)
                controls["operating_continuation"].update({
                    f"{field}_sha256": ledger.digest(unsealed), f"{field}_file_stamp": list(unsealed_stamp)})
        if "acceptance_sealed_intake" in qualified[0]:
            sealed, sealed_stamp = _c60_acceptance_sealed_intake_receipt(qualified[0])
            controls["operating_continuation"].update(
                acceptance_sealed_intake_sha256=ledger.digest(sealed),
                acceptance_sealed_intake_file_stamp=list(sealed_stamp))
        for field in ("closed_vm", "closed_renewal", "closed_heartbeat", "successful_heavy", "closed_acceptance",
                      "closed_acceptance_renewal", "closed_acceptance_pre_engine", "closed_acceptance_capture",
                      "closed_acceptance_upload", "closed_acceptance_observer", "successful_acceptance",
                      "closed_operating_failure", "closed_operating_observer", "closed_operating_stop",
                      "closed_operating_result", "closed_broker_timeout", "closed_broker_and_expiry"):
            if field in qualified[0]:
                closed, closed_stamp = _c60_closed_vm_receipt(qualified[0], field)
                controls["operating_continuation"].update({f"{field}_sha256": ledger.digest(closed),
                                                          f"{field}_file_stamp": list(closed_stamp)})
    return ledger.digest(controls)


def _configuration_scope(bootstrap, selector, snapshot_receipt_sha256):
    snapshot = engine._hash(snapshot_receipt_sha256)
    return ledger._runtime_scope("bootstrap-configuration", ledger.digest(bootstrap.value["cells"][selector]),
                                 ledger.digest({"bootstrap": bootstrap.sha256, "snapshot": snapshot}))


def _operating_observer_scope(connected, bootstrap, selector, observer_request):
    operation, lease_id = observer_request
    require(operation == "observe-operating" and (lease_id is None or
            type(lease_id) is str and ledger.ID.fullmatch(lease_id)), "bootstrap-observer-scope")
    admission._socket(connected)
    stamp = os.fstat(connected.fileno())
    return ledger.digest({"bootstrap": bootstrap.sha256, "selector": selector, "operation": operation,
                          "cell": ledger.digest(bootstrap.value["cells"][selector]), "closure_lease_id": lease_id,
                          "socket": [stamp.st_dev, stamp.st_ino], "pid": os.getpid(), "thread": threading.get_ident()})


def challenge_bootstrap(connected, bootstrap, selector, *, snapshot_receipt_sha256=None, observer_request=None):
    _root()
    _controls(bootstrap)
    require(type(selector) is str and selector in bootstrap.value["cells"], "bootstrap-selector")
    worker = _worker(connected, bootstrap)
    ttl = bootstrap.value["runtime"]["authentication_timeout_seconds"]
    if observer_request is not None:
        # A split observer never transfers authority across connections.
        # Hold its challenge only for the lifetime of this socket. No
        # abandoned observer can add a row to the shared custody ledger.
        require(snapshot_receipt_sha256 is None, "bootstrap-observer-scope")
        scope = _operating_observer_scope(connected, bootstrap, selector, observer_request)
        nonce, issued = secrets.token_hex(32), int(time.time())
        with _GUARD:
            require(connected not in _OBSERVER_CHALLENGES, "bootstrap-observer-already-issued")
            _OBSERVER_CHALLENGES[connected] = (scope, worker, nonce, issued, issued + ttl)
        return {"nonce": nonce, "audience": ledger.AUDIENCE + nonce, "expires_at": issued + ttl}
    with ledger.Ledger(bootstrap.value["ledger_path"], clock=time.time) as store:
        if snapshot_receipt_sha256 is None:
            return store.challenge(worker, ttl=ttl)
        scope = _configuration_scope(bootstrap, selector, snapshot_receipt_sha256)
        return store.runtime_challenge(worker, ttl=ttl, **scope)


def _challenge(selection, nonce, worker, snapshot_receipt_sha256=None, *, connected=None, observer_request=None):
    require(type(nonce) is str and ledger.HEX.fullmatch(nonce), "bootstrap-nonce")
    scope = None if snapshot_receipt_sha256 is None else _configuration_scope(
        selection.bootstrap, selection.selector, snapshot_receipt_sha256)
    observer = selection.purpose == "observer"
    if observer_request is not None:
        require(observer and scope is None, "bootstrap-observer-scope")
        scope = _operating_observer_scope(connected, selection.bootstrap, selection.selector, observer_request)
        with _GUARD:
            entry = _OBSERVER_CHALLENGES.get(connected)
        require(entry is not None and entry[:3] == (scope, worker, nonce), "bootstrap-challenge")
        return {"nonce": nonce, "scope": scope, "worker": asdict(worker),
                "issued_at": entry[3], "expires_at": entry[4]}

    def read_challenge():
        with ledger.Ledger(selection.ledger_path, clock=time.time) as store:
            with store._transaction(read_only=observer) as state:
                value = state["challenges"].get(ledger.digest(nonce))
                require(type(value) is dict and value["state"] == "issued" and value["worker"] == asdict(worker)
                        and value.get("runtime") == scope, "bootstrap-challenge")
                return dict(value)

    if observer:
        from . import runtime_rpc

        return runtime_rpc._wait_for_observer_ledger(read_challenge, time.monotonic() + runtime_rpc.IO_SECONDS)
    return read_challenge()


def _continuation_receipt(value):
    descriptor = value.get("operating_continuation")
    if descriptor is None:
        require("operating_continuation" not in value, "continuation-null-descriptor")
        return None
    operating_cells.validate_continuation_descriptor(descriptor, value["source_workflow_sha256"],
                                                     value["source_identity"]["reusable_sha"])
    ref = descriptor["qualification"]
    proof, raw, stamp = installation._file(ref["path"], MAX_POLICY, private=True, keep=True)
    require(proof.sha256 == ref["sha256"], "continuation-qualification-drift")
    receipt = identity.decode_json(raw)
    require(raw == ledger.canonical(receipt), "continuation-qualification-canonical")
    require(type(receipt) is dict, "continuation-qualification-object")
    if descriptor["schema"] == 57 or receipt.get("schema") == 57:
        require(descriptor["schema"] == receipt.get("schema") == 57,
                "continuation-fifty-seventh-receipt-kind")
        if _c60_prelease_followup(descriptor):
            _failed_delivery_receipt(descriptor)
        if "pre_intake" in descriptor:
            _c60_before_intake_receipt(descriptor)
        if "operating_skipped" in descriptor:
            _c60_operating_skipped_receipt(descriptor)
        if "operating_prelease" in descriptor:
            _c60_operating_prelease_receipt(descriptor)
        if "operating_unsealed_intake" in descriptor:
            _c60_unsealed_intake_receipt(descriptor, "operating_unsealed_intake")
        if "operating_preseal" in descriptor:
            _c60_unsealed_intake_receipt(descriptor, "operating_preseal")
        for field in ("closed_vm", "closed_renewal", "closed_heartbeat", "successful_heavy", "closed_acceptance",
                      "closed_acceptance_renewal", "closed_acceptance_pre_engine", "closed_acceptance_capture",
                      "closed_acceptance_upload", "closed_acceptance_observer", "successful_acceptance",
                      "closed_operating_failure", "closed_operating_observer", "closed_operating_stop",
                      "closed_operating_result", "closed_broker_timeout", "closed_broker_and_expiry"):
            if field in descriptor:
                _c60_closed_vm_receipt(descriptor, field)
        if "unsealed_intake" in descriptor:
            _c60_unsealed_intake_receipt(descriptor)
        if "acceptance_sealed_intake" in descriptor:
            _c60_acceptance_sealed_intake_receipt(descriptor)
    elif descriptor["schema"] == 56 or receipt.get("schema") == 56:
        require(descriptor["schema"] == receipt.get("schema") == 56,
                "continuation-fifty-sixth-receipt-kind")
    elif descriptor["schema"] == 55:
        require(receipt.get("schema") == 54,
                "continuation-fifty-fifth-base-qualification-kind")
        _failed_delivery_receipt(descriptor)
    elif receipt.get("schema") == 55:
        raise Denied("continuation-fifty-fifth-base-qualification-kind")
    elif descriptor["schema"] == 54 or receipt.get("schema") == 54:
        require(descriptor["schema"] == receipt.get("schema") == 54,
                "continuation-fifty-fourth-receipt-kind")
    elif descriptor["schema"] == 53 or receipt.get("schema") == 53:
        require(descriptor["schema"] == receipt.get("schema") == 53,
                "continuation-fifty-third-receipt-kind")
    elif descriptor["schema"] == 52 or receipt.get("schema") == 52:
        require(descriptor["schema"] == receipt.get("schema") == 52,
                "continuation-fifty-second-receipt-kind")
    elif descriptor["schema"] == 51 or receipt.get("schema") == 51:
        require(descriptor["schema"] == receipt.get("schema") == 51,
                "continuation-fifty-first-receipt-kind")
    elif descriptor["schema"] == 50 or receipt.get("schema") == 50:
        require(descriptor["schema"] == receipt.get("schema") == 50,
                "continuation-fiftieth-receipt-kind")
    elif descriptor["schema"] == 49 or receipt.get("schema") == 49:
        require(descriptor["schema"] == 49 and receipt.get("schema") == 48,
                "continuation-forty-ninth-base-qualification-kind")
        _failed_delivery_receipt(descriptor)
    elif descriptor["schema"] == 48 or receipt.get("schema") == 48:
        require(descriptor["schema"] == receipt.get("schema") == 48,
                "continuation-forty-eighth-receipt-kind")
    elif descriptor["schema"] == 47:
        require(receipt.get("schema") == 46, "continuation-forty-seventh-base-qualification-kind")
        _failed_delivery_receipt(descriptor)
    elif receipt.get("schema") == 47:
        raise Denied("continuation-forty-seventh-base-qualification-kind")
    elif descriptor["schema"] == 46 or receipt.get("schema") == 46:
        require(descriptor["schema"] == receipt.get("schema") == 46, "continuation-forty-sixth-receipt-kind")
    elif descriptor["schema"] == 45 or receipt.get("schema") == 45:
        require(descriptor["schema"] == receipt.get("schema") == 45, "continuation-forty-fifth-receipt-kind")
    elif descriptor["schema"] == 44 or receipt.get("schema") == 44:
        require(descriptor["schema"] == receipt.get("schema") == 44, "continuation-forty-fourth-receipt-kind")
    elif descriptor["schema"] == 43 or receipt.get("schema") == 43:
        require(descriptor["schema"] == receipt.get("schema") == 43, "continuation-forty-third-receipt-kind")
    elif descriptor["schema"] == 42 or receipt.get("schema") == 42:
        require(descriptor["schema"] == receipt.get("schema") == 42, "continuation-forty-second-receipt-kind")
    elif descriptor["schema"] == 41 or receipt.get("schema") == 41:
        require(descriptor["schema"] == receipt.get("schema") == 41, "continuation-forty-first-receipt-kind")
    elif descriptor["schema"] == 40 or receipt.get("schema") == 40:
        require(descriptor["schema"] == receipt.get("schema") == 40, "continuation-fortieth-receipt-kind")
    elif descriptor["schema"] == 39 or receipt.get("schema") == 39:
        require(descriptor["schema"] == receipt.get("schema") == 39, "continuation-thirty-ninth-receipt-kind")
    elif descriptor["schema"] == 38 or receipt.get("schema") == 38:
        require(descriptor["schema"] == receipt.get("schema") == 38, "continuation-thirty-eighth-receipt-kind")
    elif descriptor["schema"] == 37 or receipt.get("schema") == 37:
        require(descriptor["schema"] == receipt.get("schema") == 37, "continuation-thirty-seventh-receipt-kind")
    elif descriptor["schema"] == 36 or receipt.get("schema") == 36:
        require(descriptor["schema"] == receipt.get("schema") == 36, "continuation-thirty-sixth-receipt-kind")
    elif descriptor["schema"] == 35 or receipt.get("schema") == 35:
        require(descriptor["schema"] == receipt.get("schema") == 35, "continuation-thirty-fifth-receipt-kind")
    elif descriptor["schema"] == 34 or receipt.get("schema") == 34:
        require(descriptor["schema"] == receipt.get("schema") == 34, "continuation-thirty-fourth-receipt-kind")
    elif descriptor["schema"] == 33 or receipt.get("schema") == 33:
        require(descriptor["schema"] == receipt.get("schema") == 33, "continuation-thirty-third-receipt-kind")
    elif descriptor["schema"] == 32 or receipt.get("schema") == 32:
        require(descriptor["schema"] == receipt.get("schema") == 32, "continuation-thirty-second-receipt-kind")
    elif descriptor["schema"] == 31 or receipt.get("schema") == 31:
        require(descriptor["schema"] == receipt.get("schema") == 31, "continuation-thirty-first-receipt-kind")
    elif descriptor["schema"] == 30 or receipt.get("schema") == 30:
        require(descriptor["schema"] == receipt.get("schema") == 30, "continuation-thirtieth-receipt-kind")
    elif descriptor["schema"] == 29 or receipt.get("schema") == 29:
        require(descriptor["schema"] == receipt.get("schema") == 29, "continuation-twenty-ninth-receipt-kind")
    elif descriptor["schema"] == 28 or receipt.get("schema") == 28:
        require(descriptor["schema"] == receipt.get("schema") == 28, "continuation-twenty-eighth-receipt-kind")
    elif descriptor["schema"] == 27 or receipt.get("schema") == 27:
        require(descriptor["schema"] == receipt.get("schema") == 27, "continuation-twenty-seventh-receipt-kind")
    elif descriptor["schema"] == 26 or receipt.get("schema") == 26:
        require(descriptor["schema"] == receipt.get("schema") == 26, "continuation-twenty-sixth-receipt-kind")
    elif descriptor["schema"] == 25 or receipt.get("schema") == 25:
        require(descriptor["schema"] == receipt.get("schema") == 25, "continuation-twenty-fifth-receipt-kind")
    elif descriptor["schema"] == 24 or receipt.get("schema") == 24:
        require(descriptor["schema"] == receipt.get("schema") == 24, "continuation-twenty-fourth-receipt-kind")
    elif descriptor["schema"] == 23 or receipt.get("schema") == 23:
        require(descriptor["schema"] == receipt.get("schema") == 23, "continuation-twenty-third-receipt-kind")
    elif descriptor["schema"] == 22 or receipt.get("schema") == 22:
        require(descriptor["schema"] == receipt.get("schema") == 22, "continuation-twenty-second-receipt-kind")
    elif descriptor["schema"] == 21 or receipt.get("schema") == 21:
        require(descriptor["schema"] == receipt.get("schema") == 21, "continuation-twenty-first-receipt-kind")
    elif descriptor["schema"] == 20 or receipt.get("schema") == 20:
        require(descriptor["schema"] == receipt.get("schema") == 20, "continuation-twentieth-receipt-kind")
    elif descriptor["schema"] == 19 or receipt.get("schema") == 19:
        require(descriptor["schema"] == receipt.get("schema") == 19, "continuation-nineteenth-receipt-kind")
    elif descriptor["schema"] == 18 or receipt.get("schema") == 18:
        require(descriptor["schema"] == receipt.get("schema") == 18, "continuation-eighteenth-receipt-kind")
    elif descriptor["schema"] == 17 or receipt.get("schema") == 17:
        require(descriptor["schema"] == receipt.get("schema") == 17, "continuation-seventeenth-receipt-kind")
    elif descriptor["schema"] == 16 or receipt.get("schema") == 16:
        require(descriptor["schema"] == receipt.get("schema") == 16, "continuation-sixteenth-receipt-kind")
    elif descriptor["schema"] == 15 or receipt.get("schema") == 15:
        require(descriptor["schema"] == receipt.get("schema") == 15, "continuation-fifteenth-receipt-kind")
    elif descriptor["schema"] == 14 or receipt.get("schema") == 14:
        require(descriptor["schema"] == receipt.get("schema") == 14, "continuation-fourteenth-receipt-kind")
    elif descriptor["schema"] == 13 or receipt.get("schema") == 13:
        require(descriptor["schema"] == receipt.get("schema") == 13, "continuation-thirteenth-receipt-kind")
    elif descriptor["schema"] == 12 or receipt.get("schema") == 12:
        require(descriptor["schema"] == receipt.get("schema") == 12, "continuation-twelfth-receipt-kind")
    elif descriptor["schema"] == 11 or receipt.get("schema") == 11:
        require(descriptor["schema"] == receipt.get("schema") == 11, "continuation-eleventh-receipt-kind")
    elif descriptor["schema"] == 10 or receipt.get("schema") == 10:
        require(descriptor["schema"] == receipt.get("schema") == 10, "continuation-tenth-receipt-kind")
    counts = operating_cells.validate_continuation_qualification(receipt)
    return descriptor, receipt, counts, stamp


def _c60_prelease_followup(descriptor):
    return descriptor["schema"] == 57 and "failed_delivery" in descriptor


def _c60_before_intake_receipt(descriptor):
    reference = descriptor["pre_intake"]
    proof, raw, stamp = installation._file(reference["path"], MAX_POLICY, private=True, keep=True)
    require(proof.sha256 == reference["sha256"], "continuation-c60-before-intake-drift")
    value = identity.decode_json(raw)
    require(raw == ledger.canonical(value), "continuation-c60-before-intake-canonical")
    return operating_cells.validate_c60_before_intake(value), stamp


def _c60_operating_skipped_receipt(descriptor):
    reference = descriptor["operating_skipped"]
    proof, raw, stamp = installation._file(reference["path"], MAX_POLICY, private=True, keep=True)
    require(proof.sha256 == reference["sha256"], "continuation-c60-operating-skipped-drift")
    value = identity.decode_json(raw)
    require(raw == ledger.canonical(value), "continuation-c60-operating-skipped-canonical")
    return operating_cells.validate_c60_operating_skipped(value), stamp


def _c60_operating_prelease_receipt(descriptor):
    reference = descriptor["operating_prelease"]
    proof, raw, stamp = installation._file(reference["path"], MAX_POLICY, private=True, keep=True)
    require(proof.sha256 == reference["sha256"], "continuation-c60-operating-prelease-drift")
    value = identity.decode_json(raw)
    require(raw == ledger.canonical(value), "continuation-c60-operating-prelease-canonical")
    return operating_cells.validate_c60_operating_prelease(value), stamp


def _c60_unsealed_intake_receipt(descriptor, field="unsealed_intake"):
    require(field in {"unsealed_intake", "acceptance_unsealed_intake", "operating_unsealed_intake", "operating_preseal"},
            "continuation-c60-unsealed-kind")
    reference = descriptor[field]
    proof, raw, stamp = installation._file(reference["path"], MAX_POLICY, private=True, keep=True)
    require(proof.sha256 == reference["sha256"], "continuation-c60-unsealed-drift")
    value = identity.decode_json(raw)
    require(raw == ledger.canonical(value), "continuation-c60-unsealed-canonical")
    validators = {
        "unsealed_intake": operating_cells.validate_c60_unsealed_intake,
        "acceptance_unsealed_intake": operating_cells.validate_c60_acceptance_unsealed_intake,
        "operating_unsealed_intake": operating_cells.validate_c60_operating_unsealed_intake,
        "operating_preseal": operating_cells.validate_c60_operating_preseal,
    }
    validate = validators[field]
    return validate(value), stamp


def _c60_acceptance_sealed_intake_receipt(descriptor):
    reference = descriptor["acceptance_sealed_intake"]
    proof, raw, stamp = installation._file(reference["path"], MAX_POLICY, private=True, keep=True)
    require(proof.sha256 == reference["sha256"], "continuation-c60-acceptance-sealed-drift")
    value = identity.decode_json(raw)
    require(raw == ledger.canonical(value), "continuation-c60-acceptance-sealed-canonical")
    return operating_cells.validate_c60_acceptance_sealed_intake(value), stamp


def _c60_closed_vm_receipt(descriptor, field="closed_vm"):
    reference = descriptor[field]
    proof, raw, stamp = installation._file(reference["path"], MAX_POLICY, private=True, keep=True)
    require(proof.sha256 == reference["sha256"], "continuation-c60-closed-vm-drift")
    value = identity.decode_json(raw)
    require(raw == ledger.canonical(value), "continuation-c60-closed-vm-canonical")
    if field == "successful_heavy":
        return operating_cells.validate_c60_successful_heavy(value), stamp
    if field == "successful_acceptance":
        return operating_cells.validate_c60_successful_acceptance(value), stamp
    if field == "closed_acceptance_observer":
        return operating_cells.validate_c60_acceptance_final_observer(value), stamp
    if field == "closed_acceptance_pre_engine":
        return operating_cells.validate_c60_closed_acceptance_pre_engine(value), stamp
    if field == "closed_broker_timeout":
        return operating_cells.validate_c60_broker_timeout(value), stamp
    if field == "closed_broker_and_expiry":
        return operating_cells.validate_c60_broker_and_expiry(value), stamp
    if field == "closed_operating_result":
        return operating_cells.validate_c60_operating_result(value), stamp
    if field == "closed_operating_stop":
        return operating_cells.validate_c60_operating_stop(value), stamp
    if field == "closed_operating_observer":
        return operating_cells.validate_c60_operating_observer(value), stamp
    if field == "closed_operating_failure":
        return operating_cells.validate_c60_operating_closed_failure(value), stamp
    return operating_cells.validate_c60_closed_vm(
        value, renewed=field == "closed_renewal", after_unsealed=field == "closed_heartbeat",
        after_heavy_success=field == "closed_acceptance",
        after_closed_acceptance=field == "closed_acceptance_renewal",
        after_capture_delivery=field == "closed_acceptance_capture",
        after_upload_delivery=field == "closed_acceptance_upload"), stamp


def _failed_delivery_receipt(descriptor):
    schema = descriptor["schema"]
    require(schema in {47, 49, 55} or _c60_prelease_followup(descriptor),
            "continuation-failed-delivery-descriptor")
    reasons = {47: "continuation-forty-seventh",
               49: "continuation-forty-ninth",
               55: "continuation-fifty-fifth",
               57: "continuation-c60-terminal"}
    reason = reasons[schema]
    ref = descriptor["failed_delivery"]
    proof, raw, stamp = installation._file(ref["path"], MAX_POLICY, private=True, keep=True)
    require(proof.sha256 == ref["sha256"], reason + "-delivery-drift")
    value = identity.decode_json(raw)
    require(raw == ledger.canonical(value), reason + "-delivery-canonical")
    validators = {47: operating_cells.validate_forty_seventh_failed_delivery,
                  49: operating_cells.validate_forty_ninth_failed_delivery,
                  55: operating_cells.validate_fifty_fifth_failed_delivery,
                  57: operating_cells.validate_c60_prelease_delivery}
    validators[schema](value)
    return value, proof, stamp


def _forty_seventh_retired_catalogues(failed, receipt):
    """Extend C46 history by only the two exact, authenticated C47 entries."""
    operating_cells.validate_forty_seventh_failed_delivery(failed)
    engine._keys(receipt["catalogues"], {"native_intake_catalogue", "native_run_configuration_catalogue"})
    rows = {kind: dict(receipt["catalogues"][kind]) for kind in receipt["catalogues"]}
    for kind, entry_kind in (("native_intake_catalogue", "intake"),
                             ("native_run_configuration_catalogue", "configuration")):
        entry = failed["origin"]["entries"][entry_kind]
        require(entry["name"] not in rows[kind], "continuation-forty-seventh-entry-replay")
        rows[kind][entry["name"]] = entry["inventory_sha256"]
    return rows


def _forty_ninth_retired_catalogues(failed, receipt):
    """Extend exact Schema-48 history by only the closed C49 entries."""
    operating_cells.validate_forty_ninth_failed_delivery(failed)
    engine._keys(receipt["catalogues"], {"native_intake_catalogue", "native_run_configuration_catalogue"})
    rows = {kind: dict(receipt["catalogues"][kind]) for kind in receipt["catalogues"]}
    for kind, entry_kind in (("native_intake_catalogue", "intake"),
                             ("native_run_configuration_catalogue", "configuration")):
        entry = failed["origin"]["entries"][entry_kind]
        require(entry["name"] not in rows[kind], "continuation-forty-ninth-entry-replay")
        rows[kind][entry["name"]] = entry["inventory_sha256"]
    return rows


def _fifty_fifth_retired_catalogues(failed, receipt):
    """Extend exact Schema-54 history by only the closed C55 entries."""
    operating_cells.validate_fifty_fifth_failed_delivery(failed)
    engine._keys(receipt["retirement"]["catalogues"],
                 {"native_intake_catalogue", "native_run_configuration_catalogue"})
    rows = {kind: dict(receipt["retirement"]["catalogues"][kind])
            for kind in receipt["retirement"]["catalogues"]}
    for kind, entry_kind in (("native_intake_catalogue", "intake"),
                             ("native_run_configuration_catalogue", "configuration")):
        entry = failed["origin"]["entries"][entry_kind]
        require(entry["name"] not in rows[kind],
                "continuation-fifty-fifth-entry-replay")
        rows[kind][entry["name"]] = entry["inventory_sha256"]
    return rows


def _fifty_seventh_retired_catalogues(descriptor, receipt):
    """Preserve the two sealed C59 catalogue entries for the exact C60 successor."""
    catalogues = receipt["catalogues"]
    successor = descriptor.get("successor", {})
    followup = _c60_prelease_followup(descriptor)
    if not followup and (successor.get("run_id"), successor.get("source_sha"), successor.get("reusable_sha")) != (
        operating_cells.C60_PRELEASE_RUN, operating_cells.C60_PRELEASE_MAIN,
        operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
    ):
        return catalogues

    # These are complete inventory digests from the held C59 origin. The
    # continuation catalogue reader rechecks each entry against these bytes.
    c59 = {
        "native_intake_catalogue": (
            "04fbfed45efcd7608c1655acc1e3c5afa432be30ad2945046c14eb7b5a190429",
            "37af950f3787c11db13ffa2b0aeab82b1d62b1c3a946125a1dd0269decdb18e2",
        ),
        "native_run_configuration_catalogue": (
            "bbf8b5a00c4da95e83de9f621a1326329e5767f3330ccacc5ed34e44e37bc437",
            "f7bedad7173ae9aac407277f16ea76b3624ac7eb618ceeb80598ff9cd2967969",
        ),
    }
    extended = {}
    for kind, (name, digest) in c59.items():
        require(name not in catalogues[kind], "continuation-fifty-seventh-c59-entry-replay")
        extended[kind] = catalogues[kind] | {name: digest}
    if followup:
        failed, _, _ = _failed_delivery_receipt(descriptor)
        retirement = failed["retirement"]
        for kind, entry in (("native_intake_catalogue", retirement["entries"]["intake"]),
                            ("native_run_configuration_catalogue", retirement["entries"]["configuration"])):
            require(entry["name"] not in extended[kind], "continuation-c60-terminal-entry-replay")
            extended[kind][entry["name"]] = entry["inventory_sha256"]
        require(extended == retirement["catalogues"], "continuation-c60-terminal-catalogues")
    for field in ("closed_vm", "closed_renewal", "unsealed_intake", "closed_heartbeat", "successful_heavy",
                  "closed_acceptance", "closed_acceptance_renewal", "closed_acceptance_pre_engine",
                  "closed_acceptance_capture", "acceptance_unsealed_intake", "closed_acceptance_upload"):
        if field not in descriptor:
            continue
        if field in {"unsealed_intake", "acceptance_unsealed_intake"}:
            unsealed, _ = _c60_unsealed_intake_receipt(descriptor, field)
            entry = unsealed["intake_prefix"]
            intake = extended["native_intake_catalogue"]
            require(entry["name"] not in intake, "continuation-c60-unsealed-entry-replay")
            intake[entry["name"]] = entry["inventory_sha256"]
            continue
        closed, _ = _c60_closed_vm_receipt(descriptor, field)
        for kind, role in (("native_intake_catalogue", "intake"), ("native_run_configuration_catalogue", "configuration")):
            entry = closed["retirement"]["entries"][role]
            require(entry["name"] not in extended[kind], "continuation-c60-closed-vm-entry-replay")
            extended[kind][entry["name"]] = entry["inventory_sha256"]
        require(extended == closed["catalogues"], "continuation-c60-closed-vm-catalogues")
    if "acceptance_sealed_intake" in descriptor:
        sealed, _ = _c60_acceptance_sealed_intake_receipt(descriptor)
        entry = sealed["sealed_intake"]
        intake = extended["native_intake_catalogue"]
        require(entry["name"] not in intake, "continuation-c60-acceptance-sealed-entry-replay")
        intake[entry["name"]] = entry["inventory_sha256"]
        require(extended == sealed["catalogues"], "continuation-c60-acceptance-sealed-catalogues")
    for field in ("closed_acceptance_observer", "successful_acceptance"):
        if field not in descriptor:
            continue
        closed, _ = _c60_closed_vm_receipt(descriptor, field)
        for kind, role in (("native_intake_catalogue", "intake"), ("native_run_configuration_catalogue", "configuration")):
            entry = closed["retirement"]["entries"][role]
            require(entry["name"] not in extended[kind], "continuation-c60-closed-vm-entry-replay")
            extended[kind][entry["name"]] = entry["inventory_sha256"]
        require(extended == closed["catalogues"], "continuation-c60-closed-vm-catalogues")
    if "operating_prelease" in descriptor:
        prelease, _ = _c60_operating_prelease_receipt(descriptor)
        for kind, role in (("native_intake_catalogue", "intake"), ("native_run_configuration_catalogue", "configuration")):
            entry = prelease["entries"][role]
            require(entry["name"] not in extended[kind], "continuation-c60-operating-prelease-entry-replay")
            extended[kind][entry["name"]] = entry["inventory_sha256"]
        require(extended == prelease["catalogues"], "continuation-c60-operating-prelease-catalogues")
    if "operating_unsealed_intake" in descriptor:
        unsealed, _ = _c60_unsealed_intake_receipt(descriptor, "operating_unsealed_intake")
        entry = unsealed["intake_prefix"]
        intake = extended["native_intake_catalogue"]
        require(entry["name"] not in intake, "continuation-c60-operating-unsealed-entry-replay")
        intake[entry["name"]] = entry["inventory_sha256"]
    def extend_closed_catalogues(field):
        closed, _ = _c60_closed_vm_receipt(descriptor, field)
        for kind, role in (("native_intake_catalogue", "intake"), ("native_run_configuration_catalogue", "configuration")):
            entry = closed["retirement"]["entries"][role]
            require(entry["name"] not in extended[kind], "continuation-c60-operating-closed-entry-replay")
            extended[kind][entry["name"]] = entry["inventory_sha256"]
        require(extended == closed["catalogues"], "continuation-c60-operating-closed-catalogues")

    for field in ("closed_operating_failure", "closed_operating_observer"):
        if field not in descriptor:
            continue
        extend_closed_catalogues(field)
    if "operating_preseal" in descriptor:
        failed, _ = _c60_unsealed_intake_receipt(descriptor, "operating_preseal")
        entry = failed["intake_prefix"]
        intake = extended["native_intake_catalogue"]
        require(entry["name"] not in intake, "continuation-c60-operating-preseal-replay")
        intake[entry["name"]] = entry["inventory_sha256"]
    if "closed_operating_stop" in descriptor:
        extend_closed_catalogues("closed_operating_stop")
    if "closed_operating_result" in descriptor:
        extend_closed_catalogues("closed_operating_result")
    if "closed_broker_timeout" in descriptor:
        extend_closed_catalogues("closed_broker_timeout")
    if "closed_broker_and_expiry" in descriptor:
        closed, _ = _c60_closed_vm_receipt(descriptor, "closed_broker_and_expiry")
        origin = closed["origin"]
        broker, expiry = (origin["entries"][case] for case in ("broker-cancel", "expiry-controller-loss"))
        require(broker["intake"] == expiry["intake"], "continuation-c60-broker-and-expiry-shared-intake")
        for kind, entry in (("native_intake_catalogue", broker["intake"]),
                            ("native_run_configuration_catalogue", broker["configuration"]),
                            ("native_run_configuration_catalogue", expiry["configuration"])):
            require(entry["name"] not in extended[kind], "continuation-c60-broker-and-expiry-entry-replay")
            extended[kind][entry["name"]] = entry["inventory_sha256"]
        require(extended == origin["catalogues"], "continuation-c60-broker-and-expiry-catalogues")
    return extended


def _continuation_fifth_native(get):
    run = get("/actions/runs/" + str(operating_cells.FIFTH_RUN))
    path = "/actions/runs/" + str(operating_cells.FIFTH_RUN) + "/attempts/1/jobs?per_page=100&page=1"
    inventory = get(path)
    checks = [get("/check-runs/" + str(identifier)) for identifier in operating_cells.FIFTH_CHECKS]
    result = operating_cells.fifth_native_projection(run, inventory, checks)
    require(get(path) == inventory, "continuation-fifth-native-inventory-drift")
    return result


def _fifth_retired_entry(directory):
    # The two fixed Root-owned catalogue domains contain public intake/config
    # bytes, never ephemeral TLS contexts, signer keys or the separate Ledger.
    # Existing inventory protects every original inode/file; output is only its
    # aggregate digest. Unknown roots or supplied paths are never accepted.
    require(directory.parent in {Path(ROOT), Path(run_intake.ROOT)}, "continuation-fifth-catalogue-domain")
    require(not os.path.lexists(directory / "publish-intent.json")
            and not os.path.lexists(directory / "published.json"), "continuation-fifth-unexpected-publication")
    inventory = sealing._inventory(directory)
    seal = directory / "sealed-inventory.json"
    if os.path.lexists(seal):
        proof, _, stamp = installation._file(str(seal), MAX_POLICY, private=True, keep=False)
        inventory["sealed-inventory.json"] = {"sha256": proof.sha256, "stamp": list(stamp)}
    return ledger.digest(inventory)


def _read_retired_configuration(directory, fd, receipt, sha, stamp):
    configuration, actual = _read_complete(directory)
    require(actual == receipt and configuration.manifest_sha256 == sha
            and list(run_intake._directory_identity(fd)) == receipt["directory_identity"]
            and stamp[6] <= MAX_POLICY, "continuation-complete-configuration-receipt")
    # The full configuration read just hashed every payload file against this
    # inventory. Attach the independently read seal to derive the same digest
    # as the enclosing catalogue reader, which still reopens and hashes it.
    digest = ledger.digest({**receipt["inventory"],
        "sealed-inventory.json": {"sha256": sha, "stamp": list(stamp)}})
    return configuration, digest


def _fifth_closed_projection(successor_ledger_path, original_configuration):
    """Fresh original product readbacks; a JSON closed flag alone is no proof."""
    original = engine._keys(original_configuration, {"directory", "manifest_sha256"})
    directory = Path(original["directory"])
    require(directory.parent == Path(ROOT) and re.fullmatch("[0-9a-f]{64}", directory.name),
            "continuation-fifth-original-configuration-domain")
    configuration, _ = _read_complete(directory)
    require(configuration.manifest_sha256 == original["manifest_sha256"], "continuation-fifth-original-manifest")
    origin = read_configuration_origin(configuration)
    require(origin["source_sha"] == operating_cells.FIFTH_MAIN and origin["run_id"] == operating_cells.FIFTH_RUN
            and origin["run_attempt"] == 1 and origin["job_id"] == operating_cells.FIFTH_JOB
            and origin["check_run_id"] == operating_cells.FIFTH_CHECK, "continuation-fifth-original-configuration")
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selected = registry.select(origin["selector"])
    require(selected.ledger_path != successor_ledger_path, "continuation-fifth-separate-store-required")
    if os.path.lexists(successor_ledger_path):
        old_fd = installation._open_directory(selected.ledger_path)
        try:
            new_fd = installation._open_directory(successor_ledger_path)
            try:
                old, new = os.fstat(old_fd), os.fstat(new_fd)
                require((old.st_dev, old.st_ino) != (new.st_dev, new.st_ino),
                        "continuation-fifth-aliased-original-store")
            finally:
                os.close(new_fd)
        finally:
            os.close(old_fd)
    with ledger.Ledger(selected.ledger_path, clock=time.time) as store:
        require(store.lease_ids() == (operating_cells.FIFTH_LEASE,), "continuation-fifth-original-store-scope")
        record = store.read(operating_cells.FIFTH_LEASE)
        require(record["state"] == "closed"
                and record["cell_sha256"] == operating_cells.FIFTH_CELL
                and record["policy_sha256"] == operating_cells.FIFTH_POLICY
                and record["identity"]["caller_sha"] == operating_cells.FIFTH_MAIN
                and record["identity"]["run_id"] == operating_cells.FIFTH_RUN
                and record["identity"]["job_id"] == operating_cells.FIFTH_JOB
                and record["identity"]["check_run_id"] == operating_cells.FIFTH_CHECK
                and record["identity"]["runner_id"] == operating_cells.FIFTH_RUNNER and record["worker"]["uid"] == operating_cells.FIFTH_UID
                and record["identity"]["reusable_sha"] == operating_cells.FOUR_HISTORY_REUSABLE
                and operating_cells.FIFTH_RETAIN_UNTIL <= record["closed_at"] <= int(time.time()),
                "continuation-fifth-original-not-verified-closed")
        ledger.Ledger._cleanup_complete(list(record["effects"].values()))
        owner = cell_contract.partial_preparation_owner(registry, origin["selector"], store,
                                                       operating_cells.FIFTH_LEASE)
        require(set(owner.creators) == {"network-create", "project-create", "profile-configure", "context-create",
                                       "certificate-create", "engine-prepare"}, "continuation-fifth-exact-six-creators")
        absent = _closed_preparation_absence(configuration, owner, store)
        require(store.read_policy(record["policy_sha256"])["retention_seconds"] == 14400
                and store.read(owner.lease_id) == record, "continuation-fifth-retirement-drift")
        return {"record_sha256": ledger.digest(record), "closed_at": record["closed_at"],
                "native_absence_sha256": ledger.digest(absent)}


def _closed_preparation_absence(configuration, owner, store):
    from . import incus_admin, incus_mutation, cleanup_storage

    value = owner.incus
    fingerprint = owner.creator_targets["certificate-create"].removeprefix("certificate:")
    # The original platform socket is a sealed source property, not any
    # successor/caller endpoint. No current authorization is renewed here.
    config, _, _ = preparation._config(configuration.preparation_config_path,
                                        configuration.preparation_config_sha256)
    client = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path,
        value["project"], value["network"], "default", value["pool"], (fingerprint,)))
    cleanup = incus_mutation.RootPartialPreparationCleanup(client, owner, store)
    snapshot = cleanup.certificate_inventory()
    require(not snapshot.fingerprints and cleanup.certificates_absent(),
            "continuation-fifth-native-certificate-returned")
    absent = {kind: cleanup.readback(kind) for kind in ("project", "bridge")}
    require(all(row["state"] == "absent_observed" for row in absent.values()),
            "continuation-fifth-native-resource-returned")
    # Later independent successor credentials are legitimate. Authenticate
    # the complete original scope, but seal only its continuing absence,
    # not the changing inventory of unrelated/current successor scopes.
    absent["certificate"] = {"state": "absent_observed", "scope_sha256": snapshot.scope_sha256,
                             "original_fingerprint": snapshot.original_fingerprint}
    descriptor = identity.decode_json(owner.engine_descriptor_bytes)
    cleanup_storage._absent((descriptor["engine"]["storage_root"], descriptor["engine"]["runroot"],
        descriptor["output_path"], descriptor["context_path"], owner.engine_descriptor_path))
    return absent


def _fifth_catalogue_snapshot(directory, *, intake):
    root = installation._open_directory(directory)
    try:
        names = run_intake._entries(root)
        require(0 < len(names) <= 256 and all(re.fullmatch("[0-9a-f]{64}", name) for name in names),
                "continuation-fifth-retired-catalogue")
        rows = {}
        for name in names:
            child = os.open(name, installation.DIR_FLAGS, dir_fd=root)
            try:
                value = run_intake._read_at(child, "intent.json")[0]
                if intake:
                    source = value["binding"]["source"]
                    controller = value["binding"]["controller"]
                    who = value["original_job"]
                    require(source["repository"] == SOURCE and source["commit_sha"] == operating_cells.FIFTH_MAIN
                            and controller["repository"] == VALIDATION
                            and controller["commit_sha"] == operating_cells.FOUR_HISTORY_REUSABLE,
                            "continuation-fifth-retired-source")
                else:
                    configuration, _ = _read_complete(Path(directory) / name)
                    who = read_configuration_origin(configuration)
                    require(who["source_sha"] == operating_cells.FIFTH_MAIN
                            and who["reusable_sha"] == operating_cells.FOUR_HISTORY_REUSABLE,
                            "continuation-fifth-retired-configuration")
                require(who["run_id"] == operating_cells.FIFTH_RUN and who["job_id"] == operating_cells.FIFTH_JOB
                        and who["check_run_id"] == operating_cells.FIFTH_JOB, "continuation-fifth-retired-invocation")
                rows[name] = _fifth_retired_entry(Path(directory) / name)
            finally:
                os.close(child)
        require(run_intake._entries(root) == names, "continuation-fifth-retired-catalogue-drift")
        return rows
    finally:
        os.close(root)


def collect_partial_preparation_retirement(successor_ledger_path, original_configuration):
    """Root-only actual closed resource/catalogue readback, never a write or retry."""
    _root()
    engine._path(successor_ledger_path)
    before = _fifth_closed_projection(successor_ledger_path, original_configuration)
    catalogues = {"native_intake_catalogue": _fifth_catalogue_snapshot(run_intake.ROOT, intake=True),
        "native_run_configuration_catalogue": _fifth_catalogue_snapshot(ROOT, intake=False)}
    require(_fifth_closed_projection(successor_ledger_path, original_configuration) == before, "continuation-fifth-closed-drift")
    value = {"schema": 1, "kind": "original-fifth-partial-preparation-verified-closed",
             "lease_id": operating_cells.FIFTH_LEASE, "retain_until": operating_cells.FIFTH_RETAIN_UNTIL,
             **before, "catalogues": catalogues, "original_configuration": original_configuration}
    operating_cells._validate_partial_retirement(value)
    return value


def _revalidate_fifth_retirement(retirement, successor_ledger_path):
    operating_cells._validate_partial_retirement(retirement)
    current = _fifth_closed_projection(successor_ledger_path, retirement["original_configuration"])
    require(current == {key: retirement[key] for key in ("record_sha256", "closed_at", "native_absence_sha256")},
            "continuation-fifth-retirement-drift")
    # The complete parent catalogue reader separately proves all retired entries
    # unchanged and classifies every additional entry as this exact successor.
    # Recollecting the producer's original-only catalogue here would reject the
    # first legitimate new configuration and break its own later revalidation.


def _continuation_sixth_native(get):
    run = get("/actions/runs/" + str(operating_cells.SIXTH_RUN))
    path = "/actions/runs/" + str(operating_cells.SIXTH_RUN) + "/attempts/1/jobs?per_page=100&page=1"
    inventory = get(path)
    checks = [get("/check-runs/" + str(identifier)) for identifier in operating_cells.SIXTH_CHECKS]
    result = operating_cells.sixth_native_projection(run, inventory, checks)
    require(get(path) == inventory, "continuation-sixth-native-inventory-drift")
    return result


def _sixth_closed_projection(successor_ledger_path, original_configuration):
    """Fresh original product readbacks; a JSON closed flag alone is no proof."""
    from . import incus_admin, incus_mutation, cleanup_storage
    original = engine._keys(original_configuration, {"directory", "manifest_sha256"})
    directory = Path(original["directory"])
    require(directory.parent == Path(ROOT) and re.fullmatch("[0-9a-f]{64}", directory.name),
            "continuation-sixth-original-configuration-domain")
    configuration, _ = _read_complete(directory)
    require(configuration.manifest_sha256 == original["manifest_sha256"], "continuation-sixth-original-manifest")
    origin = read_configuration_origin(configuration)
    require(origin["source_sha"] == operating_cells.SIXTH_MAIN and origin["run_id"] == operating_cells.SIXTH_RUN
            and origin["run_attempt"] == 1 and origin["job_id"] == operating_cells.SIXTH_JOB
            and origin["check_run_id"] == operating_cells.SIXTH_CHECK, "continuation-sixth-original-configuration")
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selected = registry.select(origin["selector"])
    require(selected.ledger_path != successor_ledger_path, "continuation-sixth-separate-store-required")
    if os.path.lexists(successor_ledger_path):
        old_fd = installation._open_directory(selected.ledger_path)
        try:
            new_fd = installation._open_directory(successor_ledger_path)
            try:
                old, new = os.fstat(old_fd), os.fstat(new_fd)
                require((old.st_dev, old.st_ino) != (new.st_dev, new.st_ino),
                        "continuation-sixth-aliased-original-store")
            finally:
                os.close(new_fd)
        finally:
            os.close(old_fd)
    with ledger.Ledger(selected.ledger_path, clock=time.time) as store:
        require(store.lease_ids() == (operating_cells.SIXTH_LEASE,), "continuation-sixth-original-store-scope")
        record = store.read(operating_cells.SIXTH_LEASE)
        require(record["state"] == "closed"
                and record["cell_sha256"] == operating_cells.SIXTH_CELL
                and record["policy_sha256"] == operating_cells.SIXTH_POLICY
                and record["identity"]["caller_sha"] == operating_cells.SIXTH_MAIN
                and record["identity"]["run_id"] == operating_cells.SIXTH_RUN
                and record["identity"]["job_id"] == operating_cells.SIXTH_JOB
                and record["identity"]["check_run_id"] == operating_cells.SIXTH_CHECK
                and record["identity"]["runner_id"] == operating_cells.SIXTH_RUNNER and record["worker"]["uid"] == operating_cells.SIXTH_UID
                and record["identity"]["reusable_sha"] == operating_cells.SIXTH_REUSABLE
                and operating_cells.SIXTH_RETAIN_UNTIL <= record["closed_at"] <= int(time.time()),
                "continuation-sixth-original-not-verified-closed")
        store.require_cleanup_complete(operating_cells.SIXTH_LEASE)
        custody = record.get("partial_preparation_custody", {})
        require(custody.get("terminal_at") == operating_cells.SIXTH_TERMINAL
                and custody.get("retain_until") == operating_cells.SIXTH_RETAIN_UNTIL
                and record.get("native_terminal", {}).get("completed_at") == operating_cells.SIXTH_TERMINAL,
                "continuation-sixth-original-custody")
        owner = cell_contract.partial_preparation_owner(registry, origin["selector"], store,
                                                       operating_cells.SIXTH_LEASE)
        require(set(owner.creators) == {"network-create", "project-create", "profile-configure", "context-create",
                                       "certificate-create", "engine-prepare", "context-publish"}, "continuation-sixth-exact-seven-creators")
        value = owner.incus
        fingerprint = owner.creator_targets["certificate-create"].removeprefix("certificate:")
        # The original platform socket is a sealed source property, not any
        # successor/caller endpoint. No current authorization is renewed here.
        config, _, _ = preparation._config(configuration.preparation_config_path,
                                            configuration.preparation_config_sha256)
        client = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path,
            value["project"], value["network"], "default", value["pool"], (fingerprint,)))
        cleanup = incus_mutation.RootPartialPreparationCleanup(client, owner, store)
        snapshot = cleanup.certificate_inventory()
        require(not snapshot.fingerprints and cleanup.certificates_absent(),
                "continuation-sixth-native-certificate-returned")
        absent = {kind: cleanup.readback(kind) for kind in ("project", "bridge")}
        require(all(row["state"] == "absent_observed" for row in absent.values()),
                "continuation-sixth-native-resource-returned")
        # Later independent successor credentials are legitimate. Authenticate
        # the complete original scope, but seal only its continuing absence,
        # not the changing inventory of unrelated/current successor scopes.
        absent["certificate"] = {"state": "absent_observed", "scope_sha256": snapshot.scope_sha256,
                                 "original_fingerprint": snapshot.original_fingerprint}
        descriptor = identity.decode_json(owner.engine_descriptor_bytes)
        cleanup_storage._absent((descriptor["engine"]["storage_root"], descriptor["engine"]["runroot"],
            descriptor["output_path"], descriptor["context_path"], owner.engine_descriptor_path))
        require(store.read_policy(record["policy_sha256"])["retention_seconds"] == 14400
                and store.read(owner.lease_id) == record, "continuation-sixth-retirement-drift")
        return {"record_sha256": ledger.digest(record), "closed_at": record["closed_at"],
                "native_absence_sha256": ledger.digest(absent)}


def _sixth_catalogue_snapshot(directory, previous, *, intake):
    root = installation._open_directory(directory)
    try:
        names = run_intake._entries(root)
        require(0 < len(names) <= 256 and all(re.fullmatch("[0-9a-f]{64}", name) for name in names),
                "continuation-sixth-retired-catalogue")
        require(type(previous) is dict and set(previous) < set(names),
                "continuation-sixth-original-catalogue-extension")
        rows = {}
        for name in names:
            if name in previous:
                require(_fifth_retired_entry(Path(directory) / name) == previous[name],
                        "continuation-sixth-previous-catalogue-drift")
                rows[name] = previous[name]
                continue
            child = os.open(name, installation.DIR_FLAGS, dir_fd=root)
            try:
                value = run_intake._read_at(child, "intent.json")[0]
                if intake:
                    source = value["binding"]["source"]
                    controller = value["binding"]["controller"]
                    who = value["original_job"]
                    require(source["repository"] == SOURCE and source["commit_sha"] == operating_cells.SIXTH_MAIN
                            and controller["repository"] == VALIDATION
                            and controller["commit_sha"] == operating_cells.SIXTH_REUSABLE,
                            "continuation-sixth-retired-source")
                else:
                    configuration, _ = _read_complete(Path(directory) / name)
                    who = read_configuration_origin(configuration)
                    require(who["source_sha"] == operating_cells.SIXTH_MAIN
                            and who["reusable_sha"] == operating_cells.SIXTH_REUSABLE,
                            "continuation-sixth-retired-configuration")
                require(who["run_id"] == operating_cells.SIXTH_RUN and who["job_id"] == operating_cells.SIXTH_JOB
                        and who["check_run_id"] == operating_cells.SIXTH_JOB, "continuation-sixth-retired-invocation")
                rows[name] = _fifth_retired_entry(Path(directory) / name)
            finally:
                os.close(child)
        require(run_intake._entries(root) == names, "continuation-sixth-retired-catalogue-drift")
        return rows
    finally:
        os.close(root)


def collect_sixth_preparation_retirement(successor_ledger_path, original_configuration, previous_qualification):
    """Read-only complete prior history and exact seventh-creator closure; never replay preparation."""
    _root()
    engine._path(successor_ledger_path)
    operating_cells._validate_partial_preparation_qualification(previous_qualification)
    require(ledger.digest(previous_qualification) == operating_cells.SIXTH_PREVIOUS_QUALIFICATION,
            "continuation-sixth-exact-previous-qualification")
    previous = previous_qualification["retirement"]
    _revalidate_fifth_retirement(previous, successor_ledger_path)
    before = _sixth_closed_projection(successor_ledger_path, original_configuration)
    catalogues = {"native_intake_catalogue": _sixth_catalogue_snapshot(run_intake.ROOT,
            previous["catalogues"]["native_intake_catalogue"], intake=True),
        "native_run_configuration_catalogue": _sixth_catalogue_snapshot(ROOT,
            previous["catalogues"]["native_run_configuration_catalogue"], intake=False)}
    _revalidate_fifth_retirement(previous, successor_ledger_path)
    require(_sixth_closed_projection(successor_ledger_path, original_configuration) == before,
            "continuation-sixth-closed-drift")
    value = {"schema": 1, "kind": "original-sixth-post-context-pre-fence-verified-closed",
             "lease_id": operating_cells.SIXTH_LEASE, "retain_until": operating_cells.SIXTH_RETAIN_UNTIL,
             **before, "catalogues": catalogues, "original_configuration": original_configuration}
    operating_cells._validate_sixth_retirement(value)
    return value


def _revalidate_sixth_retirement(retirement, successor_ledger_path):
    operating_cells._validate_sixth_retirement(retirement)
    current = _sixth_closed_projection(successor_ledger_path, retirement["original_configuration"])
    require(current == {key: retirement[key] for key in ("record_sha256", "closed_at", "native_absence_sha256")},
            "continuation-sixth-retirement-drift")


@identity._diagnostic_step("native-histories")
def _continuation_original_native(get, *, prior=False):
    origin = operating_cells.continuation_prior_origin() if prior else operating_cells.continuation_origin()
    prefix = "/actions/runs/" + str(origin["run_id"])
    run = get(prefix)
    rows, total = [], None
    for page in range(1, 5):
        data = get(prefix + "/attempts/1/jobs?per_page=100&page=" + str(page))
        count, batch = data.get("total_count"), data.get("jobs")
        require(type(count) is int and count == 24 and type(batch) is list and len(batch) <= 100
                and (total is None or count == total), "continuation-original-pagination")
        total = count; rows.extend(batch)
        if len(rows) >= count:
            break
    require(len(rows) == total, "continuation-original-pagination")
    checks = [get("/check-runs/" + str(row["check_run_id"]))
              for row in origin["jobs"]]
    commit = get("/git/commits/" + origin["source_sha"])
    project = operating_cells.prior_native_projection if prior else operating_cells.origin_native_projection
    return project(run, {"total_count": total, "jobs": rows}, checks, commit)


@identity._diagnostic_step("native-histories")
def _continuation_third_native(get):
    origin = operating_cells.continuation_third_origin()
    prefix = "/actions/runs/" + str(origin["run_id"])
    run = get(prefix)
    rows, total = [], None
    for page in range(1, 5):
        data = get(prefix + "/attempts/1/jobs?per_page=100&page=" + str(page))
        count, batch = data.get("total_count"), data.get("jobs")
        require(type(count) is int and count == 24 and type(batch) is list and len(batch) <= 100
                and (total is None or count == total), "continuation-original-pagination")
        total = count; rows.extend(batch)
        if len(rows) >= count:
            break
    require(len(rows) == total, "continuation-original-pagination")
    checks = [get("/check-runs/" + str(row["check_run_id"]))
              for row in origin["jobs"]]
    commit = get("/git/commits/" + origin["source_sha"])
    return operating_cells.third_native_projection(run, {"total_count": total, "jobs": rows}, checks, commit)

@identity._diagnostic_step("native-histories")
def _continuation_fourth_native(get):
    origin = operating_cells.continuation_fourth_origin()
    prefix = "/actions/runs/" + str(origin["run_id"])
    run = get(prefix)
    rows, total = [], None
    for page in range(1, 5):
        data = get(prefix + "/attempts/1/jobs?per_page=100&page=" + str(page))
        count, batch = data.get("total_count"), data.get("jobs")
        require(type(count) is int and count == 24 and type(batch) is list and len(batch) <= 100
                and (total is None or count == total), "continuation-original-pagination")
        total = count; rows.extend(batch)
        if len(rows) >= count:
            break
    require(len(rows) == total, "continuation-original-pagination")
    checks = [get("/check-runs/" + str(row["check_run_id"]))
              for row in origin["jobs"]]
    commit = get("/git/commits/" + origin["source_sha"])
    return operating_cells.fourth_native_projection(run, {"total_count": total, "jobs": rows}, checks, commit)


def _continuation_catalogue(directory, expected, descriptor, bootstrap_sha, templates, *, intake, retired=None):
    """Only exact successor metadata can follow the original empty catalogue."""
    root = installation._open_directory(directory)
    try:
        device, inode, *_ = run_intake._directory_identity(root)
        require((device, inode) == (expected["directory_device"], expected["directory_inode"]),
                "continuation-original-catalogue-identity")
        names = run_intake._entries(root)
        require(len(names) <= 256 and all(re.fullmatch("[0-9a-f]{64}", name) for name in names),
                "continuation-catalogue-unknown")
        successor = descriptor["successor"]
        require(retired is None or type(retired) is dict and set(retired) <= names,
                "continuation-fifth-retired-entry-missing")
        for name in names:
            if retired is not None and name in retired:
                require(_fifth_retired_entry(Path(directory) / name) == retired[name],
                        "continuation-fifth-retired-entry-drift")
                continue
            child = os.open(name, installation.DIR_FLAGS, dir_fd=root)
            try:
                run_intake._directory_identity(child)
                intent = run_intake._read_at(child, "intent.json")[0]
                if intake:
                    engine._keys(intent, {"schema", "binding", "original_job"})
                    binding = engine._keys(intent["binding"], {"schema", "identity_domain", "custody_policy_sha256",
                                                               "source", "controller", "artifact"})
                    who = engine._keys(intent["original_job"], {"worker_sha256", "run_id", "job_id", "check_run_id",
                                                               "native_job_name", "identity_policy_sha256"})
                    require(name == ledger.digest(binding), "continuation-intake-directory-binding")
                    source, controller, artifact = binding["source"], binding["controller"], binding["artifact"]
                    require(type(binding["schema"]) is int and binding["schema"] == 1
                        and source == {"repository": SOURCE, "repository_id": 1103407173,
                                       "commit_sha": successor["source_sha"]}
                        and controller == {"repository": VALIDATION, "repository_id": 1269461997,
                                           "commit_sha": successor["reusable_sha"]}
                        and type(binding["identity_domain"]) is dict
                        and binding["identity_domain"].get("repository") == SOURCE
                        and binding["identity_domain"].get("caller_sha") == successor["source_sha"]
                        and binding["identity_domain"].get("reusable_sha") == successor["reusable_sha"]
                        and type(artifact) is dict and artifact.get("head_sha") == successor["source_sha"]
                        and type(artifact.get("run_attempt")) is int and artifact["run_attempt"] == 1
                        and type(artifact.get("run_id")) is int and artifact["run_id"] == successor["run_id"]
                        and who["native_job_name"] in {row["native_job_name"] for row in templates.values()},
                        "continuation-intake-original-or-unknown")
                else:
                    engine._keys(intent, {"schema", "invocation", "snapshot_receipt_sha256", "created_at", "deadline",
                                          "worker", "job_started_at", "template_sha256"})
                    who = engine._keys(intent["invocation"], {"repository", "run_id", "run_attempt", "check_run_id",
                        "job_id", "source_sha", "reusable_sha", "selector", "bootstrap_sha256"})
                    require(name == ledger.digest({key: who[key] for key in ("repository", "run_id", "check_run_id", "selector")}),
                            "continuation-configuration-directory-binding")
                    require(who["repository"] == SOURCE and who["source_sha"] == successor["source_sha"]
                        and who["reusable_sha"] == successor["reusable_sha"]
                        and type(who["run_attempt"]) is int and who["run_attempt"] == 1
                        and who["selector"] in templates and who["bootstrap_sha256"] == bootstrap_sha,
                        "continuation-configuration-original-or-unknown")
                require(type(intent["schema"]) is int and intent["schema"] == 1
                        and type(who["run_id"]) is int and who["run_id"] == successor["run_id"]
                        and all(type(who[k]) is int and who[k] > 0 for k in ("job_id", "check_run_id")),
                        "continuation-catalogue-native-tuple")
            finally:
                os.close(child)
        require(run_intake._entries(root) == names, "continuation-catalogue-drift")
    finally:
        os.close(root)


@identity._diagnostic_step("continuation-origin")
def _continuation_origin_absent(bootstrap, qualified):
    """Product API reads only; call outside any nested Ledger transaction."""
    from . import engine_executor, network_fence

    path = bootstrap.value["ledger_path"]
    directory = installation._open_directory(path)
    try:
        stamp = os.fstat(directory)
        with (ledger._observe_active_continuation_bank(path, stamp.st_dev, stamp.st_ino),
              operating_cells._pure_qualification_checks(), engine._historical_tree_digests(),
              installation._origin_executable_reads(
                  (engine.ENGINE, engine_executor.SYSTEMCTL, network_fence.IP, network_fence.NFT))):
            _continuation_origin_observations(bootstrap, qualified)
        current = installation._open_directory(path)
        try:
            require(os.path.samestat(stamp, os.fstat(current)), "ledger-history-bank-drift")
        finally:
            os.close(current)
    finally:
        os.close(directory)


@identity._diagnostic_step("continuation-origin-c12")
def _continuation_origin_c12(receipt, ledger_path, successor):
    _revalidate_twelfth_retirement(receipt["retirement"], receipt["previous_qualification"],
                                  ledger_path, successor)
    return receipt["retirement"]["catalogues"], receipt["previous_qualification"]


@identity._diagnostic_step("continuation-origin-c11")
def _continuation_origin_c11(receipt, ledger_path):
    retirement = receipt["retirement"]
    _revalidate_eleventh_retirement(retirement, receipt["previous_qualification"], ledger_path)
    return retirement, receipt["previous_qualification"]


@identity._diagnostic_step("continuation-origin-c10")
def _continuation_origin_c10(receipt, ledger_path):
    previous_bank = receipt["previous_bank"]
    _check_empty_previous_bank(previous_bank, ledger_path)
    return previous_bank, receipt["previous_qualification"]


@identity._diagnostic_step("continuation-origin-c9")
def _continuation_origin_c9(receipt, ledger_path, successor):
    bank = operating_cells.NINTH_RETIRED_PARTIAL["original_bank"]
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]):
        require(_ninth_retired_partial_projection(
                    ledger_path, receipt["retirement"]["original_bootstrap"],
                    receipt["previous_qualification"], revalidating=True,
                    defer_catalogues=True, successor=successor) == receipt["retirement"],
                "continuation-ninth-retired-partial-drift")


def _continuation_origin_observations(bootstrap, qualified):
    descriptor, receipt, counts, _ = qualified
    schema = descriptor["schema"]
    previous_bank = None
    retirement = None
    fifty_seventh_catalogues = None
    fifty_sixth_catalogues = None
    fifty_fifth_catalogues = None
    fifty_fourth_catalogues = None
    fifty_third_catalogues = None
    fifty_second_catalogues = None
    fifty_first_catalogues = None
    fiftieth_catalogues = None
    forty_ninth_catalogues = None
    forty_eighth_catalogues = None
    forty_seventh_catalogues = None
    forty_fifth_catalogues = None
    forty_fourth_catalogues = None
    forty_third_catalogues = None
    forty_second_catalogues = None
    forty_first_catalogues = None
    fortieth_catalogues = None
    thirty_ninth_catalogues = None
    thirty_eighth_catalogues = None
    thirty_sixth_catalogues = None
    thirty_fourth_catalogues = None
    thirty_third_catalogues = None
    thirty_second_catalogues = None
    thirty_first_catalogues = None
    thirtieth_catalogues = None
    twenty_ninth_catalogues = None
    twenty_eighth_catalogues = None
    twenty_sixth_catalogues = None
    twenty_fifth_catalogues = None
    twenty_fourth_catalogues = None
    twenty_third_catalogues = None
    twenty_second_catalogues = None
    twenty_first_catalogues = None
    twentieth_catalogues = None
    nineteenth_catalogues = None
    eighteenth_catalogues = None
    seventeenth_catalogues = None
    fifteenth_catalogues = None
    fourteenth_catalogues = None
    thirteenth_catalogues = None
    twelfth_catalogues = None
    raw_successor = descriptor["successor"]
    successor = raw_successor
    current_successor = None
    if schema == 57:
        _revalidate_fifty_seventh_prelease(
            receipt, bootstrap.value["ledger_path"])
        if _c60_prelease_followup(descriptor):
            failed, _, _ = _failed_delivery_receipt(descriptor)
            _revalidate_sealed_prelease(
                {"retirement": failed["retirement"], "previous_qualification": receipt},
                bootstrap.value["ledger_path"], operating_cells.C60_PRELEASE_RUN,
                operating_cells.C60_PRELEASE_MAIN, operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
                operating_cells.C60_PRELEASE_CHECKS[0], 57,
            )
        if "pre_intake" in descriptor:
            failed, _ = _c60_before_intake_receipt(descriptor)
            _revalidate_prelease_origin(
                {"previous_bootstrap": failed["previous_bootstrap"], "previous_bank": failed["previous_bank"],
                 "previous_qualification": receipt},
                bootstrap.value["ledger_path"], 57, operating_cells.C60_PRE_INTAKE_RUN,
                operating_cells.C60_PRE_INTAKE_MAIN, "continuation-c60-before-intake",
            )
        if "operating_skipped" in descriptor:
            skipped, _ = _c60_operating_skipped_receipt(descriptor)
            _revalidate_prelease_origin(
                {**skipped, "previous_qualification": receipt}, bootstrap.value["ledger_path"], 57,
                operating_cells.C60_OPERATING_SKIPPED_RUN, operating_cells.C60_OPERATING_SKIPPED_MAIN,
                "continuation-c60-operating-skipped",
            )
        if "operating_prelease" in descriptor:
            prelease, _ = _c60_operating_prelease_receipt(descriptor)
            _revalidate_prelease_origin(
                {**prelease, "previous_qualification": receipt}, bootstrap.value["ledger_path"], 57,
                operating_cells.C60_OPERATING_PRELEASE_RUN, operating_cells.C60_OPERATING_PRELEASE_MAIN,
                "continuation-c60-operating-prelease", require_state_identity=True,
            )
        if "operating_unsealed_intake" in descriptor:
            unsealed, _ = _c60_unsealed_intake_receipt(descriptor, "operating_unsealed_intake")
            _revalidate_prelease_origin(
                {**unsealed, "previous_qualification": receipt}, bootstrap.value["ledger_path"], 57,
                operating_cells.C60_OPERATING_UNSEALED_RUN, operating_cells.C60_OPERATING_UNSEALED_MAIN,
                "continuation-c60-operating-unsealed", require_state_identity=True,
            )
            _revalidate_unsealed_intake_prefix(
                unsealed["intake_prefix"], operating_cells.C60_OPERATING_UNSEALED_RUN,
                operating_cells.C60_OPERATING_UNSEALED_MAIN,
                operating_cells.C60_OPERATING_UNSEALED_REUSABLE,
                operating_cells.C60_OPERATING_UNSEALED_CHECKS[0],
                reason="continuation-c60-operating-unsealed")
        if "operating_preseal" in descriptor:
            failed, _ = _c60_unsealed_intake_receipt(descriptor, "operating_preseal")
            _revalidate_prelease_origin(
                {**failed, "previous_qualification": receipt}, bootstrap.value["ledger_path"], 57,
                operating_cells.C60_OPERATING_PRESEAL_RUN, operating_cells.C60_OPERATING_PRESEAL_MAIN,
                "continuation-c60-operating-preseal", require_state_identity=True)
            _revalidate_unsealed_intake_prefix(
                failed["intake_prefix"], operating_cells.C60_OPERATING_PRESEAL_RUN,
                operating_cells.C60_OPERATING_PRESEAL_MAIN,
                operating_cells.C60_OPERATING_OBSERVER_SUCCESSOR_REUSABLE,
                operating_cells.C60_OPERATING_PRESEAL_CHECKS[0],
                reason="continuation-c60-operating-preseal")
        # The newest withdrawal owns the retained common host gate. Each
        # older lease still has its original archive and absence verified.
        if "closed_broker_and_expiry" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_broker_and_expiry")
            current_successor = _revalidate_closed_broker_and_expiry(
                closed["origin"], receipt, bootstrap.value["ledger_path"], raw_successor)
        if "closed_broker_timeout" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_broker_timeout")
            current_successor = _revalidate_closed_vm(
                closed["retirement"], receipt, bootstrap.value["ledger_path"], current_successor or raw_successor,
                native_cleanup=True, latest_closed=closed,
            )
        if "closed_operating_result" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_operating_result")
            current_successor = _revalidate_closed_vm(
                closed["retirement"], receipt, bootstrap.value["ledger_path"], current_successor or raw_successor,
                native_cleanup=True, latest_closed=closed,
            )
        if "closed_operating_stop" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_operating_stop")
            current_successor = _revalidate_closed_vm(
                closed["retirement"], receipt, bootstrap.value["ledger_path"], current_successor or raw_successor,
                native_cleanup=True, latest_closed=closed,
            )
        if "closed_operating_observer" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_operating_observer")
            current_successor = _revalidate_closed_vm(
                closed["retirement"], receipt, bootstrap.value["ledger_path"], current_successor or raw_successor,
                native_cleanup=True, latest_closed=closed,
            )
        if "closed_operating_failure" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_operating_failure")
            current_successor = _revalidate_closed_vm(
                closed["retirement"], receipt, bootstrap.value["ledger_path"], current_successor or raw_successor,
                native_cleanup=True, latest_closed=closed,
            )
        if "successful_acceptance" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "successful_acceptance")
            current_successor = _revalidate_closed_vm(
                closed["retirement"], receipt, bootstrap.value["ledger_path"], current_successor or raw_successor,
                native_cleanup=True, latest_closed=closed, successful_acceptance=True,
            )
        if "closed_acceptance_observer" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_acceptance_observer")
            current_successor = _revalidate_closed_vm(
                closed["retirement"], receipt, bootstrap.value["ledger_path"], current_successor or raw_successor,
                native_cleanup=True, latest_closed=closed, final_observer_failed=True,
            )
        for field in ("closed_acceptance_upload", "closed_acceptance_capture"):
            if field not in descriptor:
                continue
            closed, _ = _c60_closed_vm_receipt(descriptor, field)
            current_successor = _revalidate_closed_vm(
                closed["retirement"], receipt, bootstrap.value["ledger_path"], current_successor or raw_successor,
                native_cleanup=True, latest_closed=closed,
            )
        if "closed_acceptance_pre_engine" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_acceptance_pre_engine")
            current_successor = _revalidate_closed_acceptance_pre_engine(
                closed, receipt, bootstrap.value["ledger_path"], current_successor or raw_successor)
        for field in ("closed_acceptance_renewal", "closed_acceptance", "successful_heavy", "closed_heartbeat",
                      "closed_renewal", "closed_vm"):
            if field not in descriptor:
                continue
            closed, _ = _c60_closed_vm_receipt(descriptor, field)
            success_mode = {"successful": True} if field == "successful_heavy" else {}
            current_successor = _revalidate_closed_vm(
                closed["retirement"], receipt, bootstrap.value["ledger_path"], current_successor or raw_successor,
                native_cleanup=True, latest_closed=closed, **success_mode,
            )
        if "unsealed_intake" in descriptor:
            unsealed, _ = _c60_unsealed_intake_receipt(descriptor)
            _revalidate_prelease_origin({**unsealed, "previous_qualification": receipt},
                bootstrap.value["ledger_path"], 57, operating_cells.C60_UNSEALED_RUN,
                operating_cells.C60_UNSEALED_MAIN, "continuation-c60-unsealed")
            _revalidate_unsealed_intake_prefix(unsealed["intake_prefix"], operating_cells.C60_UNSEALED_RUN,
                operating_cells.C60_UNSEALED_MAIN, operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
                operating_cells.C60_UNSEALED_CHECKS[0], reason="continuation-c60-unsealed")
        if "acceptance_unsealed_intake" in descriptor:
            unsealed, _ = _c60_unsealed_intake_receipt(descriptor, "acceptance_unsealed_intake")
            _revalidate_prelease_origin(
                {**unsealed, "previous_qualification": receipt}, bootstrap.value["ledger_path"], 57,
                operating_cells.C60_ACCEPTANCE_UNSEALED_RUN, operating_cells.C60_ACCEPTANCE_UNSEALED_MAIN,
                "continuation-c60-acceptance-unsealed")
            _revalidate_unsealed_intake_prefix(unsealed["intake_prefix"], operating_cells.C60_ACCEPTANCE_UNSEALED_RUN,
                operating_cells.C60_ACCEPTANCE_UNSEALED_MAIN, operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE,
                operating_cells.C60_ACCEPTANCE_UNSEALED_CHECKS[0], reason="continuation-c60-acceptance-unsealed")
        if "acceptance_sealed_intake" in descriptor:
            sealed, _ = _c60_acceptance_sealed_intake_receipt(descriptor)
            _revalidate_sealed_intake_only_prelease(
                {**sealed, "previous_qualification": receipt}, bootstrap.value["ledger_path"], 57,
                operating_cells.C60_ACCEPTANCE_SEALED_RUN, operating_cells.C60_ACCEPTANCE_SEALED_MAIN,
                operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE, operating_cells.C60_ACCEPTANCE_SEALED_CHECKS[0],
                "continuation-c60-acceptance-sealed")
        fifty_seventh_catalogues = _fifty_seventh_retired_catalogues(descriptor, receipt)
        receipt = receipt["previous_qualification"]
        schema = 56
    if schema == 56:
        arguments = (receipt, bootstrap.value["ledger_path"], raw_successor)
        if current_successor is None:
            successor = _revalidate_fifty_sixth_prelease(*arguments)
        else:
            successor = _revalidate_fifty_sixth_prelease(*arguments, current_successor=current_successor)
        fifty_sixth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 54
    if schema == 55:
        failed, _, _ = _failed_delivery_receipt(descriptor)
        successor = _revalidate_fifty_fifth_failed_delivery(
            failed, receipt, bootstrap.value["ledger_path"], raw_successor)
        fifty_fifth_catalogues = _fifty_fifth_retired_catalogues(failed, receipt)
        schema = 54
    if schema == 54:
        _revalidate_fifty_fourth_prelease(receipt, bootstrap.value["ledger_path"])
        fifty_fourth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 53
    if schema == 53:
        _revalidate_fifty_third_prelease(receipt, bootstrap.value["ledger_path"])
        fifty_third_catalogues = receipt["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 52
    if schema == 52:
        _revalidate_fifty_second_prelease(receipt, bootstrap.value["ledger_path"])
        fifty_second_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 51
    if schema == 51:
        _revalidate_fifty_first_prelease(receipt, bootstrap.value["ledger_path"])
        fifty_first_catalogues = receipt["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 50
    if schema == 50:
        current_successor = successor if type(successor) is _BoundSuccessor else None
        arguments = (receipt, bootstrap.value["ledger_path"], raw_successor)
        if current_successor is None:
            historical_successor = _revalidate_fiftieth_prelease(*arguments)
        else:
            historical_successor = _revalidate_fiftieth_prelease(
                *arguments, current_successor=current_successor)
        if current_successor is None:
            successor = historical_successor
        fiftieth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 48
    if schema == 49:
        failed, _, _ = _failed_delivery_receipt(descriptor)
        successor = _revalidate_forty_ninth_failed_delivery(
            failed, receipt, bootstrap.value["ledger_path"], raw_successor)
        forty_ninth_catalogues = _forty_ninth_retired_catalogues(failed, receipt)
        schema = 48
    if schema == 48:
        current_successor = successor if type(successor) is _BoundSuccessor else None
        arguments = (receipt, bootstrap.value["ledger_path"], raw_successor)
        if current_successor is None:
            historical_successor = _revalidate_forty_eighth_prelease(*arguments)
        else:
            historical_successor = _revalidate_forty_eighth_prelease(
                *arguments, current_successor=current_successor)
        if forty_ninth_catalogues is None:
            successor = historical_successor
        forty_eighth_catalogues = receipt["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 46
    if schema == 47:
        failed, _, _ = _failed_delivery_receipt(descriptor)
        successor = _revalidate_forty_seventh_failed_delivery(
            failed, receipt, bootstrap.value["ledger_path"], successor)
        forty_seventh_catalogues = _forty_seventh_retired_catalogues(failed, receipt)
        schema = 46
    if schema == 46:
        _revalidate_forty_sixth_prelease(receipt, bootstrap.value["ledger_path"])
        forty_fifth_catalogues = receipt["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 45
    if schema == 45:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        forty_fourth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 44
    if schema == 44:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        forty_third_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 43
    if schema == 43:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        forty_second_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 42
    if schema == 42:
        retired = receipt["retirement"]
        origin = {"previous_bootstrap": retired["original_bootstrap"], "previous_bank": retired["original_bank"],
                  "previous_qualification": receipt["previous_qualification"]}
        _revalidate_prelease_origin(origin, bootstrap.value["ledger_path"], 41, operating_cells.FORTY_SECOND_RUN,
                                    operating_cells.FORTY_SECOND_MAIN, "continuation-forty-second")
        receipt = receipt["previous_qualification"]
        schema = 41
    if schema == 41:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        forty_first_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 40
    if schema == 40:
        _revalidate_fortieth_retirement(receipt, bootstrap.value["ledger_path"], successor)
        fortieth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 39
    if schema == 39:
        _revalidate_sealed_intake_only_prelease(
            receipt, bootstrap.value["ledger_path"], 38, operating_cells.THIRTY_NINTH_RUN,
            operating_cells.THIRTY_NINTH_MAIN, operating_cells.THIRTY_EIGHTH_SUCCESSOR_REUSABLE,
            operating_cells.THIRTY_NINTH_CHECKS[0], "continuation-thirty-ninth")
        thirty_ninth_catalogues = receipt["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 38
    if schema == 38:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        thirty_eighth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 37
    if schema == 37:
        retired = receipt["retirement"]
        origin = {"previous_bootstrap": retired["original_bootstrap"], "previous_bank": retired["original_bank"],
                  "previous_qualification": receipt["previous_qualification"]}
        _revalidate_prelease_origin(origin, bootstrap.value["ledger_path"], 36, operating_cells.THIRTY_SEVENTH_RUN,
                                    operating_cells.THIRTY_SEVENTH_MAIN, "continuation-thirty-seventh")
        receipt = receipt["previous_qualification"]
        schema = 36
    if schema == 36:
        _revalidate_sealed_prelease(
            receipt, bootstrap.value["ledger_path"], operating_cells.THIRTY_SIXTH_RUN,
            operating_cells.THIRTY_SIXTH_MAIN, operating_cells.THIRTY_FIFTH_SUCCESSOR_REUSABLE,
            operating_cells.THIRTY_SIXTH_CHECKS[0], 35)
        thirty_sixth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 35
    if schema == 35:
        _revalidate_thirty_fifth_prelease(receipt, bootstrap.value["ledger_path"])
        receipt = receipt["previous_qualification"]
        schema = 34
    if schema == 34:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        thirty_fourth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 33
    if schema == 33:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        thirty_third_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 32
    if schema == 32:
        _revalidate_sealed_intake_only_prelease(
            receipt, bootstrap.value["ledger_path"], 31, operating_cells.THIRTY_SECOND_RUN,
            operating_cells.THIRTY_SECOND_MAIN, operating_cells.THIRTY_FIRST_SUCCESSOR_REUSABLE,
            operating_cells.THIRTY_SECOND_CHECKS[0], "continuation-thirty-second")
        thirty_second_catalogues = receipt["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 31
    if schema == 31:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        thirty_first_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 30
    if schema == 30:
        _revalidate_thirtieth_prelease(receipt, bootstrap.value["ledger_path"])
        thirtieth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 29
    if schema == 29:
        _revalidate_twenty_ninth_retirement(receipt, bootstrap.value["ledger_path"], successor)
        twenty_ninth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 28
    if schema == 28:
        _revalidate_sealed_prelease(receipt, bootstrap.value["ledger_path"],
                                    operating_cells.TWENTY_EIGHTH_RUN, operating_cells.TWENTY_EIGHTH_MAIN,
                                    operating_cells.TWENTY_SEVENTH_SUCCESSOR_REUSABLE,
                                    operating_cells.TWENTY_EIGHTH_CHECKS[0], 27)
        twenty_eighth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 27
    if schema == 27:
        _revalidate_prelease_origin(receipt, bootstrap.value["ledger_path"], 26,
                                    operating_cells.TWENTY_SEVENTH_RUN, operating_cells.TWENTY_SEVENTH_MAIN,
                                    "continuation-twenty-seventh")
        receipt = receipt["previous_qualification"]
        schema = 26
    if schema == 26:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        twenty_sixth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 25
    if schema == 25:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        twenty_fifth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 24
    if schema == 24:
        _revalidate_twenty_fourth_prelease(receipt, bootstrap.value["ledger_path"])
        twenty_fourth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 23
    if schema == 23:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=True)
        twenty_third_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 22
    if schema == 22:
        _revalidate_closed_vm(receipt["retirement"], receipt["previous_qualification"],
                              bootstrap.value["ledger_path"], successor, native_cleanup=False)
        twenty_second_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 21
    if schema == 21:
        _revalidate_oci_retirement(receipt["retirement"], receipt["previous_qualification"],
                                  bootstrap.value["ledger_path"], successor,
                                  bound_exit=True, verified_start=True, image_copy=True)
        twenty_first_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 20
    if schema == 20:
        _revalidate_twentieth_prelease(receipt, bootstrap.value["ledger_path"])
        twentieth_catalogues = receipt["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 19
    if schema == 19:
        _revalidate_oci_retirement(receipt["retirement"], receipt["previous_qualification"],
                                  bootstrap.value["ledger_path"], successor,
                                  bound_exit=True, verified_start=True)
        nineteenth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 18
    if schema == 18:
        _revalidate_eighteenth_retirement(receipt["retirement"], receipt["previous_qualification"],
                                          bootstrap.value["ledger_path"], successor)
        eighteenth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 17
    if schema == 17:
        _revalidate_seventeenth_retirement(receipt["retirement"], receipt["previous_qualification"],
                                           bootstrap.value["ledger_path"], successor)
        seventeenth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 16
    if schema == 16:
        _revalidate_sixteenth_prelease(retirement=receipt, successor_bank=bootstrap.value["ledger_path"])
        receipt = receipt["previous_qualification"]
        schema = 15
    if schema == 15:
        _revalidate_fifteenth_retirement(receipt["retirement"], receipt["previous_qualification"],
                                        bootstrap.value["ledger_path"], successor)
        fifteenth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 14
    if schema == 14:
        _revalidate_fourteenth_preservation(receipt["retirement"], receipt["previous_qualification"],
                                             bootstrap.value["ledger_path"])
        fourteenth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 13
    if schema == 13:
        _revalidate_thirteenth_preservation(receipt["retirement"], receipt["previous_qualification"],
                                            bootstrap.value["ledger_path"])
        thirteenth_catalogues = receipt["retirement"]["catalogues"]
        receipt = receipt["previous_qualification"]
        schema = 12
    if schema == 12:
        twelfth_catalogues, receipt = _continuation_origin_c12(
            receipt, bootstrap.value["ledger_path"], successor)
        schema = 11
    if schema == 11:
        retirement, receipt = _continuation_origin_c11(receipt, bootstrap.value["ledger_path"])
    if schema in {10, 11}:
        previous_bank, receipt = _continuation_origin_c10(receipt, bootstrap.value["ledger_path"])
    if schema in {9, 10, 11}:
        _continuation_origin_c9(receipt, bootstrap.value["ledger_path"], successor)
        retired = (fifty_seventh_catalogues or fifty_sixth_catalogues or fifty_fifth_catalogues or fifty_fourth_catalogues or fifty_third_catalogues or fifty_second_catalogues or fifty_first_catalogues or fiftieth_catalogues or forty_ninth_catalogues or forty_eighth_catalogues or forty_seventh_catalogues or forty_fifth_catalogues or forty_fourth_catalogues or forty_third_catalogues or forty_second_catalogues or forty_first_catalogues or fortieth_catalogues or thirty_ninth_catalogues or thirty_eighth_catalogues or thirty_sixth_catalogues
                   or thirty_fourth_catalogues or thirty_third_catalogues or thirty_second_catalogues or thirty_first_catalogues or thirtieth_catalogues
                   or twenty_ninth_catalogues or twenty_eighth_catalogues
                   or twenty_sixth_catalogues or twenty_fifth_catalogues
                   or twenty_fourth_catalogues or twenty_third_catalogues
                   or twenty_second_catalogues or twenty_first_catalogues
                   or twentieth_catalogues or nineteenth_catalogues
                   or eighteenth_catalogues or seventeenth_catalogues
                   or fifteenth_catalogues or fourteenth_catalogues
                   or thirteenth_catalogues or twelfth_catalogues
                   or (retirement or receipt["retirement"])["catalogues"])
    elif schema == 8:
        require(_eighth_failed_prefix_projection(bootstrap.value["ledger_path"],
                    receipt["failed_prefix"]["original_bootstrap"], receipt["previous_qualification"],
                    revalidating=True, defer_catalogues=True) == receipt["failed_prefix"],
                "continuation-eighth-failed-prefix-drift")
        retired = receipt["failed_prefix"]["catalogues"]
    else:
        seventh = schema == 7
        history = receipt["previous_qualification"] if seventh else receipt
        schema = 6 if seventh else schema
        retired = receipt["failed_prefix"]["catalogues"] if seventh else (
            history["retirement"]["catalogues"] if schema in {5, 6} else None)
        if seventh:
            require(_seventh_failed_prefix_projection(bootstrap.value["ledger_path"],
                        receipt["failed_prefix"]["original_bootstrap"], history, revalidating=True) == receipt["failed_prefix"],
                    "continuation-seventh-failed-prefix-drift")
        if schema == 6:
            previous = history["previous_qualification"]["retirement"]
            _revalidate_fifth_retirement(previous, bootstrap.value["ledger_path"])
            _revalidate_sixth_retirement(history["retirement"], bootstrap.value["ledger_path"])
            require(all(set(previous["catalogues"][kind]) < set(history["retirement"]["catalogues"][kind])
                        and all(history["retirement"]["catalogues"][kind].get(name) == digest for name, digest in previous["catalogues"][kind].items())
                        for kind in previous["catalogues"]), "continuation-sixth-previous-catalogue-drift")
        elif retired is not None:
            _revalidate_fifth_retirement(history["retirement"], bootstrap.value["ledger_path"])
    _continuation_catalogue(run_intake.ROOT, counts["native_intake_catalogue"], descriptor, bootstrap.sha256,
                            bootstrap.value["cells"], intake=True,
                            retired=retired["native_intake_catalogue"] if retired is not None else None)
    _continuation_catalogue(ROOT, counts["native_run_configuration_catalogue"], descriptor, bootstrap.sha256,
                            bootstrap.value["cells"], intake=False,
                            retired=retired["native_run_configuration_catalogue"] if retired is not None else None)
    _require_continuation_bank(bootstrap.value["ledger_path"], successor)


    if previous_bank is not None:
        _check_empty_previous_bank(previous_bank, bootstrap.value["ledger_path"])


def _require_continuation_bank(path, successor):
    with ledger.Ledger(path, clock=time.time) as store:
        wanted = successor["run_id"], successor["source_sha"], successor["reusable_sha"]
        require(all(actual == wanted for actual in store.continuation_identities()),
                "continuation-original-or-unknown-lease")


def _revalidate_closed_vm(retirement, previous, successor_bank, successor, *,
                          native_cleanup, latest_closed=None, successful=False, final_observer_failed=False,
                          successful_acceptance=False):
    """Authenticate the exact original terminal record and continuing scope absence."""
    from . import cleanup_storage, engine_executor, incus_admin, incus_mutation, network_fence, startup_retirement

    constants = operating_cells
    execution_succeeded = successful or final_observer_failed or successful_acceptance
    operating_failure = latest_closed is not None and "previous_operating_unsealed_intake_sha256" in latest_closed
    operating_observer = latest_closed is not None and "previous_operating_closed_failure_sha256" in latest_closed
    operating_stop = latest_closed is not None and "previous_operating_preseal_sha256" in latest_closed
    operating_result = latest_closed is not None and "previous_operating_stop_sha256" in latest_closed
    broker_timeout = latest_closed is not None and "previous_operating_result_sha256" in latest_closed
    if broker_timeout:
        operating_cells.validate_c60_broker_timeout(latest_closed)
        require(native_cleanup and previous["schema"] == 57 and retirement == latest_closed["retirement"],
                "continuation-c60-broker-timeout-history")
        generation, reusable = 57, constants.C60_OPERATING_RESULT_SUCCESSOR_REUSABLE
        bootstrap_sha = constants.C60_BROKER_TIMEOUT_BOOTSTRAP
        source, run_id, job = (constants.C60_BROKER_TIMEOUT_MAIN, constants.C60_BROKER_TIMEOUT_RUN,
                               constants.C60_BROKER_TIMEOUT_CHECKS[0])
        lease_id, native_terminal_sha = latest_closed["lease_id"], latest_closed["native_terminal_sha256"]
        archive_sha = latest_closed["private_archive"]["sha256"]
    elif operating_result:
        operating_cells.validate_c60_operating_result(latest_closed)
        require(native_cleanup and previous["schema"] == 57 and retirement == latest_closed["retirement"],
                "continuation-c60-operating-result-history")
        generation, reusable = 57, constants.C60_OPERATING_STOP_SUCCESSOR_REUSABLE
        bootstrap_sha = constants.C60_OPERATING_RESULT_BOOTSTRAP
        source, run_id, job = (constants.C60_OPERATING_RESULT_MAIN, constants.C60_OPERATING_RESULT_RUN,
                               constants.C60_OPERATING_RESULT_CHECKS[0])
        lease_id, native_terminal_sha = latest_closed["lease_id"], latest_closed["native_terminal_sha256"]
        archive_sha = latest_closed["private_archive"]["sha256"]
    elif operating_stop:
        operating_cells.validate_c60_operating_stop(latest_closed)
        require(native_cleanup and previous["schema"] == 57 and retirement == latest_closed["retirement"],
                "continuation-c60-operating-stop-history")
        generation, reusable = 57, constants.C60_OPERATING_PRESEAL_SUCCESSOR_REUSABLE
        bootstrap_sha = constants.C60_OPERATING_STOP_BOOTSTRAP
        source, run_id, job = (constants.C60_OPERATING_STOP_MAIN, constants.C60_OPERATING_STOP_RUN,
                               constants.C60_OPERATING_STOP_CHECKS[0])
        lease_id, native_terminal_sha = latest_closed["lease_id"], latest_closed["native_terminal_sha256"]
        archive_sha = latest_closed["private_archive"]["sha256"]
    elif operating_observer:
        operating_cells.validate_c60_operating_observer(latest_closed)
        require(native_cleanup and previous["schema"] == 57 and retirement == latest_closed["retirement"],
                "continuation-c60-operating-observer-history")
        generation, reusable = 57, constants.C60_OPERATING_CLOSED_SUCCESSOR_REUSABLE
        bootstrap_sha = constants.C60_OPERATING_OBSERVER_BOOTSTRAP
        source, run_id, job = (constants.C60_OPERATING_OBSERVER_MAIN, constants.C60_OPERATING_OBSERVER_RUN,
                               constants.C60_OPERATING_OBSERVER_CHECKS[0])
        lease_id, native_terminal_sha = latest_closed["lease_id"], latest_closed["native_terminal_sha256"]
        archive_sha = latest_closed["private_archive"]["sha256"]
    elif operating_failure:
        operating_cells.validate_c60_operating_closed_failure(latest_closed)
        require(native_cleanup and previous["schema"] == 57 and retirement == latest_closed["retirement"],
                "continuation-c60-operating-closed-history")
        generation, reusable = 57, constants.C60_OPERATING_UNSEALED_SUCCESSOR_REUSABLE
        bootstrap_sha = constants.C60_OPERATING_CLOSED_BOOTSTRAP
        source, run_id, job = (constants.C60_OPERATING_CLOSED_MAIN, constants.C60_OPERATING_CLOSED_RUN,
                               constants.C60_OPERATING_CLOSED_CHECKS[0])
        lease_id, native_terminal_sha = latest_closed["lease_id"], latest_closed["native_terminal_sha256"]
        archive_sha = latest_closed["private_archive"]["sha256"]
    elif final_observer_failed:
        operating_cells.validate_c60_acceptance_final_observer(latest_closed)
        require(native_cleanup and previous["schema"] == 57 and retirement == latest_closed["retirement"],
                "continuation-c60-acceptance-final-observer-history")
        generation, reusable = 57, constants.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        bootstrap_sha = constants.C60_ACCEPTANCE_FINAL_OBSERVER_BOOTSTRAP
        source, run_id, job = (constants.C60_ACCEPTANCE_FINAL_OBSERVER_MAIN,
                               constants.C60_ACCEPTANCE_FINAL_OBSERVER_RUN,
                               constants.C60_ACCEPTANCE_FINAL_OBSERVER_CHECKS[0])
        lease_id, native_terminal_sha = latest_closed["lease_id"], latest_closed["native_terminal_sha256"]
    elif successful_acceptance:
        operating_cells.validate_c60_successful_acceptance(latest_closed)
        require(native_cleanup and previous["schema"] == 57 and retirement == latest_closed["retirement"],
                "continuation-c60-successful-acceptance-history")
        generation, reusable = 57, constants.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        bootstrap_sha = constants.C60_ACCEPTANCE_SUCCESS_BOOTSTRAP
        source, run_id, job = (constants.C60_ACCEPTANCE_SUCCESS_MAIN, constants.C60_ACCEPTANCE_SUCCESS_RUN,
                               constants.C60_ACCEPTANCE_SUCCESS_CHECKS[0])
        lease_id, native_terminal_sha = constants.C60_ACCEPTANCE_SUCCESS_LEASE, constants.C60_ACCEPTANCE_SUCCESS_TERMINAL
    elif successful:
        operating_cells.validate_c60_successful_heavy(latest_closed)
        require(native_cleanup and previous["schema"] == 57 and retirement == latest_closed["retirement"],
                "continuation-c60-successful-heavy-history")
        generation, reusable = 57, constants.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        bootstrap_sha = constants.C60_HEAVY_SUCCESS_BOOTSTRAP
        source, run_id, job = (constants.C60_HEAVY_SUCCESS_MAIN, constants.C60_HEAVY_SUCCESS_RUN,
                               constants.C60_HEAVY_SUCCESS_CHECKS[0])
        lease_id, native_terminal_sha = constants.C60_HEAVY_SUCCESS_LEASE, constants.C60_HEAVY_SUCCESS_TERMINAL
    elif latest_closed is not None:
        renewed = "previous_closed_vm_sha256" in latest_closed
        after_unsealed = "previous_unsealed_intake_sha256" in latest_closed
        after_heavy_success = "previous_successful_heavy_sha256" in latest_closed
        after_closed_acceptance = "previous_closed_acceptance_sha256" in latest_closed
        after_capture_delivery = "previous_closed_acceptance_pre_engine_sha256" in latest_closed
        after_upload_delivery = "previous_acceptance_unsealed_intake_sha256" in latest_closed
        operating_cells.validate_c60_closed_vm(latest_closed, renewed=renewed, after_unsealed=after_unsealed,
                                              after_heavy_success=after_heavy_success,
                                              after_closed_acceptance=after_closed_acceptance,
                                              after_capture_delivery=after_capture_delivery,
                                              after_upload_delivery=after_upload_delivery)
        require(native_cleanup and previous["schema"] == 57 and retirement == latest_closed["retirement"],
                "continuation-c60-closed-vm-history")
        generation, reusable = 57, constants.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
        if after_upload_delivery:
            bootstrap_sha = constants.C60_ACCEPTANCE_UPLOAD_BOOTSTRAP
            source, run_id, job = (constants.C60_ACCEPTANCE_UPLOAD_MAIN, constants.C60_ACCEPTANCE_UPLOAD_RUN,
                                   constants.C60_ACCEPTANCE_UPLOAD_CHECKS[0])
            lease_id, archive_sha, native_terminal_sha = (constants.C60_ACCEPTANCE_UPLOAD_LEASE,
                constants.C60_ACCEPTANCE_UPLOAD_ARCHIVE, constants.C60_ACCEPTANCE_UPLOAD_TERMINAL)
        elif after_capture_delivery:
            bootstrap_sha = constants.C60_ACCEPTANCE_CAPTURE_BOOTSTRAP
            source, run_id, job = (constants.C60_ACCEPTANCE_CAPTURE_MAIN, constants.C60_ACCEPTANCE_CAPTURE_RUN,
                                   constants.C60_ACCEPTANCE_CAPTURE_CHECKS[0])
            lease_id, archive_sha, native_terminal_sha = (constants.C60_ACCEPTANCE_CAPTURE_LEASE,
                constants.C60_ACCEPTANCE_CAPTURE_ARCHIVE, constants.C60_ACCEPTANCE_CAPTURE_TERMINAL)
        elif after_closed_acceptance:
            bootstrap_sha = constants.C60_ACCEPTANCE_RENEWAL_BOOTSTRAP
            source, run_id, job = (constants.C60_ACCEPTANCE_RENEWAL_MAIN, constants.C60_ACCEPTANCE_RENEWAL_RUN,
                                   constants.C60_ACCEPTANCE_RENEWAL_CHECKS[0])
            lease_id, archive_sha, native_terminal_sha = (constants.C60_ACCEPTANCE_RENEWAL_LEASE,
                constants.C60_ACCEPTANCE_RENEWAL_ARCHIVE, constants.C60_ACCEPTANCE_RENEWAL_TERMINAL)
        elif after_heavy_success:
            bootstrap_sha = constants.C60_ACCEPTANCE_CLOSED_BOOTSTRAP
            source, run_id, job = (constants.C60_ACCEPTANCE_CLOSED_MAIN, constants.C60_ACCEPTANCE_CLOSED_RUN,
                                   constants.C60_ACCEPTANCE_CLOSED_CHECKS[0])
            lease_id, archive_sha, native_terminal_sha = (constants.C60_ACCEPTANCE_CLOSED_LEASE,
                constants.C60_ACCEPTANCE_CLOSED_ARCHIVE, constants.C60_ACCEPTANCE_CLOSED_TERMINAL)
        elif after_unsealed:
            bootstrap_sha = constants.C60_HEARTBEAT_BOOTSTRAP
            source, run_id, job = (
                constants.C60_HEARTBEAT_MAIN, constants.C60_HEARTBEAT_RUN, constants.C60_HEARTBEAT_CHECKS[0])
            lease_id, archive_sha, native_terminal_sha = (
                constants.C60_HEARTBEAT_LEASE, constants.C60_HEARTBEAT_ARCHIVE, constants.C60_HEARTBEAT_TERMINAL)
        elif renewed:
            bootstrap_sha = constants.C60_RENEWED_BOOTSTRAP
            source, run_id, job = constants.C60_RENEWED_MAIN, constants.C60_RENEWED_RUN, constants.C60_RENEWED_CHECKS[0]
            lease_id, archive_sha, native_terminal_sha = (
                constants.C60_RENEWED_LEASE, constants.C60_RENEWED_ARCHIVE, constants.C60_RENEWED_TERMINAL)
        else:
            bootstrap_sha = constants.C60_CLOSED_BOOTSTRAP
            source, run_id, job = constants.C60_CLOSED_MAIN, constants.C60_CLOSED_RUN, constants.C60_CLOSED_CHECKS[0]
            lease_id, archive_sha, native_terminal_sha = (
                constants.C60_CLOSED_LEASE, constants.C60_CLOSED_ARCHIVE, constants.C60_CLOSED_TERMINAL)
    elif native_cleanup and previous["schema"] == 44:
        bootstrap_sha, generation = constants.FORTY_FIFTH_BOOTSTRAP, 44
        source, run_id, reusable, job = (constants.FORTY_FIFTH_MAIN, constants.FORTY_FIFTH_RUN,
                                        constants.FORTY_FOURTH_SUCCESSOR_REUSABLE,
                                        constants.FORTY_FIFTH_CHECKS[0])
        lease_id, archive_sha = constants.FORTY_FIFTH_LEASE, constants.FORTY_FIFTH_ARCHIVE
        native_terminal_sha = constants.FORTY_FIFTH_TERMINAL
    elif native_cleanup and previous["schema"] == 43:
        bootstrap_sha, generation = constants.FORTY_FOURTH_BOOTSTRAP, 43
        source, run_id, reusable, job = (constants.FORTY_FOURTH_MAIN, constants.FORTY_FOURTH_RUN,
                                        constants.FORTY_THIRD_SUCCESSOR_REUSABLE, constants.FORTY_FOURTH_CHECKS[0])
        lease_id, archive_sha = constants.FORTY_FOURTH_LEASE, constants.FORTY_FOURTH_ARCHIVE
        native_terminal_sha = constants.FORTY_FOURTH_TERMINAL
    elif native_cleanup and previous["schema"] == 42:
        bootstrap_sha, generation = constants.FORTY_THIRD_BOOTSTRAP, 42
        source, run_id, reusable, job = (constants.FORTY_THIRD_MAIN, constants.FORTY_THIRD_RUN,
                                        constants.FORTY_SECOND_SUCCESSOR_REUSABLE, constants.FORTY_THIRD_CHECKS[0])
        lease_id, archive_sha = constants.FORTY_THIRD_LEASE, constants.FORTY_THIRD_ARCHIVE
        native_terminal_sha = constants.FORTY_THIRD_TERMINAL
    elif native_cleanup and previous["schema"] == 40:
        bootstrap_sha, generation = constants.FORTY_FIRST_BOOTSTRAP, 40
        source, run_id, reusable, job = (constants.FORTY_FIRST_MAIN, constants.FORTY_FIRST_RUN,
                                        constants.FORTIETH_SUCCESSOR_REUSABLE, constants.FORTY_FIRST_CHECKS[0])
        lease_id, archive_sha = constants.FORTY_FIRST_LEASE, constants.FORTY_FIRST_ARCHIVE
        native_terminal_sha = constants.FORTY_FIRST_TERMINAL
    elif native_cleanup and previous["schema"] == 37:
        bootstrap_sha, generation = constants.THIRTY_EIGHTH_BOOTSTRAP, 37
        source, run_id, reusable, job = (constants.THIRTY_EIGHTH_MAIN, constants.THIRTY_EIGHTH_RUN,
                                        constants.THIRTY_SEVENTH_SUCCESSOR_REUSABLE, constants.THIRTY_EIGHTH_CHECKS[0])
        lease_id, archive_sha = constants.THIRTY_EIGHTH_LEASE, constants.THIRTY_EIGHTH_ARCHIVE
        native_terminal_sha = constants.THIRTY_EIGHTH_TERMINAL
    elif native_cleanup and previous["schema"] == 33:
        bootstrap_sha, generation = constants.THIRTY_FOURTH_BOOTSTRAP, 33
        source, run_id, reusable, job = (constants.THIRTY_FOURTH_MAIN, constants.THIRTY_FOURTH_RUN,
                                        constants.THIRTY_THIRD_SUCCESSOR_REUSABLE, constants.THIRTY_FOURTH_CHECKS[0])
        lease_id, archive_sha = constants.THIRTY_FOURTH_LEASE, constants.THIRTY_FOURTH_ARCHIVE
        native_terminal_sha = constants.THIRTY_FOURTH_TERMINAL
    elif native_cleanup and previous["schema"] == 32:
        bootstrap_sha, generation = constants.THIRTY_THIRD_BOOTSTRAP, 32
        source, run_id, reusable, job = (constants.THIRTY_THIRD_MAIN, constants.THIRTY_THIRD_RUN,
                                        constants.THIRTY_SECOND_SUCCESSOR_REUSABLE, constants.THIRTY_THIRD_CHECKS[0])
        lease_id, archive_sha = constants.THIRTY_THIRD_LEASE, constants.THIRTY_THIRD_ARCHIVE
        native_terminal_sha = constants.THIRTY_THIRD_TERMINAL
    elif native_cleanup and previous["schema"] == 30:
        bootstrap_sha, generation = constants.THIRTY_FIRST_BOOTSTRAP, 30
        source, run_id, reusable, job = (constants.THIRTY_FIRST_MAIN, constants.THIRTY_FIRST_RUN,
                                        constants.THIRTIETH_SUCCESSOR_REUSABLE, constants.THIRTY_FIRST_CHECKS[0])
        lease_id, archive_sha = constants.THIRTY_FIRST_LEASE, constants.THIRTY_FIRST_ARCHIVE
        native_terminal_sha = constants.THIRTY_FIRST_TERMINAL
    elif native_cleanup and previous["schema"] == 25:
        bootstrap_sha, generation = constants.TWENTY_SIXTH_BOOTSTRAP, 25
        source, run_id, reusable, job = (
            constants.TWENTY_SIXTH_MAIN, constants.TWENTY_SIXTH_RUN,
            constants.TWENTY_FIFTH_SUCCESSOR_REUSABLE, constants.TWENTY_SIXTH_CHECKS[0])
        lease_id, archive_sha = constants.TWENTY_SIXTH_LEASE, constants.TWENTY_SIXTH_ARCHIVE
        native_terminal_sha = constants.TWENTY_SIXTH_TERMINAL
    elif native_cleanup and previous["schema"] == 24:
        bootstrap_sha, generation = constants.TWENTY_FIFTH_BOOTSTRAP, 24
        source, run_id, reusable, job = (constants.TWENTY_FIFTH_MAIN, constants.TWENTY_FIFTH_RUN,
                                        constants.TWENTY_FOURTH_SUCCESSOR_REUSABLE, constants.TWENTY_FIFTH_CHECKS[0])
        lease_id, archive_sha = constants.TWENTY_FIFTH_LEASE, constants.TWENTY_FIFTH_ARCHIVE
        native_terminal_sha = constants.TWENTY_FIFTH_TERMINAL
    elif native_cleanup:
        bootstrap_sha, generation = constants.TWENTY_THIRD_BOOTSTRAP, 22
        source, run_id, reusable, job = (constants.TWENTY_THIRD_MAIN, constants.TWENTY_THIRD_RUN,
                                        constants.TWENTY_SECOND_SUCCESSOR_REUSABLE, constants.TWENTY_THIRD_CHECKS[0])
        lease_id, archive_sha = constants.TWENTY_THIRD_LEASE, constants.TWENTY_THIRD_ARCHIVE
        native_terminal_sha = constants.TWENTY_THIRD_TERMINAL
    else:
        bootstrap_sha, generation = constants.TWENTY_SECOND_BOOTSTRAP, 21
        source, run_id, reusable, job = (constants.TWENTY_SECOND_MAIN, constants.TWENTY_SECOND_RUN,
                                        constants.NINETEENTH_SUCCESSOR_REUSABLE, constants.TWENTY_SECOND_CHECKS[0])
        lease_id, archive_sha = constants.TWENTY_SECOND_LEASE, constants.TWENTY_SECOND_ARCHIVE
    ref = retirement["original_bootstrap"]
    old = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(old.value)
    bank = retirement["original_bank"]
    require(old.sha256 == bootstrap_sha and old.file_stamp[:2] == (ref["device"], ref["inode"])
            and qualified is not None and qualified[0]["schema"] == generation and qualified[1] == previous
            and old.value["ledger_path"] == bank["path"] != successor_bank, "continuation-twenty-second-bootstrap")
    descriptor = qualified[0]["successor"]
    require((descriptor["source_sha"], descriptor["run_id"], descriptor["reusable_sha"]) ==
            (source, run_id, reusable),
            "continuation-twenty-second-native-origin")
    entries = retirement["entries"]
    _, configuration, sealed = _retired_original_entries(old, entries, source, reusable, run_id, job,
                                                         revalidating=True)
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selector = sealed["invocation"]["selector"]
    if broker_timeout:
        require(selector == operating_cells.selector("broker-cancel"), "continuation-c60-broker-timeout-selector")
    elif operating_failure or operating_observer or operating_stop or operating_result:
        require(selector == operating_cells.selector("failure"), "continuation-c60-operating-closed-selector")
    config, _, _ = preparation._config(configuration.preparation_config_path, configuration.preparation_config_sha256)
    closure = None
    if not native_cleanup:
        ref = retirement["closure"]
        proof, raw, closure_stamp = installation._file(ref["path"], MAX_POLICY, private=True, keep=True)
        closure = identity.decode_json(raw)
        require(proof.sha256 == ref["sha256"] and raw == ledger.canonical(closure)
                and closure["state"] == "closed" and closure["fixed_wait_seconds"] == 0 and closure["test_pass"] is False
                and closure["archive_sha256"] == archive_sha
                and closure["approval_sha256"] == constants.TWENTY_SECOND_REAUTHORIZATION
                and closure["closed_record_sha256"] == constants.TWENTY_SECOND_CLOSED_RECORD,
                "continuation-twenty-second-closure-receipt")
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]), ledger.Ledger(
            bank["path"], clock=time.time) as store:
        state_path = str(store.path / "state.json")
        before, _, stamp = installation._file(state_path, MAX_POLICY, private=True)
        require(before.sha256 == bank["state_file_sha256"] and store.lease_ids() == (lease_id,),
                "continuation-twenty-second-bank")
        record = store.read(lease_id)
        terminal = record["native_terminal"]
        require(ledger.digest(record) == retirement["closed_record_sha256"] and record["state"] == "closed"
                and terminal["conclusion"] == ("success" if execution_succeeded or operating_observer or operating_result
                                                 else "failure"),
                "continuation-closed-vm-record")
        if final_observer_failed:
            from . import operating_custody

            require(record.get("custody") is None
                    and record["upload_verification"]["state"] == record["upload_transport"]["state"] == "verified",
                    "continuation-c60-acceptance-final-observer-upload")
            payload = operating_custody.final_receipt_payload(
                registry, selector, store, lease_id, config.signing_public_key.hex(),
                issued_at=record["closed_at"])
            require((payload["profile"], payload["scenario"], payload["target"])
                    == ("application_acceptance", "keycloak-application-acceptance", "ubuntu-24.04")
                    and payload["artifact"] == latest_closed["uploaded_artifact"]
                    and record["owned_instance"]["uuid"] == latest_closed["instance_uuid"],
                    "continuation-c60-acceptance-final-observer-binding")
        elif successful or successful_acceptance:
            from . import operating_custody, signed_context

            if successful_acceptance:
                reason, profile, scenario = ("continuation-c60-successful-acceptance", "application_acceptance",
                                             "keycloak-application-acceptance")
            else:
                reason, profile, scenario = "continuation-c60-successful-heavy", "heavy", "keycloak-heavy"
            envelope = latest_closed["final_receipt"]
            require(record.get("custody") is None
                    and record["upload_verification"]["state"] == record["upload_transport"]["state"] == "verified",
                    reason + "-upload")
            payload = operating_custody.final_receipt_payload(
                registry, selector, store, lease_id, config.signing_public_key.hex(),
                issued_at=envelope["receipt"]["issued_at"])
            signed_context.verify_final_receipt(envelope, payload, config.signing_public_key)
            require((payload["profile"], payload["scenario"], payload["target"])
                    == (profile, scenario, "ubuntu-24.04"), reason + "-profile")
        else:
            require(record["owned_instance"]["uuid"] == record["custody"]["instance_uuid"],
                    "continuation-closed-vm-record")
            if operating_failure or operating_observer or operating_stop or operating_result or broker_timeout:
                require(record["owned_instance"]["uuid"] == latest_closed["instance_uuid"],
                        "continuation-c60-operating-closed-uuid")
        if closure is None:
            policy = store.read_policy(record["policy_sha256"])
            require(ledger.digest(terminal) == native_terminal_sha
                    and (terminal["run_id"], terminal["job_id"], terminal["source_sha"], terminal["run_attempt"])
                        == (run_id, job, source, 1)
                    and policy["retention_seconds"] == 0 and ledger.G06_NO_WAIT_MARKER in policy,
                    "continuation-twenty-third-native-cleanup")
        else:
            require(closure["lease"] == lease_id and closure["job_id"] == job and closure["run_id"] == run_id
                    and closure["instance_uuid"] == record["owned_instance"]["uuid"]
                    and closure["closed_at"] == record["closed_at"]
                    and closure["native_terminal_sha256"] == ledger.digest(terminal),
                    "continuation-twenty-second-closed-binding")
        ledger.Ledger._cleanup_complete(list(record["effects"].values()))
        ledger.Ledger._owned_instance_deleted(record)
        if latest_closed is not None:
            require(stamp[:2] == (bank["state_file_device"], bank["state_file_inode"])
                    and terminal["check_run_id"] == job and terminal["controller_sha"] == reusable
                    and (execution_succeeded or not {"capture_receipt_sha256", "upload_verification",
                                             "uploaded_evidence", "upload_transport"} & record.keys()),
                    "continuation-c60-closed-vm-terminal")
            (creator,) = [row for row in record["effects"].values()
                          if row["operation"] == "fence-create" and row["state"] == "verified"]
            ifindex = engine._integer(creator["fence"]["host_ifindex"])
            require(ifindex == latest_closed["host_ifindex"], "continuation-c60-closed-vm-fence")
            if type(successor) is not _BoundSuccessor:
                successor = _BoundSuccessor(ledger.canonical(successor), _RetainedHostGate(
                    canonical_record=ledger.canonical(record), source_identity=(run_id, source, reusable),
                    lease_id=lease_id, host_ifindex=ifindex))
        owner = cell_contract.owned_cell_for_cleanup(registry, selector, store, lease_id)
        if not execution_succeeded:
            archive = startup_retirement._post_engine_archive_path(owner)
            if latest_closed is not None:
                require(str(archive) == latest_closed["private_archive"]["path"], "continuation-c60-closed-vm-archive-path")
            with startup_retirement._post_engine_evidence_quota(config, archive):
                _, raw, _ = installation._file(str(archive / "manifest.json"), 32768, private=True, keep=True)
                manifest = identity.decode_json(raw)
                kind = "custody-failure" if native_cleanup else "post-engine-failure"
                require(manifest["lease_id"] == lease_id and manifest["kind"] == kind,
                        "continuation-closed-vm-archive-binding")
                startup_retirement._verify_post_engine_archive(archive, manifest, archive_sha)
        target = owner.incus
        certificate = owner.creator_targets["certificate-create"].removeprefix("certificate:")
        admin = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path, target["project"],
            target["network"], "default", target["pool"], (certificate,), target["instance"]))
        cleanup = incus_mutation.RootIncusCleanup(admin, owner, store)
        data = identity.decode_json(owner.engine_descriptor_bytes)
        net_policy = network_fence._bound_policy(config.network_fence_policy_path, config.network_fence_policy_sha256, config)
        for _ in range(2):
            observed = cleanup.closed_absence_snapshot()
            require(set(observed) == {"project", "bridge", "profile"}
                    and all(row["state"] == "absent_observed" for row in observed.values())
                    and (closure is None or ledger.digest(observed) == closure["absence_sha256"])
                    and all(row.get("project") != target["project"] for row in admin.pool_volumes()),
                    "continuation-twenty-second-incus-absence")
            removed = network_fence._removed_observed(net_policy, owner, record)
            _twelfth_host_fence(config, removed["host_ifindex"], successor_bank, successor, original_lease=lease_id)
            cleanup_storage._absent([data["engine"]["storage_root"], data["engine"]["runroot"],
                                     data["output_path"], data["context_path"]])
            engine_executor._slice_inactive(lease_id)
        after, _, after_stamp = installation._file(state_path, MAX_POLICY, private=True)
        require((after, after_stamp) == (before, stamp) and store.read(lease_id) == record
                and (closure is None or installation._file(ref["path"], MAX_POLICY, private=True)[::2]
                     == (proof, closure_stamp)),
                "continuation-twenty-second-original-drift")
    if latest_closed is not None:
        return successor


def _require_pre_engine_volume_absence(admin, project):
    require(all(type(row.get("project")) is str and row["project"] != project for row in admin.pool_volumes()),
            "continuation-c60-acceptance-pre-engine-volumes")


def _revalidate_closed_broker_and_expiry(origin, previous, successor_bank, successor):
    """Revalidate both closed leases and the shared original run snapshot."""
    from . import cleanup_storage, engine_executor, finalization, incus_admin, incus_mutation
    from . import network_fence, startup_retirement

    ref, bank = origin["original_bootstrap"], origin["original_bank"]
    old = load_bootstrap(ref["path"], ref["sha256"])
    descriptor, qualification, _, _ = _continuation_receipt(old.value)
    original = descriptor["successor"]
    run = operating_cells.C60_BROKER_AND_EXPIRY_RUN
    source = operating_cells.C60_BROKER_AND_EXPIRY_MAIN
    reusable = operating_cells.C60_BROKER_TIMEOUT_SUCCESSOR_REUSABLE
    broker_job, _, expiry_job, _, _ = operating_cells.C60_BROKER_AND_EXPIRY_CHECKS
    reason = "continuation-c60-broker-and-expiry"
    require(old.sha256 == operating_cells.C60_BROKER_AND_EXPIRY_BOOTSTRAP
            and old.file_stamp[:2] == (ref["device"], ref["inode"]) and descriptor["schema"] == 57
            and ledger.digest(descriptor) == origin["previous_descriptor_sha256"] and qualification == previous
            and (original["run_id"], original["source_sha"], original["reusable_sha"]) == (run, source, reusable)
            and old.value["ledger_path"] == bank["path"] != successor_bank, reason + "-origin")
    broker, expiry = (origin["cases"][case] for case in ("broker-cancel", "expiry-controller-loss"))
    require(origin["entries"]["broker-cancel"]["intake"] == origin["entries"]["expiry-controller-loss"]["intake"],
            reason + "-shared-intake")
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]), ledger.Ledger(
            bank["path"], clock=time.time) as store:
        target_fd = installation._open_directory(successor_bank)
        try:
            target_bank = os.fstat(target_fd)
            require((target_bank.st_dev, target_bank.st_ino) != (bank["device"], bank["inode"]), reason + "-bank-alias")
        finally:
            os.close(target_fd)
        path = str(store.path / "state.json")
        before, _, stamp = installation._file(path, MAX_POLICY, private=True)
        require((before.sha256, *stamp[:2]) == (bank["state_file_sha256"], bank["state_file_device"],
                bank["state_file_inode"]) and set(store.lease_ids()) == {broker["lease"], expiry["lease"]},
                reason + "-bank")
        records = {}
        current = successor
        # The newer expiry grant was withdrawn last and owns the common zero-allow marker.
        for case, job, pinned, result in (("expiry-controller-loss", expiry_job, expiry, "failure"),
                                            ("broker-cancel", broker_job, broker, "success")):
            _, configuration, sealed = _retired_original_entries(
                old, origin["entries"][case], source, reusable, run, job, revalidating=True, intake_job_id=broker_job)
            registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
            selector = operating_cells.selector(case)
            require(sealed["invocation"]["selector"] == selector and registry.select(selector).ledger_path == bank["path"],
                    reason + "-cell")
            config, _, _ = preparation._config(configuration.preparation_config_path,
                                                configuration.preparation_config_sha256)
            lease_id = pinned["lease"]
            record = records[lease_id] = store.read(lease_id)
            terminal = record["native_terminal"]
            policy = store.read_policy(record["policy_sha256"])
            require(record["state"] == "closed" and ledger.digest(record) == pinned["record_sha256"]
                    and ledger.G06_NO_WAIT_MARKER in policy and policy["retention_seconds"] == 0
                    and (terminal["run_id"], terminal["job_id"], terminal["check_run_id"], terminal["source_sha"],
                         terminal["controller_sha"], terminal["run_attempt"], terminal["conclusion"])
                    == (run, job, job, source, reusable, 1, result), reason + "-terminal")
            ledger.Ledger._cleanup_complete(list(record["effects"].values()))
            if case == "expiry-controller-loss":
                startup_retirement.published_pre_engine_failure(record)
                archive = finalization.RootFinalizer._pre_vm_archive(store, lease_id, record)
                require(archive == (pinned["archive_path"], pinned["archive_sha256"])
                        and startup_retirement.readback_confirmed(
                            archive[0], lease_id, record, record["partial_preparation_custody"]["pre_vm_retirement"]),
                        reason + "-expiry-archive")
                owner = cell_contract.partial_preparation_owner(registry, selector, store, lease_id)
            else:
                require(record["owned_instance"]["uuid"] == record["custody"]["instance_uuid"]
                        and record["cancel_reason"] == "cancelled", reason + "-broker-cancellation")
                ledger.Ledger._owned_instance_deleted(record)
                owner = cell_contract.owned_cell_for_cleanup(registry, selector, store, lease_id)
                archive = startup_retirement._post_engine_archive_path(owner)
                with startup_retirement._post_engine_evidence_quota(config, archive):
                    _, raw, _ = installation._file(str(archive / "manifest.json"), 32768, private=True, keep=True)
                    manifest = identity.decode_json(raw)
                    require((manifest["lease_id"], manifest["kind"]) == (lease_id, "custody-failure"),
                            reason + "-broker-archive")
                    startup_retirement._verify_post_engine_archive(archive, manifest, pinned["archive_sha256"])
            target = owner.incus
            fingerprint = owner.creator_targets["certificate-create"].removeprefix("certificate:")
            admin = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path, target["project"],
                target["network"], "default", target["pool"], (fingerprint,), target.get("instance")))
            net_policy = network_fence._bound_policy(config.network_fence_policy_path,
                                                     config.network_fence_policy_sha256, config)
            ifindex = network_fence._removed_observed(net_policy, owner, record)["host_ifindex"]
            if case == "expiry-controller-loss":
                current = _BoundSuccessor(ledger.canonical(successor), _RetainedHostGate(
                    canonical_record=ledger.canonical(record), source_identity=(run, source, reusable),
                    lease_id=lease_id, host_ifindex=ifindex))
            for _ in range(2):
                if case == "expiry-controller-loss":
                    _closed_preparation_absence(configuration, owner, store)
                else:
                    cleanup = incus_mutation.RootIncusCleanup(admin, owner, store)
                    observed = cleanup.closed_absence_snapshot()
                    require(set(observed) == {"project", "bridge", "profile"}
                            and all(row["state"] == "absent_observed" for row in observed.values()),
                            reason + "-broker-absence")
                    data = identity.decode_json(owner.engine_descriptor_bytes)
                    cleanup_storage._absent([data["engine"]["storage_root"], data["engine"]["runroot"],
                                             data["output_path"], data["context_path"]])
                _require_pre_engine_volume_absence(admin, target["project"])
                require(network_fence._removed_observed(net_policy, owner, record)["host_ifindex"] == ifindex,
                        reason + "-removed-veth-drift")
                engine_executor._slice_inactive(lease_id)
                _twelfth_host_fence(config, ifindex, successor_bank, current, original_lease=lease_id)
        require(installation._file(path, MAX_POLICY, private=True)[::2] == (before, stamp)
                and all(store.read(lease) == record for lease, record in records.items()), reason + "-drift")
    return current


def _revalidate_closed_acceptance_pre_engine(closed, previous, successor_bank, successor):
    """Re-open the archived failure before engine entry and confirm continuing absence."""
    from . import engine_executor, finalization, incus_admin, network_fence, startup_retirement

    operating_cells.validate_c60_closed_acceptance_pre_engine(closed)
    retirement = closed["retirement"]
    ref, bank = retirement["original_bootstrap"], retirement["original_bank"]
    old = load_bootstrap(ref["path"], ref["sha256"])
    descriptor, qualification, _, _ = _continuation_receipt(old.value)
    run = operating_cells.C60_ACCEPTANCE_PRE_ENGINE_RUN
    job = operating_cells.C60_ACCEPTANCE_PRE_ENGINE_CHECKS[0]
    source = operating_cells.C60_ACCEPTANCE_PRE_ENGINE_MAIN
    reusable = operating_cells.FIFTY_SEVENTH_SUCCESSOR_REUSABLE
    original = descriptor["successor"]
    require(old.sha256 == operating_cells.C60_ACCEPTANCE_PRE_ENGINE_BOOTSTRAP
            and old.file_stamp[:2] == (ref["device"], ref["inode"]) and descriptor["schema"] == 57
            and qualification == previous and (original["run_id"], original["source_sha"], original["reusable_sha"])
            == (run, source, reusable) and old.value["ledger_path"] == bank["path"] != successor_bank,
            "continuation-c60-acceptance-pre-engine-bootstrap")
    _, configuration, sealed = _retired_original_entries(old, retirement["entries"], source, reusable, run, job,
                                                         revalidating=True)
    selector = sealed["invocation"]["selector"]
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    require(registry.select(selector).ledger_path == bank["path"], "continuation-c60-acceptance-pre-engine-bank")
    config, _, _ = preparation._config(configuration.preparation_config_path, configuration.preparation_config_sha256)
    lease_id = closed["lease_id"]
    path = str(Path(bank["path"]) / "state.json")
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]), ledger.Ledger(
            bank["path"], clock=time.time) as store:
        fd = installation._open_directory(successor_bank)
        try:
            target_bank = os.fstat(fd)
            require((target_bank.st_dev, target_bank.st_ino) != (bank["device"], bank["inode"]),
                    "continuation-c60-acceptance-pre-engine-bank-alias")
        finally:
            os.close(fd)
        before, _, stamp = installation._file(path, MAX_POLICY, private=True)
        require((before.sha256, *stamp[:2]) == (bank["state_file_sha256"], bank["state_file_device"],
                bank["state_file_inode"]) and store.lease_ids() == (lease_id,), "continuation-c60-acceptance-pre-engine-bank")
        record = store.read(lease_id)
        terminal = record["native_terminal"]
        require(record["state"] == "closed" and ledger.digest(record) == retirement["closed_record_sha256"]
                and record["closed_at"] == retirement["closed_at"] <= time.time()
                and ledger.digest(terminal) == closed["native_terminal_sha256"]
                and (terminal["run_id"], terminal["job_id"], terminal["check_run_id"], terminal["source_sha"],
                     terminal["controller_sha"], terminal["run_attempt"], terminal["conclusion"])
                == (run, job, job, source, reusable, 1, "failure")
                and "upload_transport" not in record, "continuation-c60-acceptance-pre-engine-terminal")
        startup_retirement.published_pre_engine_failure(record)
        policy = store.read_policy(record["policy_sha256"])
        require(ledger.G06_NO_WAIT_MARKER in policy and policy["retention_seconds"] == 0,
                "continuation-c60-acceptance-pre-engine-policy")
        ledger.Ledger._cleanup_complete(list(record["effects"].values()))
        archive = closed["private_archive"]
        locator = finalization.RootFinalizer._pre_vm_archive(store, lease_id, record)
        retirement_proof = record["partial_preparation_custody"]["pre_vm_retirement"]
        require(locator == (archive["path"], archive["sha256"]) and startup_retirement.readback_confirmed(
                archive["path"], lease_id, record, retirement_proof),
                "continuation-c60-acceptance-pre-engine-archive")
        owner = cell_contract.partial_preparation_owner(registry, selector, store, lease_id)
        target = owner.incus
        admin = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path, target["project"],
            target["network"], "default", target["pool"], ()))
        net_policy = network_fence._bound_policy(config.network_fence_policy_path, config.network_fence_policy_sha256, config)
        ifindex = closed["host_ifindex"]
        current = successor
        if type(current) is not _BoundSuccessor:
            current = _BoundSuccessor(ledger.canonical(current), _RetainedHostGate(
                canonical_record=ledger.canonical(record), source_identity=(run, source, reusable),
                lease_id=lease_id, host_ifindex=ifindex))
        for _ in range(2):
            _closed_preparation_absence(configuration, owner, store)
            _require_pre_engine_volume_absence(admin, target["project"])
            require(network_fence._removed_observed(net_policy, owner, record)["host_ifindex"] == ifindex,
                    "continuation-c60-acceptance-pre-engine-resources")
            engine_executor._slice_inactive(lease_id)
            _twelfth_host_fence(config, ifindex, successor_bank, current, original_lease=lease_id)
        require(installation._file(path, MAX_POLICY, private=True)[::2] == (before, stamp)
                and store.read(lease_id) == record, "continuation-c60-acceptance-pre-engine-drift")
    return current


def _revalidate_forty_ninth_failed_delivery(failed, previous, successor_bank, successor, *,
                                            current_successor=None):
    """Consume the closed C49 delivery failure without replaying its effects."""
    from . import operating_custody, startup_retirement

    require(current_successor is None or type(current_successor) is _BoundSuccessor,
            "continuation-forty-ninth-current-host-gate-binding")
    operating_cells.validate_forty_ninth_failed_delivery(failed)
    origin = failed["origin"]
    ref, bank, expected = origin["bootstrap"], origin["bank"], origin["lease"]
    old = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(old.value)
    require(old.file_stamp[:2] == (ref["device"], ref["inode"])
            and qualified is not None and qualified[0]["schema"] == 48
            and qualified[1] == previous
            and qualified[0]["successor"]["source_sha"] == operating_cells.FORTY_NINTH_MAIN
            and qualified[0]["successor"]["run_id"] == operating_cells.FORTY_NINTH_RUN
            and qualified[0]["successor"]["reusable_sha"] == operating_cells.FORTY_NINTH_REUSABLE
            and old.value["ledger_path"] == bank["path"] != successor_bank,
            "continuation-forty-ninth-original-bootstrap")
    current = installation._open_directory(successor_bank)
    try:
        current_stamp = os.fstat(current)
        require((current_stamp.st_dev, current_stamp.st_ino) != (bank["device"], bank["inode"]),
                "continuation-forty-ninth-bank-alias")
    finally:
        os.close(current)

    entries = origin["entries"]
    _, configuration, sealed = _retired_original_entries(
        old, entries, operating_cells.FORTY_NINTH_MAIN,
        operating_cells.FORTY_NINTH_REUSABLE,
        operating_cells.FORTY_NINTH_RUN, operating_cells.FORTY_NINTH_CHECKS[0],
        revalidating=True)
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selector = sealed["invocation"]["selector"]
    config, _, _ = preparation._config(configuration.preparation_config_path,
                                        configuration.preparation_config_sha256)

    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]), ledger.Ledger(
            bank["path"], clock=time.time) as store:
        state_path = str(store.path / "state.json")
        before, _, state_stamp = installation._file(state_path, MAX_POLICY, private=True)
        require(before.sha256 == bank["state_file_sha256"]
                and state_stamp[:2] == (bank["state_file_device"], bank["state_file_inode"])
                and store.lease_ids() == (expected["id"],),
                "continuation-forty-ninth-original-bank")
        record = store.read(expected["id"])
        terminal = record["native_terminal"]
        operating_custody._terminal_record(terminal, record)
        terminal_projection = {key: terminal[key] for key in (
            "run_id", "job_id", "check_run_id", "conclusion", "native_sha256", "observed_at")}
        require(ledger.digest(record) == expected["closed_record_sha256"]
                and record["state"] == expected["state"] == "closed"
                and record["cell_sha256"] == expected["cell_sha256"]
                and terminal["run_id"] == operating_cells.FORTY_NINTH_RUN
                and terminal["run_attempt"] == 1
                and terminal["job_id"] == terminal["check_run_id"] == operating_cells.FORTY_NINTH_CHECKS[0]
                and terminal["source_sha"] == operating_cells.FORTY_NINTH_MAIN
                and terminal["controller_sha"] == operating_cells.FORTY_NINTH_REUSABLE
                and terminal["conclusion"] == "failure"
                and ledger.digest(terminal_projection) == expected["native_terminal_sha256"]
                and terminal["native_sha256"] == expected["native_sha256"],
                "continuation-forty-ninth-original-terminal")
        require(len(record["effects"]) == expected["effect_count"]
                and all(row["state"] == "verified" for row in record["effects"].values()),
                "continuation-forty-ninth-original-effects")
        ledger.Ledger._cleanup_complete(list(record["effects"].values()))
        ledger.Ledger._owned_instance_deleted(record)
        paired = sum(1 for row in record["effects"].values()
                     if row["operation"] in ledger.CREATES
                     and any(other["operation"] == ledger.CREATES[row["operation"]]
                             and other["target"] == row["target"] and other["state"] == "verified"
                             for other in record["effects"].values()))
        require(paired == expected["cleanup_pair_count"],
                "continuation-forty-ninth-cleanup-pairs")
        starts = [row for row in record["effects"].values() if row["operation"] == "engine-start"]
        require(len(starts) == 1, "continuation-forty-ninth-engine-start")
        start = starts[0]
        expected_engine = expected["engine_start"]
        require(ledger.digest(start["engine_capture"]) == expected_engine["capture_sha256"]
                and ledger.digest(start["engine_exit"]) == expected_engine["exit_sha256"]
                and start["evidence_sha256"] == expected_engine["evidence_sha256"]
                and start["engine_exit"]["exit_code"] == expected_engine["exit_code"] == 0
                and start["engine_exit"]["signal"] is expected_engine["signal"] is None,
                "continuation-forty-ninth-engine-result")
        upload = expected["upload_state"]
        upload_fields = ("capture_receipt_sha256", "upload_verification",
                         "uploaded_evidence", "upload_transport")
        require(upload["custody_present"] is True
                and "custody" in record and type(record["custody"]) is dict
                and all(upload[key] is None and key not in record for key in upload_fields),
                "continuation-forty-ninth-before-capture-and-upload")

        owner = cell_contract.owned_cell_for_cleanup(
            registry, selector, store, operating_cells.FORTY_NINTH_LEASE)
        archive = startup_retirement._post_engine_archive_path(owner)
        manifest_sha256 = failed["private_archive"]["manifest_sha256"]
        with startup_retirement._post_engine_evidence_quota(config, archive):
            _, raw, _ = installation._file(str(archive / "manifest.json"), 32768, private=True, keep=True)
            manifest = identity.decode_json(raw)
            require(raw == ledger.canonical(manifest)
                    and manifest["kind"] == "custody-failure"
                    and manifest["lease_id"] == operating_cells.FORTY_NINTH_LEASE,
                    "continuation-forty-ninth-private-archive")
            startup_retirement._verify_post_engine_archive(archive, manifest, manifest_sha256)

        creators = [row for row in record["effects"].values()
                    if row["operation"] == "fence-create" and row["state"] == "verified"
                    and "fence" in row]
        require(len(creators) == 1, "continuation-forty-ninth-host-gate")
        retained = _RetainedHostGate(
            canonical_record=ledger.canonical(record),
            source_identity=(operating_cells.FORTY_NINTH_RUN,
                             operating_cells.FORTY_NINTH_MAIN,
                             operating_cells.FORTY_NINTH_REUSABLE),
            lease_id=operating_cells.FORTY_NINTH_LEASE,
            host_ifindex=engine._integer(creators[0]["fence"]["host_ifindex"]),
        )
        bound_successor = _BoundSuccessor(ledger.canonical(successor), retained)

        _revalidate_forty_ninth_absence(
            config, registry, selector, store, record, successor_bank, bound_successor,
            current_successor=current_successor)
        after, _, after_stamp = installation._file(state_path, MAX_POLICY, private=True)
        require((after, after_stamp) == (before, state_stamp)
                and store.read(operating_cells.FORTY_NINTH_LEASE) == record,
                "continuation-forty-ninth-original-drift")
    require(load_bootstrap(old.path, old.sha256) == old,
            "continuation-forty-ninth-bootstrap-drift")
    return bound_successor if current_successor is None else current_successor


def _revalidate_forty_ninth_absence(config, registry, selector, store, record,
                                    successor_bank, successor, *, current_successor=None):
    """Freshly prove the exact old C49 scope absent twice; never mutate it."""
    from . import cleanup_storage, engine_executor, incus_admin, incus_mutation, network_fence

    require(type(successor) is _BoundSuccessor,
            "continuation-forty-ninth-host-gate-binding")
    live_successor = successor if current_successor is None else current_successor
    require(type(live_successor) is _BoundSuccessor,
            "continuation-forty-ninth-current-host-gate-binding")
    owner = cell_contract.owned_cell_for_cleanup(
        registry, selector, store, operating_cells.FORTY_NINTH_LEASE)
    target = owner.incus
    certificate = owner.creator_targets["certificate-create"].removeprefix("certificate:")
    admin = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(
        config.incus_socket_path, target["project"], target["network"], "default", target["pool"],
        (certificate,), target["instance"]))
    cleanup = incus_mutation.RootIncusCleanup(admin, owner, store)
    data = identity.decode_json(owner.engine_descriptor_bytes)
    net_policy = network_fence._bound_policy(
        config.network_fence_policy_path, config.network_fence_policy_sha256, config)
    for _ in range(2):
        observed = {kind: cleanup.readback(kind) for kind in ("project", "bridge", "profile")}
        require(all(row["state"] == "absent_observed" for row in observed.values())
                and cleanup.certificates_absent()
                and all(row.get("project") != target["project"] for row in admin.pool_volumes()),
                "continuation-forty-ninth-incus-absence")
        removed = network_fence._removed_observed(net_policy, owner, record)
        require(removed["host_ifindex"] == successor.retained_host_gate.host_ifindex,
                "continuation-forty-ninth-host-gate")
        _twelfth_host_fence(config, removed["host_ifindex"], successor_bank, live_successor,
                            original_lease=operating_cells.FORTY_NINTH_LEASE)
        cleanup_storage._absent([data["engine"]["storage_root"], data["engine"]["runroot"],
                                 data["output_path"], data["context_path"]])
        engine_executor._slice_inactive(operating_cells.FORTY_NINTH_LEASE)


def _require_fifty_fifth_successor_bank(path, previous_bank, successor):
    """Prove the staged bank is distinct and contains only the exact successor."""
    directory = installation._open_directory(path)
    try:
        stamp = os.fstat(directory)
        require((stamp.st_dev, stamp.st_ino) !=
                (previous_bank["device"], previous_bank["inode"]),
                "continuation-fifty-fifth-bank-alias")
    finally:
        os.close(directory)
    _require_continuation_bank(path, successor)


def _revalidate_fifty_fifth_failed_delivery(failed, previous, successor_bank, successor, *, current_successor=None):
    """Consume the closed C55 delivery failure without replaying its effects."""
    from . import operating_custody, startup_retirement

    operating_cells.validate_fifty_fifth_failed_delivery(failed)
    origin = failed["origin"]
    ref, bank, expected = origin["bootstrap"], origin["bank"], origin["lease"]
    _require_fifty_fifth_successor_bank(successor_bank, bank, successor)
    old = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(old.value)
    require(old.file_stamp[:2] == (ref["device"], ref["inode"])
            and qualified is not None and qualified[0]["schema"] == 54
            and qualified[1] == previous
            and qualified[0]["successor"]["source_sha"] == operating_cells.FIFTY_FIFTH_MAIN
            and qualified[0]["successor"]["run_id"] == operating_cells.FIFTY_FIFTH_RUN
            and qualified[0]["successor"]["reusable_sha"] == operating_cells.FIFTY_FIFTH_REUSABLE
            and old.value["ledger_path"] == bank["path"] != successor_bank,
            "continuation-fifty-fifth-original-bootstrap")

    entries = origin["entries"]
    _, configuration, sealed = _retired_original_entries(
        old, entries, operating_cells.FIFTY_FIFTH_MAIN,
        operating_cells.FIFTY_FIFTH_REUSABLE,
        operating_cells.FIFTY_FIFTH_RUN, operating_cells.FIFTY_FIFTH_CHECKS[0],
        revalidating=True)
    registry = policy_registry.load_registry(configuration.registry_path,
                                               configuration.registry_sha256)
    selector = sealed["invocation"]["selector"]
    config, _, _ = preparation._config(configuration.preparation_config_path,
                                        configuration.preparation_config_sha256)

    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]), ledger.Ledger(
            bank["path"], clock=time.time) as store:
        state_path = str(store.path / "state.json")
        before, _, state_stamp = installation._file(state_path, MAX_POLICY, private=True)
        with store._transaction(read_only=True) as bank_state:
            require(bank_state["generation"] == bank["generation"]
                    and set(bank_state["leases"]) == {expected["id"]},
                    "continuation-fifty-fifth-original-bank-generation")
        require(before.sha256 == bank["state_file_sha256"]
                and state_stamp[:2] == (bank["state_file_device"], bank["state_file_inode"])
                and store.lease_ids() == (expected["id"],),
                "continuation-fifty-fifth-original-bank")
        record = store.read(expected["id"])
        terminal = record["native_terminal"]
        operating_custody._terminal_record(terminal, record)
        terminal_projection = {key: terminal[key] for key in (
            "run_id", "job_id", "check_run_id", "conclusion", "native_sha256", "observed_at")}
        require(ledger.digest(record) == expected["closed_record_sha256"]
                and record["state"] == expected["state"] == "closed"
                and record["cell_sha256"] == expected["cell_sha256"]
                and terminal["run_id"] == operating_cells.FIFTY_FIFTH_RUN
                and terminal["run_attempt"] == 1
                and terminal["job_id"] == terminal["check_run_id"] == operating_cells.FIFTY_FIFTH_CHECKS[0]
                and terminal["source_sha"] == operating_cells.FIFTY_FIFTH_MAIN
                and terminal["controller_sha"] == operating_cells.FIFTY_FIFTH_REUSABLE
                and terminal["conclusion"] == "failure"
                and ledger.digest(terminal) == expected["native_terminal_sha256"]
                and terminal["native_sha256"] == expected["native_sha256"],
                "continuation-fifty-fifth-original-terminal")
        require(len(record["effects"]) == expected["effect_count"]
                and all(row["state"] == "verified" for row in record["effects"].values()),
                "continuation-fifty-fifth-original-effects")
        ledger.Ledger._cleanup_complete(list(record["effects"].values()))
        ledger.Ledger._owned_instance_deleted(record)
        paired = sum(1 for row in record["effects"].values()
                     if row["operation"] in ledger.CREATES
                     and any(other["operation"] == ledger.CREATES[row["operation"]]
                             and other["target"] == row["target"] and other["state"] == "verified"
                             for other in record["effects"].values()))
        require(paired == expected["cleanup_pair_count"],
                "continuation-fifty-fifth-cleanup-pairs")
        reconciled = [row for row in record["effects"].values()
                      if row.get("reconciled") is True]
        require(len(reconciled) == 1
                and reconciled[0]["operation"] == "instance-stop"
                and reconciled[0]["state"] == "verified"
                and reconciled[0]["evidence_sha256"] ==
                failed["reconciliation"]["evidence_sha256"],
                "continuation-fifty-fifth-reconciliation-chain")
        starts = [row for row in record["effects"].values()
                  if row["operation"] == "engine-start"]
        require(len(starts) == 1, "continuation-fifty-fifth-engine-start")
        start = starts[0]
        expected_engine = expected["engine_start"]
        require(ledger.digest(start["engine_capture"]) == expected_engine["capture_sha256"]
                and ledger.digest(start["engine_exit"]) == expected_engine["exit_sha256"]
                and start["evidence_sha256"] == expected_engine["evidence_sha256"]
                and start["engine_exit"]["exit_code"] == expected_engine["exit_code"] == 1
                and start["engine_exit"]["signal"] is expected_engine["signal"] is None,
                "continuation-fifty-fifth-engine-result")
        upload = expected["upload_state"]
        upload_fields = ("capture_receipt_sha256", "upload_verification",
                         "uploaded_evidence", "upload_transport")
        require(upload["custody_present"] is True
                and "custody" in record and type(record["custody"]) is dict
                and all(upload[key] is None and key not in record for key in upload_fields),
                "continuation-fifty-fifth-before-capture-and-upload")

        owner = cell_contract.owned_cell_for_cleanup(
            registry, selector, store, operating_cells.FIFTY_FIFTH_LEASE)
        archive = startup_retirement._post_engine_archive_path(owner)
        private_archive = failed["private_archive"]
        manifest_sha256 = private_archive["manifest_sha256"]
        require(str(archive) == private_archive["path"],
                "continuation-fifty-fifth-private-archive-path")
        with startup_retirement._post_engine_evidence_quota(config, archive):
            _, raw, _ = installation._file(
                str(archive / "manifest.json"), 32768, private=True, keep=True)
            manifest = identity.decode_json(raw)
            require(raw == ledger.canonical(manifest)
                    and manifest["kind"] == "custody-failure"
                    and manifest["lease_id"] == operating_cells.FIFTY_FIFTH_LEASE
                    and sorted(manifest["members"]) == sorted(private_archive["members"]),
                    "continuation-fifty-fifth-private-archive")
            startup_retirement._verify_post_engine_archive(archive, manifest, manifest_sha256)

        reconciliation = failed["reconciliation"]
        reconciliation_archive = Path(reconciliation["archive_path"])
        with startup_retirement._post_engine_evidence_quota(config, reconciliation_archive):
            _, raw, _ = installation._file(
                str(reconciliation_archive / "manifest.json"), 32768,
                private=True, keep=True)
            reconciliation_manifest = identity.decode_json(raw)
            require(raw == ledger.canonical(reconciliation_manifest)
                    and reconciliation_manifest["kind"] == "observed-instance-stop"
                    and reconciliation_manifest["lease_id"] ==
                    operating_cells.FIFTY_FIFTH_LEASE,
                    "continuation-fifty-fifth-reconciliation-archive")
            startup_retirement._verify_post_engine_archive(
                reconciliation_archive, reconciliation_manifest,
                reconciliation["archive_sha256"])

        creators = [row for row in record["effects"].values()
                    if row["operation"] == "fence-create" and row["state"] == "verified"
                    and "fence" in row]
        require(len(creators) == 1, "continuation-fifty-fifth-host-gate")
        retained = _RetainedHostGate(
            canonical_record=ledger.canonical(record),
            source_identity=(operating_cells.FIFTY_FIFTH_RUN,
                             operating_cells.FIFTY_FIFTH_MAIN,
                             operating_cells.FIFTY_FIFTH_REUSABLE),
            lease_id=operating_cells.FIFTY_FIFTH_LEASE,
            host_ifindex=engine._integer(creators[0]["fence"]["host_ifindex"]),
        )
        bound_successor = _BoundSuccessor(ledger.canonical(successor), retained)

        _revalidate_fifty_fifth_absence(
            config, registry, selector, store, record, successor_bank, bound_successor,
            current_successor=current_successor)
        after, _, after_stamp = installation._file(state_path, MAX_POLICY, private=True)
        require((after, after_stamp) == (before, state_stamp)
                and store.read(operating_cells.FIFTY_FIFTH_LEASE) == record,
                "continuation-fifty-fifth-original-drift")
    require(load_bootstrap(old.path, old.sha256) == old,
            "continuation-fifty-fifth-bootstrap-drift")
    return bound_successor if current_successor is None else current_successor


def _revalidate_fifty_fifth_absence(config, registry, selector, store, record,
                                    successor_bank, successor, *, current_successor=None):
    """Freshly prove the exact old C55 scope absent twice; never mutate it."""
    from . import cleanup_storage, engine_executor, incus_admin, incus_mutation, network_fence

    require(type(successor) is _BoundSuccessor,
            "continuation-fifty-fifth-host-gate-binding")
    live_successor = successor if current_successor is None else current_successor
    require(type(live_successor) is _BoundSuccessor,
            "continuation-fifty-fifth-current-host-gate-binding")
    owner = cell_contract.owned_cell_for_cleanup(
        registry, selector, store, operating_cells.FIFTY_FIFTH_LEASE)
    target = owner.incus
    certificate = owner.creator_targets["certificate-create"].removeprefix("certificate:")
    admin = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(
        config.incus_socket_path, target["project"], target["network"], "default", target["pool"],
        (certificate,), target["instance"]))
    cleanup = incus_mutation.RootIncusCleanup(admin, owner, store)
    data = identity.decode_json(owner.engine_descriptor_bytes)
    net_policy = network_fence._bound_policy(
        config.network_fence_policy_path, config.network_fence_policy_sha256, config)
    for _ in range(2):
        observed = {kind: cleanup.readback(kind) for kind in ("project", "bridge", "profile")}
        require(all(row["state"] == "absent_observed" for row in observed.values())
                and cleanup.certificates_absent()
                and all(row.get("project") != target["project"] for row in admin.pool_volumes()),
                "continuation-fifty-fifth-incus-absence")
        removed = network_fence._removed_observed(net_policy, owner, record)
        require(removed["host_ifindex"] == successor.retained_host_gate.host_ifindex,
                "continuation-fifty-fifth-host-gate")
        _twelfth_host_fence(config, removed["host_ifindex"], successor_bank, live_successor,
                            original_lease=operating_cells.FIFTY_FIFTH_LEASE)
        cleanup_storage._absent([data["engine"]["storage_root"], data["engine"]["runroot"],
                                 data["output_path"], data["context_path"]])
        engine_executor._slice_inactive(operating_cells.FIFTY_FIFTH_LEASE)


def _revalidate_forty_seventh_failed_delivery(failed, previous, successor_bank, successor, *,
                                              current_successor=None):
    """Consume the cleaned C47 delivery failure without qualifying or replaying it."""
    from . import operating_custody

    require(current_successor is None or type(current_successor) is _BoundSuccessor,
            "continuation-forty-seventh-current-host-gate-binding")
    operating_cells.validate_forty_seventh_failed_delivery(failed)
    origin = failed["origin"]
    ref, bank, expected = origin["bootstrap"], origin["bank"], origin["lease"]
    old = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(old.value)
    require(old.file_stamp[:2] == (ref["device"], ref["inode"])
            and qualified is not None and qualified[0]["schema"] == 46
            and qualified[1] == previous
            and qualified[0]["successor"]["source_sha"] == operating_cells.FORTY_SEVENTH_MAIN
            and qualified[0]["successor"]["run_id"] == operating_cells.FORTY_SEVENTH_RUN
            and qualified[0]["successor"]["reusable_sha"] == operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE
            and old.value["ledger_path"] == bank["path"] != successor_bank,
            "continuation-forty-seventh-original-bootstrap")
    current = installation._open_directory(successor_bank)
    try:
        current_stamp = os.fstat(current)
        require((current_stamp.st_dev, current_stamp.st_ino) != (bank["device"], bank["inode"]),
                "continuation-forty-seventh-bank-alias")
    finally:
        os.close(current)

    entries = origin["entries"]
    _, configuration, sealed = _retired_original_entries(
        old, entries, operating_cells.FORTY_SEVENTH_MAIN,
        operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE,
        operating_cells.FORTY_SEVENTH_RUN, operating_cells.FORTY_SEVENTH_CHECKS[0],
        revalidating=True)
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selector = sealed["invocation"]["selector"]
    config, _, _ = preparation._config(configuration.preparation_config_path,
                                        configuration.preparation_config_sha256)

    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]), ledger.Ledger(
            bank["path"], clock=time.time) as store:
        state_path = str(store.path / "state.json")
        before, _, state_stamp = installation._file(state_path, MAX_POLICY, private=True)
        require(before.sha256 == bank["state_file_sha256"]
                and state_stamp[:2] == (bank["state_file_device"], bank["state_file_inode"])
                and store.lease_ids() == (operating_cells.FORTY_SEVENTH_LEASE,),
                "continuation-forty-seventh-original-bank")
        record = store.read(operating_cells.FORTY_SEVENTH_LEASE)
        terminal = record["native_terminal"]
        operating_custody._terminal_record(terminal, record)
        terminal_projection = {key: terminal[key] for key in (
            "run_id", "job_id", "check_run_id", "conclusion", "native_sha256", "observed_at")}
        require(ledger.digest(record) == expected["closed_record_sha256"]
                and record["state"] == expected["state"] == "closed"
                and record["cell_sha256"] == expected["cell_sha256"]
                and terminal["run_id"] == operating_cells.FORTY_SEVENTH_RUN
                and terminal["run_attempt"] == 1
                and terminal["job_id"] == terminal["check_run_id"] == operating_cells.FORTY_SEVENTH_CHECKS[0]
                and terminal["source_sha"] == operating_cells.FORTY_SEVENTH_MAIN
                and terminal["controller_sha"] == operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE
                and terminal["conclusion"] == "failure"
                and ledger.digest(terminal_projection) == expected["native_terminal_sha256"]
                and terminal["native_sha256"] == expected["native_sha256"],
                "continuation-forty-seventh-original-terminal")
        require(len(record["effects"]) == expected["effect_count"] == 28
                and all(row["state"] == "verified" for row in record["effects"].values()),
                "continuation-forty-seventh-original-effects")
        ledger.Ledger._cleanup_complete(list(record["effects"].values()))
        ledger.Ledger._owned_instance_deleted(record)
        paired = sum(1 for row in record["effects"].values()
                     if row["operation"] in ledger.CREATES
                     and any(other["operation"] == ledger.CREATES[row["operation"]]
                             and other["target"] == row["target"] and other["state"] == "verified"
                             for other in record["effects"].values()))
        require(paired == expected["cleanup_pair_count"] == 9,
                "continuation-forty-seventh-cleanup-pairs")
        starts = [row for row in record["effects"].values() if row["operation"] == "engine-start"]
        require(len(starts) == 1, "continuation-forty-seventh-engine-start")
        start = starts[0]
        expected_engine = expected["engine_start"]
        require(ledger.digest(start["engine_capture"]) == expected_engine["capture_sha256"]
                and ledger.digest(start["engine_exit"]) == expected_engine["exit_sha256"]
                and start["evidence_sha256"] == expected_engine["evidence_sha256"]
                and start["engine_exit"]["exit_code"] == expected_engine["exit_code"] == 0
                and start["engine_exit"]["signal"] is expected_engine["signal"] is None,
                "continuation-forty-seventh-engine-result")
        upload = expected["upload_state"]
        upload_fields = ("capture_receipt_sha256", "upload_verification",
                         "uploaded_evidence", "upload_transport")
        require(upload["custody_present"] is True
                and "custody" in record and type(record["custody"]) is dict
                and all(upload[key] is None and key not in record for key in upload_fields)
                and failed["raw_capture"]["root_finalization"] == "pending"
                and failed["raw_capture"]["execution_passed"] is True
                and failed["raw_capture"]["release_eligible"] is False,
                "continuation-forty-seventh-before-upload")

        creators = [row for row in record["effects"].values()
                    if row["operation"] == "fence-create" and row["state"] == "verified"
                    and "fence" in row]
        require(len(creators) == 1, "continuation-forty-seventh-host-gate")
        retained = _RetainedHostGate(
            canonical_record=ledger.canonical(record),
            source_identity=(operating_cells.FORTY_SEVENTH_RUN,
                             operating_cells.FORTY_SEVENTH_MAIN,
                             operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE),
            lease_id=operating_cells.FORTY_SEVENTH_LEASE,
            host_ifindex=engine._integer(creators[0]["fence"]["host_ifindex"]),
        )
        bound_successor = _BoundSuccessor(ledger.canonical(successor), retained)

        _revalidate_forty_seventh_absence(
            config, registry, selector, store, record, successor_bank, bound_successor,
            current_successor=current_successor)
        after, _, after_stamp = installation._file(state_path, MAX_POLICY, private=True)
        require((after, after_stamp) == (before, state_stamp) and store.read(
                operating_cells.FORTY_SEVENTH_LEASE) == record,
                "continuation-forty-seventh-original-drift")
    require(load_bootstrap(old.path, old.sha256) == old,
            "continuation-forty-seventh-bootstrap-drift")
    return bound_successor if current_successor is None else current_successor


def _revalidate_forty_seventh_absence(config, registry, selector, store, record,
                                      successor_bank, successor, *, current_successor=None):
    """Freshly prove the exact old C47 scope absent twice; never mutate it."""
    from . import cleanup_storage, engine_executor, incus_admin, incus_mutation, network_fence

    require(type(successor) is _BoundSuccessor,
            "continuation-forty-seventh-host-gate-binding")
    live_successor = successor if current_successor is None else current_successor
    require(type(live_successor) is _BoundSuccessor,
            "continuation-forty-seventh-current-host-gate-binding")

    owner = cell_contract.owned_cell_for_cleanup(
        registry, selector, store, operating_cells.FORTY_SEVENTH_LEASE)
    target = owner.incus
    certificate = owner.creator_targets["certificate-create"].removeprefix("certificate:")
    admin = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(
        config.incus_socket_path, target["project"], target["network"], "default", target["pool"],
        (certificate,), target["instance"]))
    cleanup = incus_mutation.RootIncusCleanup(admin, owner, store)
    data = identity.decode_json(owner.engine_descriptor_bytes)
    net_policy = network_fence._bound_policy(
        config.network_fence_policy_path, config.network_fence_policy_sha256, config)
    for _ in range(2):
        observed = {kind: cleanup.readback(kind) for kind in ("project", "bridge", "profile")}
        require(all(row["state"] == "absent_observed" for row in observed.values())
                and cleanup.certificates_absent()
                and all(row.get("project") != target["project"] for row in admin.pool_volumes()),
                "continuation-forty-seventh-incus-absence")
        removed = network_fence._removed_observed(net_policy, owner, record)
        require(removed["host_ifindex"] == successor.retained_host_gate.host_ifindex,
                "continuation-forty-seventh-host-gate")
        _twelfth_host_fence(config, removed["host_ifindex"], successor_bank, live_successor,
                            original_lease=operating_cells.FORTY_SEVENTH_LEASE)
        cleanup_storage._absent([data["engine"]["storage_root"], data["engine"]["runroot"],
                                 data["output_path"], data["context_path"]])
        engine_executor._slice_inactive(operating_cells.FORTY_SEVENTH_LEASE)


def _revalidate_fourteenth_preservation(retirement, previous, successor_bank):
    """Preserve the failed intake and config without adopting either for the new push."""
    ref = retirement["original_bootstrap"]
    original = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(original.value)
    bank = retirement["original_bank"]
    source_sha, run_id = operating_cells.FOURTEENTH_MAIN, operating_cells.FOURTEENTH_RUN
    reusable_sha, job_id = operating_cells.THIRTEENTH_SUCCESSOR_REUSABLE, operating_cells.FOURTEENTH_CHECKS[0]
    require(original.file_stamp[:2] == (ref["device"], ref["inode"]) and qualified is not None
            and qualified[0]["schema"] == 13 and qualified[1] == previous
            and qualified[0]["successor"]["run_id"] == run_id
            and qualified[0]["successor"]["source_sha"] == source_sha
            and qualified[0]["successor"]["reusable_sha"] == reusable_sha
            and original.value["ledger_path"] == bank["path"], "continuation-fourteenth-original-bootstrap")
    _check_empty_previous_bank(bank, successor_bank)
    entries = {"configuration": retirement["new_entries"]["native_run_configuration_catalogue"],
               "intake": retirement["new_entries"]["native_intake_catalogue"]}
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]):
        path = bank["path"] + "/state.json"
        before, _, stamp = installation._file(path, MAX_POLICY, private=True)
        require(before.sha256 == bank["state_file_sha256"], "continuation-fourteenth-original-bank")
        _, configuration, record = _retired_original_entries(
            original, entries, source_sha, reusable_sha, run_id, job_id, revalidating=True)
        registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
        require(registry.select(record["invocation"]["selector"]).ledger_path == bank["path"],
                "continuation-fourteenth-original-registry")
        with ledger.Ledger(bank["path"], clock=time.time) as store:
            require(store.lease_ids() == (), "continuation-fourteenth-original-lease")
        after, _, after_stamp = installation._file(path, MAX_POLICY, private=True)
        require((after, after_stamp) == (before, stamp), "continuation-fourteenth-original-bank-drift")
    require(load_bootstrap(original.path, original.sha256) == original,
            "continuation-fourteenth-original-bootstrap-drift")


def _revalidate_thirteenth_preservation(retirement, previous, successor_bank=None):
    """Read the sealed pre-lease predecessor without reusing it for a new job."""
    ref = retirement["original_bootstrap"]
    original = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(original.value)
    bank = retirement["original_bank"]
    require(original.file_stamp[:2] == (ref["device"], ref["inode"]) and qualified is not None
            and qualified[0]["schema"] == 12 and qualified[1] == previous
            and qualified[0]["successor"]["run_id"] == operating_cells.THIRTEENTH_RUN
            and qualified[0]["successor"]["source_sha"] == operating_cells.THIRTEENTH_MAIN
            and original.value["ledger_path"] == bank["path"], "continuation-thirteenth-original-bootstrap")
    if successor_bank is not None:
        _check_empty_previous_bank(bank, successor_bank)
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]):
        with ledger.Ledger(bank["path"]) as store:
            state, _, _ = installation._file(bank["path"] + "/state.json", MAX_POLICY, private=True, keep=True)
            require(not store.lease_ids() and state.sha256 == bank["state_file_sha256"],
                    "continuation-thirteenth-original-bank")

    entry = retirement["intake"]
    directory = Path(run_intake.ROOT) / entry["name"]
    fd = installation._open_directory(str(directory))
    try:
        device, inode, *_ = run_intake._directory_identity(fd)
        require((device, inode) == (entry["device"], entry["inode"])
                and run_intake._entries(fd) == run_intake.INVENTORY, "continuation-thirteenth-intake-identity")
        sealed, digest, _ = run_intake._read_at(fd, "sealed.json")
        intent, intent_digest, _ = run_intake._read_at(fd, "intent.json")
        require(digest == entry["receipt_sha256"] and sealed["binding"] == intent["binding"]
                and sealed["intent_sha256"] == intent_digest, "continuation-thirteenth-intake-seal")
        who = intent["original_job"]
        binding = intent["binding"]
        require(who["run_id"] == binding["artifact"]["run_id"] == operating_cells.THIRTEENTH_RUN
                and binding["artifact"]["run_attempt"] == 1
                and who["job_id"] == who["check_run_id"] == operating_cells.THIRTEENTH_CHECKS[0]
                and binding["source"]["commit_sha"] == operating_cells.THIRTEENTH_MAIN
                and binding["controller"]["commit_sha"] == operating_cells.TWELFTH_SUCCESSOR_REUSABLE,
                "continuation-thirteenth-intake-origin")
        # The required catalogue read also checks the complete archive inventory
        # and every file digest for exactly this retired directory.
    finally:
        os.close(fd)
    require(load_bootstrap(original.path, original.sha256) == original,
            "continuation-thirteenth-original-bootstrap-drift")


def _revalidate_eleventh_retirement(retirement, previous, successor_ledger_path):
    bank = retirement["bank"]
    reference = retirement["bootstrap"]
    require(bank["path"] != successor_ledger_path, "continuation-eleventh-bank-reuse")
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]):
        original = load_bootstrap(reference["path"], reference["sha256"])
        qualified = _continuation_receipt(original.value)
        source_sha, run_id = operating_cells.ELEVENTH_MAIN, operating_cells.ELEVENTH_RUN
        job_id = operating_cells.ELEVENTH_CHECKS[0]
        reusable = operating_cells.TENTH_SUCCESSOR_REUSABLE
        require(qualified is not None and qualified[0]["schema"] == 10 and qualified[1] == previous
                and qualified[0]["successor"]["source_sha"] == source_sha
                and qualified[0]["successor"]["run_id"] == run_id
                and original.value["ledger_path"] == bank["path"], "continuation-eleventh-original-bootstrap")
        entries = {"configuration": retirement["new_entries"]["native_run_configuration_catalogue"],
                   "intake": retirement["new_entries"]["native_intake_catalogue"]}
        _, configuration, record = _retired_original_entries(
            original, entries, source_sha, reusable, run_id, job_id, revalidating=True)
        directory = Path(ROOT) / entries["configuration"]["name"]
        require(retirement["original_configuration"] == {"directory": str(directory),
                "manifest_sha256": configuration.manifest_sha256}, "continuation-eleventh-original-manifest")
        registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
        selector = record["invocation"]["selector"]
        require(registry.select(selector).ledger_path == bank["path"], "continuation-eleventh-original-registry")
        with ledger.Ledger(bank["path"], clock=time.time) as store:
            fd = installation._open_directory(successor_ledger_path)
            try:
                current = os.fstat(fd)
                require((current.st_dev, current.st_ino) != (bank["device"], bank["inode"]),
                        "continuation-eleventh-bank-alias")
            finally:
                os.close(fd)
            _verify_closed_original_record(store, registry, selector, configuration, retirement)
        require(load_bootstrap(original.path, original.sha256) == original,
                "continuation-eleventh-original-bootstrap-drift")


_TWELFTH_RETIREMENT_STEPS = (
    "fence-withdraw", "certificate-revoke", "veth-remove", "slice-stop",
    "namespace-mounts", "namespace-alias", "graph-remove", "runroot-remove",
    "output-remove", "context-remove", "descriptor-unlink", "project-delete", "bridge-delete",
)


def _twelfth_step_files(steps):
    return {step + "-" + phase + ".json" for step in steps for phase in ("intent", "receipt")}


def _twelfth_journal_members(ref, names):
    require(set(ref["members"]) == names, "continuation-twelfth-journal-steps")
    root = installation._open_directory(ref["path"])
    try:
        require(run_intake._entries(root) == names, "continuation-twelfth-journal-inventory")
        rows = {}
        for name in sorted(names):
            fd = os.open(name, installation.FILE_FLAGS, dir_fd=root)
            try:
                limit = MAX_POLICY if name == "storage-identities.json" else 32768
                proof, raw, _ = installation._hash_file(fd, name, limit, private=True, keep=True)
            finally:
                os.close(fd)
            row = identity.decode_json(raw)
            require(proof.sha256 == ref["members"][name] and raw == ledger.canonical(row) + b"\n",
                    "continuation-twelfth-journal-member")
            rows[name] = row
        require(run_intake._entries(root) == names, "continuation-twelfth-journal-read-drift")
        return rows
    finally:
        os.close(root)


def _twelfth_journal(retirement):
    """Read the effects without promoting either historical unknown to success."""
    ref = retirement["journal"]
    continuation = ref.get("continuation")
    if continuation is None:
        names = {"complete-receipt.json", "storage-identities.json"} | _twelfth_step_files(_TWELFTH_RETIREMENT_STEPS)
        rows = _twelfth_journal_members(ref, names)
    else:
        historical = {"storage-identities.json", "namespace-mounts-intent.json", "namespace-mounts-unknown.json"}
        new = {"complete-receipt.json", "namespace-mounts-observation.json"}
        rows = _twelfth_journal_members(ref, historical | _twelfth_step_files(_TWELFTH_RETIREMENT_STEPS[:4]))
        rows.update(_twelfth_journal_members(continuation, new | _twelfth_step_files(_TWELFTH_RETIREMENT_STEPS[5:])))
    complete = rows["complete-receipt.json"]
    scope = "exact-twelfth-original-retirement" if continuation is None else "exact-twelfth-unattempted-retirement"
    _twelfth_validate_complete(retirement, complete, scope)
    last = complete["retain_until"]
    for index, step in enumerate(_TWELFTH_RETIREMENT_STEPS):
        if continuation is not None and step == "namespace-mounts":
            last = _twelfth_observed_mounts(retirement, rows, last)
            continue
        intent = rows[step + "-intent.json"]
        receipt = rows[step + "-receipt.json"]
        operation = complete["operation"]
        if continuation is not None and index < 4:
            operation = _twelfth_original_operation(complete["original_record_sha256"])
        require(all(row.get("operation") == operation and row.get("step") == step
                    and row.get("original_record_sha256") == complete["original_record_sha256"]
                    and row.get("original_lease") == complete["original_lease"]
                    and type(row.get("at")) is int for row in (intent, receipt))
                and last <= intent["at"] <= receipt["at"] <= complete["at"]
                and type(intent.get("metadata")) is dict and receipt.get("metadata") == intent["metadata"]
                and receipt.get("state") == "separate-effect-verified"
                and receipt.get("original_unknown_resolved") is False,
                "continuation-twelfth-journal-effect")
        last = receipt["at"]
    require(rows["namespace-mounts-intent.json"]["metadata"].get("namespace") == complete["namespace"],
            "continuation-twelfth-journal-namespace")
    return rows


def _twelfth_validate_complete(retirement, complete, scope):
    engine._keys(complete, {"scope", "operation", "original_lease", "original_record_sha256",
        "original_bank_sha256", "retain_until", "at", "original_unknown_resolved",
        "native_case_acceptance", "all_original_resources_absent", "namespace",
        "storage_policy_sha256", "storage_unique_mount_id", "completed_storage_reference_censuses"})
    require(complete["scope"] == scope
            and type(complete["operation"]) is str and ledger.ID.fullmatch(complete["operation"])
            and complete["original_lease"] == retirement["original_record"]["lease_id"]
            and complete["original_record_sha256"] == retirement["original_record"]["sha256"]
            and complete["original_bank_sha256"] == retirement["original_bank"]["state_file_sha256"]
            and type(complete["retain_until"]) is int and complete["retain_until"] == retirement["retain_until"]
            and type(complete["at"]) is int and complete["retain_until"] <= complete["at"] <= time.time()
            and complete["original_unknown_resolved"] is False and complete["native_case_acceptance"] is False
            and complete["all_original_resources_absent"] is True
            and type(complete["completed_storage_reference_censuses"]) is int
            and complete["completed_storage_reference_censuses"] == 4,
            "continuation-twelfth-retirement-result")


def _twelfth_original_operation(record_sha256):
    return hashlib.sha256(("G06-retire-original-44909796917:" + record_sha256).encode()).hexdigest()[:32]


def _twelfth_observed_mounts(retirement, rows, last):
    ref = retirement["journal"]
    complete = rows["complete-receipt.json"]
    intent = rows["namespace-mounts-intent.json"]
    unknown = rows["namespace-mounts-unknown.json"]
    seen = engine._keys(rows["namespace-mounts-observation.json"], {
        "namespace", "original_mount_ids", "mounted_ids_observed", "empty_alias_stamp", "namespace_reference_censuses",
        "original_attempt_stays_unknown", "original_journal_sha256", "original_unknown_sha256", "observed_at"})
    original = _twelfth_original_operation(complete["original_record_sha256"])
    original_members = ledger.digest(ref["members"])
    next_operation = hashlib.sha256(("G06-remaining-retirement:" + original + ":" + original_members).encode()).hexdigest()[:32]
    root = Path(retirement["original_bank"]["path"]).parent.parent
    require(complete["operation"] == next_operation
            and ref["path"] == str(root / ("partial-retirement-" + original))
            and ref["continuation"]["path"] == str(root / ("partial-retirement-" + next_operation)),
            "continuation-twelfth-journal-lineage")
    require(all(row.get("operation") == original and row.get("step") == "namespace-mounts"
                and row.get("original_record_sha256") == complete["original_record_sha256"]
                and row.get("original_lease") == complete["original_lease"]
                and type(row.get("at")) is int for row in (intent, unknown))
            and unknown.get("state") == "unknown-no-repeat" and unknown.get("metadata") == intent.get("metadata")
            and type(seen["observed_at"]) is int
            and last <= intent["at"] <= unknown["at"] <= seen["observed_at"] <= complete["at"]
            and seen["original_attempt_stays_unknown"] is True
            and seen["original_journal_sha256"] == original_members
            and seen["original_unknown_sha256"] == ref["members"]["namespace-mounts-unknown.json"]
            and seen["namespace"] == intent["metadata"]["namespace"] == complete["namespace"]
            and seen["original_mount_ids"] == intent["metadata"]["mount_ids"]
            and seen["mounted_ids_observed"] == [] and seen["namespace_reference_censuses"] == 2
            and seen["empty_alias_stamp"] == rows["namespace-alias-intent.json"]["metadata"]["identity"],
            "continuation-twelfth-observed-mounts")
    return seen["observed_at"]



def _fifteenth_journals(retirement, journal_parent):
    """Verify the ordered Root journals while preserving the original unknown."""
    original = retirement["original_record"]
    expected = {"run": operating_cells.FIFTEENTH_RUN, "original_lease": original["lease_id"],
                "original_record_sha256": original["sha256"]}
    leaves = {"overlay": "c14-overlay-retirement", "quota": "c14-quota-privacy", "network": "c14-network-retirement"}
    last = retirement["retain_until"]
    for phase, steps in operating_cells.FIFTEENTH_RETIREMENT_STEPS.items():
        ref = retirement["journals"][phase]
        require(ref["path"] == str(journal_parent / (leaves[phase] + "-" + str(expected["run"]))),
                "continuation-fifteenth-journal-path")
        names = {"complete-receipt.json"} | _twelfth_step_files(steps)
        if phase == "network":
            names.add("storage-identities.json")
        rows = _twelfth_journal_members(ref, names)
        complete = rows["complete-receipt.json"]
        require(all(complete.get(key) == value for key, value in expected.items())
                and complete.get("original_unknown_preserved") is True
                and type(complete.get("at")) is int and last <= complete["at"] <= time.time(),
                "continuation-fifteenth-journal-completion")
        for step in steps:
            intent, receipt = (rows[step + "-" + status + ".json"] for status in ("intent", "receipt"))
            require(all(type(row.get("at")) is int and row.get("step") == step
                        and all(row.get(key) == value for key, value in expected.items())
                        for row in (intent, receipt))
                    and last <= intent["at"] <= receipt["at"] <= complete["at"]
                    and type(intent.get("metadata")) is dict and receipt.get("metadata") == intent["metadata"]
                    and receipt.get("state") == "separate-effect-verified"
                    and receipt.get("original_unknown_resolved") is False,
                    "continuation-fifteenth-journal-effect")
            last = receipt["at"]
        last = complete["at"]
    require(complete.get("native_case_acceptance") is False and complete.get("all_original_resources_absent") is True
            and complete.get("engine_parent_mode") == "0o700", "continuation-fifteenth-journal-final-state")
    return rows


def _revalidate_fifteenth_retirement(retirement, previous, successor_bank=None, successor=None):
    """Read the exact retired lease, its sealed archives and live absence."""
    require((successor_bank is None) == (successor is None), "continuation-fifteenth-successor-pair")
    ref, bank = (retirement[key] for key in ("original_bootstrap", "original_bank"))
    original = retirement["original_record"]
    old = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(old.value)
    require(old.file_stamp[:2] == (ref["device"], ref["inode"])
            and qualified is not None and qualified[0]["schema"] == 14 and qualified[1] == previous
            and (qualified[0]["successor"]["source_sha"], qualified[0]["successor"]["run_id"],
                 qualified[0]["successor"]["reusable_sha"]) == (
                     operating_cells.FIFTEENTH_MAIN, operating_cells.FIFTEENTH_RUN,
                     operating_cells.FOURTEENTH_SUCCESSOR_REUSABLE)
            and old.value["ledger_path"] == bank["path"] != successor_bank,
            "continuation-fifteenth-original-bootstrap")
    entries = {"configuration": retirement["new_entries"]["native_run_configuration_catalogue"],
               "intake": retirement["new_entries"]["native_intake_catalogue"]}
    _, configuration, origin = _retired_original_entries(old, entries, operating_cells.FIFTEENTH_MAIN,
        operating_cells.FOURTEENTH_SUCCESSOR_REUSABLE, operating_cells.FIFTEENTH_RUN,
        operating_cells.FIFTEENTH_CHECKS[0], revalidating=True)
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selected = registry.select(origin["invocation"]["selector"])
    require(selected.ledger_path == bank["path"], "continuation-fifteenth-original-registry")
    config, _, _ = preparation._config(configuration.preparation_config_path, configuration.preparation_config_sha256)
    journal_parent = Path(config.lock_path).parent
    rows = _fifteenth_journals(retirement, journal_parent)
    lease_id = original["lease_id"]
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]), ledger.Ledger(
            bank["path"], clock=time.time) as store:
        if successor_bank is not None:
            fd = installation._open_directory(successor_bank)
            try:
                info = os.fstat(fd)
                require((info.st_dev, info.st_ino) != (bank["device"], bank["inode"]),
                        "continuation-fifteenth-bank-alias")
            finally:
                os.close(fd)
        path = str(store.path / "state.json")
        proof, _, stamp = installation._file(path, MAX_POLICY, private=True)
        require(proof.sha256 == bank["state_file_sha256"] and store.lease_ids() == (lease_id,),
                "continuation-fifteenth-original-bank")
        record = store.read(lease_id)
        require(ledger.digest(record) == original["sha256"] and record["state"] == "prepared"
                and "owned_instance" not in record
                and [(key, item["operation"], item["state"]) for key, item in record["effects"].items()
                     if item["state"] != "verified"] == [(original["unknown_effect_id"], "engine-start", "unknown")],
                "continuation-fifteenth-original-unknown-preserved")
        effect = record["effects"][original["unknown_effect_id"]]
        terminal = record["native_terminal"]
        keep = store.read_policy(record["policy_sha256"])["retention_seconds"]
        require("engine_capture" in effect and "engine_process" in effect
                and not {"engine_container_id", "engine_exit"} & effect.keys()
                and (terminal["source_sha"], terminal["controller_sha"], terminal["run_id"],
                     terminal["job_id"], terminal["check_run_id"], terminal["run_attempt"], terminal["conclusion"])
                == (operating_cells.FIFTEENTH_MAIN, operating_cells.FOURTEENTH_SUCCESSOR_REUSABLE,
                    operating_cells.FIFTEENTH_RUN, operating_cells.FIFTEENTH_CHECKS[0],
                    operating_cells.FIFTEENTH_CHECKS[0], 1, "failure")
                and keep == 14400 and terminal["completed_at"] + keep == retirement["retain_until"] <= time.time(),
                "continuation-fifteenth-original-terminal-retention")
        fence, = (row["fence"] for row in record["effects"].values()
                  if row["operation"] == "fence-create" and row["state"] == "verified")
        namespace = {"device": fence["netns_device"], "inode": fence["netns_inode"],
                     "host_ifindex": fence["host_ifindex"], "boot_id": fence["boot_id"],
                     "cookie": retirement["namespace_cookie"]}
        # The earlier absence verifier consumes an in-memory projection. The
        # original receipts retain their exact on-disk bytes and schema.
        complete = rows["complete-receipt.json"] | {
            "namespace": namespace, "storage_policy_sha256": config.storage_quota_policy_sha256,
            "storage_unique_mount_id": retirement["storage_unique_mount_id"],
        }
        _twelfth_resources_absent(configuration, selected, record, lease_id, rows | {"complete-receipt.json": complete},
                                  successor_bank, successor, expected_cookie=retirement["namespace_cookie"],
                                  sealed_tree_paths=True)
        after, _, after_stamp = installation._file(path, MAX_POLICY, private=True)
        require(store.read(lease_id) == record and (after, after_stamp) == (proof, stamp),
                "continuation-fifteenth-original-bank-drift")
    require(_fifteenth_journals(retirement, journal_parent) == rows and load_bootstrap(old.path, old.sha256) == old,
            "continuation-fifteenth-original-read-drift")


def _seventeenth_journal(retirement, parent):
    return _oci_retirement_journal(retirement, parent, False)


def _eighteenth_journal(retirement, parent):
    return _oci_retirement_journal(retirement, parent, True)


def _oci_retirement_journal(retirement, parent, bound_exit):
    """Re-read the complete separate retirement while the original stays unknown."""
    ref = retirement["journal"]
    run = operating_cells.EIGHTEENTH_RUN if bound_exit else operating_cells.SEVENTEENTH_RUN
    generation = "eighteenth" if bound_exit else "seventeenth"
    require(ref["path"] == str(parent / f"runner01-original-retirement-{run}"),
            "continuation-seventeenth-journal-path")
    steps = operating_cells.SEVENTEENTH_RETIREMENT_STEPS
    names = {"complete-receipt.json", "storage-identities.json"} | _twelfth_step_files(steps)
    if bound_exit:
        names.add("podman-container-absence.json")
    rows = _twelfth_journal_members(ref, names)
    original = retirement["original_record"]
    expected = {"run": run, "original_lease": original["lease_id"], "original_record_sha256": original["sha256"]}
    complete = rows["complete-receipt.json"]
    floor = retirement["retain_until"]
    require(all(complete.get(key) == value for key, value in expected.items())
            and complete.get("scope") == f"exact-{generation}-original-retirement"
            and complete.get("retain_until") == floor
            and complete.get("original_bank_sha256") == retirement["original_bank"]["state_file_sha256"]
            and complete.get("original_unknown_preserved") is True and complete.get("original_unknown_resolved") is False
            and complete.get("native_case_acceptance") is False and complete.get("all_original_resources_absent") is True
            and type(complete.get("at")) is int and floor <= complete["at"] <= time.time(),
            "continuation-seventeenth-journal-completion")
    last = floor
    for step in steps:
        intent, receipt = (rows[f"{step}-{status}.json"] for status in ("intent", "receipt"))
        require(all(type(row.get("at")) is int and row.get("step") == step
                    and all(row.get(key) == value for key, value in expected.items())
                    for row in (intent, receipt))
                and last <= intent["at"] <= receipt["at"] <= complete["at"]
                and type(intent.get("metadata")) is dict and receipt.get("metadata") == intent["metadata"]
                and receipt.get("state") == "separate-effect-verified"
                and receipt.get("original_unknown_resolved") is False,
                "continuation-seventeenth-journal-effect")
        last = receipt["at"]
    if bound_exit:
        absence = rows["podman-container-absence.json"]
        require(all(absence.get(key) == value for key, value in expected.items())
                and type(absence.get("at")) is int
                and floor <= absence["at"] <= rows["fence-withdraw-intent.json"]["at"]
                and absence.get("proof", {}).get("engine_exit_sha256") == original["engine_exit_sha256"],
                "continuation-eighteenth-podman-absence")
    return rows


def _verified_start_journal(retirement, parent, *, run, steps, scope):
    ref = retirement["journal"]
    require(ref["path"] == str(parent / f"runner01-original-retirement-{run}"),
            "continuation-nineteenth-journal-path")
    names = {"complete-receipt.json", "storage-identities.json", "podman-container-absence.json",
             "diagnostic-archive.json"} | _twelfth_step_files(steps)
    rows = _twelfth_journal_members(ref, names)
    original = retirement["original_record"]
    expected = {"run": run, "original_lease": original["lease_id"], "original_record_sha256": original["sha256"]}
    complete = rows["complete-receipt.json"]
    floor = retirement["retain_until"]
    require(complete["scope"] == scope and complete["retain_until"] == floor
            and complete["original_bank_sha256"] == retirement["original_bank"]["state_file_sha256"]
            and complete["original_failure_preserved"] is True and complete["native_case_acceptance"] is False
            and complete["all_original_resources_absent"] is True,
            "continuation-nineteenth-complete-receipt")
    last = floor
    order = ["diagnostic-archive.json", "podman-container-absence.json"]
    for step in steps:
        intent, observation = (rows[f"{step}-{phase}.json"] for phase in ("intent", "receipt"))
        require(intent["step"] == observation["step"] == step and type(intent["metadata"]) is dict
                and intent["metadata"] == observation["metadata"]
                and observation["state"] == "separate-effect-verified",
                "continuation-nineteenth-effect")
        order.extend(f"{step}-{phase}.json" for phase in ("intent", "receipt"))
    for name in (*order, "complete-receipt.json"):
        row = rows[name]
        require(all(row.get(key) == value for key, value in expected.items())
                and type(row["at"]) is int and last <= row["at"] <= time.time(),
                "continuation-nineteenth-journal-binding")
        last = row["at"]
    return rows


def _nineteenth_journal(retirement, parent):
    return _verified_start_journal(retirement, parent, run=operating_cells.NINETEENTH_RUN,
        steps=operating_cells.NINETEENTH_RETIREMENT_STEPS, scope="exact-nineteenth-original-retirement")


def _twenty_first_journal(retirement, parent):
    return _verified_start_journal(retirement, parent, run=operating_cells.TWENTY_FIRST_RUN,
        steps=operating_cells.TWENTY_FIRST_RETIREMENT_STEPS, scope="exact-twenty-first-original-retirement")


def _twenty_first_image_retirement(rows, effects, lease):
    image = "image:g06-r78-" + lease + ":" + operating_cells.IMAGE
    [copy] = [effect for effect in effects.values() if effect["operation"] == "image-copy"]
    receipt = rows["image-delete-receipt.json"]
    meta = engine._keys(receipt["metadata"], {"target", "private_metadata_sha256", "source_cache_metadata_sha256",
        "copy_effect_sha256", "project_without_image_sha256", "project_image_link"})
    for field in ("private_metadata_sha256", "source_cache_metadata_sha256", "project_without_image_sha256"):
        engine._hash(meta[field])
    result = engine._keys(receipt["result"], {"operation", "target", "response", "operation_id"})
    require(copy["state"] == "verified" and meta["copy_effect_sha256"] == ledger.digest(copy)
            and copy["target"] == meta["target"] == result["target"] == image
            and result["operation"] == "image-delete"
            and type(meta["project_image_link"]) is bool, "continuation-twenty-first-image-effect")
    require((result["response"] == "sync_received" and result["operation_id"] is None)
            or (result["response"] == "operation_pending" and ledger._native_uuid(result["operation_id"])),
            "continuation-twenty-first-image-response")


def _nineteenth_private_diagnostics(parent, row, effect, effects, *, run=operating_cells.NINETEENTH_RUN):
    withdrawals = row["original_withdrawal_effects_sha256"]
    kinds = {"engine-stop", "fence-disable", "certificate-revoke"}
    require(type(withdrawals) is dict and set(withdrawals) == kinds, "continuation-nineteenth-withdrawal-domain")
    for kind in kinds:
        [proof] = [value for value in effects.values() if value["operation"] == kind and value["state"] == "verified"]
        require(ledger.digest(proof) == withdrawals[kind], "continuation-nineteenth-withdrawal-drift")
    archive = engine._keys(row["archive"], {"name", "manifest_sha256", "files"})
    name = f"runner01-original-diagnostics-{run}"
    require(archive["name"] == name, "continuation-nineteenth-diagnostics-domain")
    files = archive["files"]
    required = {"stdout.log", "stderr.log", "engine-manifest.json"}
    optional = {"operating-result.json", "operating-created.json", "root-operating-ready.json"}
    require(type(files) is dict and required <= set(files) <= required | optional,
            "continuation-nineteenth-diagnostic-files")
    ended = effect["engine_exit"]
    for stream in ("stdout", "stderr"):
        require(files[stream + ".log"] == {"size": ended[stream + "_bytes"],
                "sha256": ended[stream + "_sha256"]}, "continuation-nineteenth-capture-drift")
    require(files["engine-manifest.json"]["sha256"] == effect["engine_capture"]["manifest_sha256"],
            "continuation-nineteenth-engine-manifest")
    manifest = ledger.canonical({"identity": {key: row[key] for key in ("run", "original_lease", "original_record_sha256")},
                                "files": files}) + b"\n"
    require(hashlib.sha256(manifest).hexdigest() == archive["manifest_sha256"],
            "continuation-nineteenth-archive-manifest")
    expected = files | {"manifest.json": {"size": len(manifest), "sha256": archive["manifest_sha256"]}}
    path = parent / name
    fd = installation._open_directory(str(path))
    try:
        opened = os.fstat(fd)
        require(opened.st_uid == 0 and opened.st_mode & 0o777 == 0o700
                and run_intake._entries(fd) == set(expected), "continuation-nineteenth-archive-directory")
        for member_name, member in expected.items():
            engine._keys(member, {"size", "sha256"})
            engine._integer(member["size"], 0, ledger.MAX_CAPTURE_STREAM_BYTES)
            engine._hash(member["sha256"])
            member_fd = os.open(member_name, installation.FILE_FLAGS, dir_fd=fd)
            try:
                proof, _, _ = installation._hash_file(member_fd, member_name, max(1, member["size"]), private=True)
                require(proof.size == member["size"] and proof.sha256 == member["sha256"],
                        "continuation-nineteenth-archive-member")
            finally:
                os.close(member_fd)
        named = os.stat(path, follow_symlinks=False)
        require((opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino)
                and run_intake._entries(fd) == set(expected), "continuation-nineteenth-archive-changed")
    finally:
        os.close(fd)


def _revalidate_seventeenth_retirement(retirement, previous, successor_bank=None, successor=None):
    return _revalidate_oci_retirement(retirement, previous, successor_bank, successor, bound_exit=False)


def _revalidate_eighteenth_retirement(retirement, previous, successor_bank=None, successor=None):
    return _revalidate_oci_retirement(retirement, previous, successor_bank, successor, bound_exit=True)


def _revalidate_fortieth_retirement(receipt, successor_bank, successor):
    """Revalidate the separate retirement of the exact failed C39 VM."""
    from . import startup_retirement

    retirement = receipt["retirement"]
    reference, bank = retirement["original_bootstrap"], retirement["original_bank"]
    original = retirement["original_record"]
    old = load_bootstrap(reference["path"], reference["sha256"])
    previous = _continuation_receipt(old.value)
    require(old.file_stamp[:2] == (reference["device"], reference["inode"])
            and old.value["ledger_path"] == bank["path"] != successor_bank
            and previous is not None and previous[0]["schema"] == 39
            and previous[1] == receipt["previous_qualification"], "continuation-fortieth-preserved-bootstrap")
    caller = previous[0]["successor"]
    source, reusable, run, job = (operating_cells.FORTIETH_MAIN, operating_cells.THIRTY_NINTH_SUCCESSOR_REUSABLE,
                                  operating_cells.FORTIETH_RUN, operating_cells.FORTIETH_CHECKS[0])
    require((caller["source_sha"], caller["reusable_sha"], caller["run_id"], caller["run_attempt"])
            == (source, reusable, run, 1), "continuation-fortieth-original-run")
    _, configuration, sealed = _retired_original_entries(
        old, retirement["entries"], source, reusable, run, job, revalidating=True)
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selector = policy_registry.profile_selector("heavy", "keycloak-heavy", "ubuntu-24.04")
    selected = registry.select(selector)
    require(sealed["invocation"]["selector"] == selector and selected.ledger_path == bank["path"],
            "continuation-fortieth-original-selector")
    lease = original["lease_id"]
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]), ledger.Ledger(bank["path"]) as store:
        if successor_bank is not None:
            fd = installation._open_directory(successor_bank)
            try:
                info = os.fstat(fd)
                require((info.st_dev, info.st_ino) != (bank["device"], bank["inode"]), "continuation-fortieth-bank-alias")
            finally:
                os.close(fd)
        proof, _, stamp = installation._file(str(store.path / "state.json"), MAX_POLICY, private=True)
        require(proof.sha256 == bank["state_file_sha256"] and store.lease_ids() == (lease,)
                and bank["state_file_identity"] == {"device": proof.device, "inode": proof.inode, "stamp": list(stamp)},
                "continuation-fortieth-original-bank")
        record = store.read(lease)
        terminal = record["native_terminal"]
        require(ledger.digest(record) == original["sha256"]
                and (terminal["run_id"], terminal["job_id"], terminal["conclusion"]) == (run, job, "failure")
                and store.read_policy(record["policy_sha256"])["retention_seconds"] == 0,
                "continuation-fortieth-original-record")
        unfinished = [(key, row["operation"], row["state"]) for key, row in record["effects"].items()
                      if row["state"] != "verified"]
        renewal = record["effects"][original["fence_intent"]]
        require(unfinished == [(original["fence_intent"], "fence-renew", "intent")]
                and "fence_authorization" in renewal and "host_api_authorization" not in renewal
                and all(sum(row["operation"] == name and row["state"] == "verified"
                            for row in record["effects"].values()) == 1 for name in ("engine-stop", "fence-disable")),
                "continuation-fortieth-original-renewal")
        owner = cell_contract.owned_cell_for_cleanup(registry, selector, store, lease)
        config, _, _ = preparation._config(configuration.preparation_config_path, configuration.preparation_config_sha256)
        archive = retirement["archive"]
        path = startup_retirement._post_engine_archive_path(owner)
        require(str(path) == archive["path"], "continuation-fortieth-original-archive")
        with startup_retirement._post_engine_evidence_quota(config, path):
            startup_retirement._read_post_engine_archive(store, lease, archive["sha256"], path)
        for journal in retirement["journals"].values():
            directory = Path(journal["path"])
            require(directory.parent == Path(old.path).parent, "continuation-fortieth-journal-path")
            fd = installation._open_directory(str(directory))
            try:
                expected = journal["members"]
                require(set(expected) == run_intake._entries(fd), "continuation-fortieth-journal-inventory")
                for leaf, digest in expected.items():
                    item, raw, _ = installation._file(str(directory / leaf), 32768, private=True, keep=True)
                    require(item.sha256 == digest and raw == ledger.canonical(identity.decode_json(raw)) + b"\n",
                            "continuation-fortieth-journal-drift")
                require(set(expected) == run_intake._entries(fd), "continuation-fortieth-journal-inventory")
            finally:
                os.close(fd)
        fence = record["effects"][owner.creators["fence-create"]["id"]]["fence"]
        _twenty_ninth_resources_absent(configuration, selected, lease, record, fence, successor_bank, successor)
        require(store.read(lease) == record, "continuation-fortieth-original-drift")


def _revalidate_twenty_ninth_retirement(receipt, successor_bank, successor=None):
    """Read the exact C28 no-engine failure and its separate Root withdrawal receipts."""
    retirement = receipt["retirement"]
    reference, bank = retirement["original_bootstrap"], retirement["original_bank"]
    original = retirement["original_record"]
    old = load_bootstrap(reference["path"], reference["sha256"])
    previous = _continuation_receipt(old.value)
    require(old.file_stamp[:2] == (reference["device"], reference["inode"])
            and old.value["ledger_path"] == bank["path"] != successor_bank
            and previous is not None and previous[1] == receipt["previous_qualification"]
            and previous[0]["schema"] == 28, "continuation-twenty-ninth-preserved-bootstrap")
    caller = previous[0]["successor"]
    source, reusable, run, job = (operating_cells.TWENTY_NINTH_MAIN, operating_cells.TWENTY_EIGHTH_SUCCESSOR_REUSABLE,
        operating_cells.TWENTY_NINTH_RUN, operating_cells.TWENTY_NINTH_CHECKS[0])
    require((caller["source_sha"], caller["reusable_sha"], caller["run_id"], caller["run_attempt"]) ==
            (source, reusable, run, 1), "continuation-twenty-ninth-original-run")
    _, configuration, sealed = _retired_original_entries(
        old, retirement["entries"], source, reusable, run, job, revalidating=True)
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selected = registry.select(sealed["invocation"]["selector"])
    require(selected.ledger_path == bank["path"]
            and sealed["invocation"]["selector"] == policy_registry.profile_selector("heavy", "keycloak-heavy", "ubuntu-24.04"),
            "continuation-twenty-ninth-original-selector")
    lease = original["lease_id"]
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]), ledger.Ledger(bank["path"]) as store:
        if successor_bank is not None:
            successor_fd = installation._open_directory(successor_bank)
            try:
                current = os.fstat(successor_fd)
                require((current.st_dev, current.st_ino) != (bank["device"], bank["inode"]),
                        "continuation-twenty-ninth-bank-alias")
            finally:
                os.close(successor_fd)
        proof, _, stamp = installation._file(str(store.path / "state.json"), MAX_POLICY, private=True)
        require(proof.sha256 == bank["state_file_sha256"] and
                bank["state_file_identity"] == {"device": proof.device, "inode": proof.inode, "stamp": list(stamp)}
                and store.lease_ids() == (lease,), "continuation-twenty-ninth-original-bank")
        record = store.read(lease)
        require(ledger.digest(record) == original["sha256"] and record["state"] == "cancelled"
                and not {"owned_instance", "custody"} & record.keys(), "continuation-twenty-ninth-original-record")
        unresolved = [(identifier, row["operation"], row["state"]) for identifier, row in record["effects"].items()
                      if row["state"] != "verified"]
        require(unresolved == [(original["fence_intent"], "fence-create", "intent")]
                and not any(row["operation"] in {"engine-start", "fence-renew"} for row in record["effects"].values())
                and "fence" in record["effects"][original["fence_intent"]]
                and "host_api" not in record["effects"][original["fence_intent"]], "continuation-twenty-ninth-fence-intent")
        archive = retirement["archive"]
        manifest, raw, _ = installation._file(archive["path"], 65536, private=True, keep=True)
        evidence = identity.decode_json(raw)
        terminal = evidence["native_terminal"]
        require(Path(archive["path"]).parent == Path(old.path).parent and manifest.sha256 == archive["sha256"]
                and evidence["original"] == record and (terminal["run_id"], terminal["job_id"], terminal["conclusion"]) ==
                (run, job, "failure"), "continuation-twenty-ninth-original-archive")
        for name, journal in retirement["journals"].items():
            directory = Path(journal["path"])
            require(directory.parent == Path(old.path).parent, "continuation-twenty-ninth-journal-path")
            fd = installation._open_directory(str(directory))
            try:
                expected = journal["members"]
                actual = run_intake._entries(fd)
                require((set(expected) == actual if name != "certificate-receipt" else
                         set(expected) <= actual), "continuation-twenty-ninth-journal-inventory")
                for leaf, digest in expected.items():
                    item, content, _ = installation._file(str(directory / leaf), 65536, private=True, keep=True)
                    entry = identity.decode_json(content)
                    require(item.sha256 == digest and content == ledger.canonical(entry) + b"\n"
                            and entry["original_record_sha256"] == original["sha256"],
                            "continuation-twenty-ninth-journal-drift")
                require(run_intake._entries(fd) == actual, "continuation-twenty-ninth-journal-inventory")
            finally:
                os.close(fd)
        fence = record["effects"][original["fence_intent"]]["fence"]
        _twenty_ninth_resources_absent(configuration, selected, lease, record, fence, successor_bank, successor)
        require(store.read(lease) == record, "continuation-twenty-ninth-original-drift")


def _twenty_ninth_resources_absent(configuration, selected, lease, record, fence, successor_bank, successor):
    from types import SimpleNamespace
    from . import cleanup_storage, engine_executor, incus_admin, incus_mutation, kernel, network_fence

    config, _, _ = preparation._config(configuration.preparation_config_path, configuration.preparation_config_sha256)
    cell, _, _ = cell_contract._sealed(selected.cell_config_path, selected.cell_sha256)
    env = cell_contract._environment(cell, selected.identity, record["identity"])
    target = cell_contract._incus(cell["incus"], env, lease, selected.cell_sha256)
    descriptor = cell_contract._descriptor(cell["engine"], env, selected.identity, lease,
                                           record["expires_at"], record["created_at"])
    descriptor_path = cell["engine"]["paths"]["descriptor"] + "/" + lease + ".json"
    paths = (descriptor["engine"]["storage_root"], descriptor["engine"]["runroot"], descriptor["output_path"],
             descriptor["context_path"], descriptor_path, "/run/netns/lit-lease-" + lease)
    require(not any(os.path.lexists(path) for path in paths), "continuation-twenty-ninth-paths-reappeared")
    engine_executor._slice_inactive(lease)
    policy = network_fence._bound_policy(config.network_fence_policy_path, config.network_fence_policy_sha256, config)
    host = network_fence._host_namespace()
    require(fence["boot_id"] == kernel.read_boot_id() and fence["policy_sha256"] == policy.sha256,
            "continuation-twenty-ninth-fence-scope")
    link_names = {"lth" + lease[:12], "ltp" + lease[:12]}
    interfaces = network_fence._ip(policy, "link", "show")
    require(interfaces and all(type(row.get("ifindex")) is int and type(row.get("ifname")) is str
            and row["ifindex"] != fence["host_ifindex"] and row["ifname"] not in link_names for row in interfaces),
            "continuation-twenty-ninth-link-reappeared")
    namespace = (fence["netns_device"], fence["netns_inode"])
    _, seconds = cleanup_storage._cleanup_limits(config)
    # C28's sealed record binds the nsfs coordinates on this boot. A verified
    # successor that reused them stays pinned for the entire observation.
    with _historical_namespace_coordinates(successor_bank, successor, original_namespace=namespace,
                                           original_cookie=None) as former:
        identities = set() if former is None else {former}
        cleanup_storage._no_consumers(descriptor, descriptor_path, lease, (), time.monotonic() + seconds,
                                      identities, (), forbidden_namespace=former)
        if former is not None:
            observed = SimpleNamespace(st_dev=former[0], st_ino=former[1])
            network_fence._namespace_refs_drained(-1, observed, None)
    _twelfth_host_fence(config, fence["host_ifindex"], successor_bank, successor, original_lease=lease)
    require(not any(os.path.lexists(path) for path in paths), "continuation-twenty-ninth-paths-reappeared")
    require(network_fence._host_namespace() == host, "fence-host-namespace-changed")
    ownership = incus_mutation.Ownership(**target["ownership"])
    project = incus_mutation.ProjectSpec(target["project"], target["network"], target["pool"],
        incus_mutation.ProjectLimits(**target["project_limits"]), ownership)
    bridge = incus_mutation.BridgeSpec(target["network"], target["ipv4_address"], target["dns_domain"], ownership)
    client = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path, target["project"],
        target["network"], "default", target["pool"], ()))
    mutator = incus_mutation.RootIncusMutator(client, project, bridge)
    require(all(mutator.readback(kind)["state"] == "absent_observed" for kind in ("project", "bridge"))
            and mutator._image_observe() is None, "continuation-twenty-ninth-incus-resource-reappeared")
    creator, = [row for row in record["effects"].values() if row["operation"] == "certificate-create"]
    scope = creator["certificate_scope"]
    rows, _ = incus_mutation._certificate_inventory(client)
    require(not any(row["fingerprint"] == scope["initial_fingerprint"] or row["name"] == scope["name"]
                    or target["project"] in row["projects"] for row in rows)
            and not any(row.get("project") == target["project"] for row in client.pool_volumes()),
            "continuation-twenty-ninth-private-incus-scope-reappeared")


def _revalidate_oci_retirement(retirement, previous, successor_bank, successor, *, bound_exit,
                               verified_start=False, image_copy=False):
    """Re-read the preserved Podman startup failure and its verified native absence."""
    require((successor_bank is None) == (successor is None), "continuation-seventeenth-successor-pair")
    ref = retirement["original_bootstrap"]
    bank = retirement["original_bank"]
    original = retirement["original_record"]
    old = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(old.value)
    if image_copy:
        require(verified_start is True and bound_exit is True, "continuation-twenty-first-image-domain")
        source, run, controller, job = (operating_cells.TWENTY_FIRST_MAIN, operating_cells.TWENTY_FIRST_RUN,
            operating_cells.NINETEENTH_SUCCESSOR_REUSABLE, operating_cells.TWENTY_FIRST_CHECKS[0])
        previous_schema, expected_lease = 20, operating_cells.TWENTY_FIRST_LEASE
        read_journal = _twenty_first_journal
    elif verified_start:
        source, run, controller, job = (operating_cells.NINETEENTH_MAIN, operating_cells.NINETEENTH_RUN,
            operating_cells.EIGHTEENTH_SUCCESSOR_REUSABLE, operating_cells.NINETEENTH_CHECKS[0])
        previous_schema, expected_lease = 18, operating_cells.NINETEENTH_LEASE
        read_journal = _nineteenth_journal
    elif bound_exit:
        source, run, controller, job = (operating_cells.EIGHTEENTH_MAIN, operating_cells.EIGHTEENTH_RUN,
            operating_cells.SEVENTEENTH_SUCCESSOR_REUSABLE, operating_cells.EIGHTEENTH_CHECKS[0])
        previous_schema, expected_lease = 17, operating_cells.EIGHTEENTH_LEASE
        read_journal = _eighteenth_journal
    else:
        source, run, controller, job = (operating_cells.SEVENTEENTH_MAIN, operating_cells.SEVENTEENTH_RUN,
            operating_cells.SIXTEENTH_SUCCESSOR_REUSABLE, operating_cells.SEVENTEENTH_CHECKS[0])
        previous_schema, expected_lease = 16, operating_cells.SEVENTEENTH_LEASE
        read_journal = _seventeenth_journal
    require(old.file_stamp[:2] == (ref["device"], ref["inode"])
            and qualified is not None and qualified[0]["schema"] == previous_schema and qualified[1] == previous
            and (qualified[0]["successor"]["source_sha"], qualified[0]["successor"]["run_id"],
                 qualified[0]["successor"]["reusable_sha"]) == (source, run, controller)
            and old.value["ledger_path"] == bank["path"] != successor_bank,
            "continuation-seventeenth-original-bootstrap")
    entries = {"configuration": retirement["new_entries"]["native_run_configuration_catalogue"],
               "intake": retirement["new_entries"]["native_intake_catalogue"]}
    _, configuration, origin = _retired_original_entries(old, entries, source, controller, run, job, revalidating=True)
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selected = registry.select(origin["invocation"]["selector"])
    require(selected.ledger_path == bank["path"], "continuation-seventeenth-original-registry")
    config, _, _ = preparation._config(configuration.preparation_config_path, configuration.preparation_config_sha256)
    parent = Path(config.lock_path).parent
    rows = read_journal(retirement, parent)
    lease = original["lease_id"]
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]), ledger.Ledger(
            bank["path"], clock=time.time) as store:
        if successor_bank is not None:
            fd = installation._open_directory(successor_bank)
            try:
                info = os.fstat(fd)
                require((info.st_dev, info.st_ino) != (bank["device"], bank["inode"]),
                        "continuation-seventeenth-bank-alias")
            finally:
                os.close(fd)
        path = str(store.path / "state.json")
        proof, _, stamp = installation._file(path, MAX_POLICY, private=True)
        require(proof.sha256 == bank["state_file_sha256"] and store.lease_ids() == (lease,),
                "continuation-seventeenth-original-bank")
        if verified_start:
            require(bank["state_file_identity"] == {"device": proof.device, "inode": proof.inode,
                    "stamp": list(stamp)}, "continuation-nineteenth-bank-file-identity")
        record = store.read(lease)
        require(lease == expected_lease and ledger.digest(record) == original["sha256"]
                and record["state"] == "prepared" and "owned_instance" not in record,
                "continuation-seventeenth-original-record")
        effects = record["effects"]
        unresolved = [(key, item["operation"], item["state"]) for key, item in effects.items()
                      if item["state"] != "verified"]
        if verified_start:
            effect = effects[original["start_effect_id"]]
            require(not unresolved and "custody" not in record and effect["operation"] == "engine-start"
                    and sum(row["operation"] == "engine-start" for row in effects.values()) == 1,
                    "continuation-nineteenth-start-binding")
            _nineteenth_private_diagnostics(parent, rows["diagnostic-archive.json"], effect, effects, run=run)
            if image_copy:
                _twenty_first_image_retirement(rows, effects, lease)
        else:
            effect = effects[original["unknown_effect_id"]]
            require(unresolved == [(original["unknown_effect_id"], "engine-start", "unknown")],
                    "continuation-seventeenth-original-unknown")
        terminal = record["native_terminal"]
        keep = store.read_policy(record["policy_sha256"])["retention_seconds"]
        exit_fields = {"engine_container_id", "engine_exit"} & effect.keys()
        require("engine_capture" in effect and "engine_process" in effect
                and exit_fields == ({"engine_container_id", "engine_exit"} if bound_exit else set())
                and (terminal["source_sha"], terminal["controller_sha"], terminal["run_id"], terminal["job_id"],
                     terminal["check_run_id"], terminal["run_attempt"], terminal["conclusion"])
                == (source, controller, run, job, job, 1, "failure")
                and keep == 14400 and terminal["completed_at"] + keep == retirement["retain_until"] <= time.time(),
                "continuation-seventeenth-original-terminal-retention")
        if bound_exit:
            _revalidate_oci_exit(lease, effect, original["engine_exit_sha256"],
                                 rows["podman-container-absence.json"]["proof"], exit_code=1 if verified_start else 126)
        complete = rows["complete-receipt.json"]
        require(complete["storage_policy_sha256"] == config.storage_quota_policy_sha256
                and complete["storage_unique_mount_id"] == retirement["storage_unique_mount_id"],
                "continuation-seventeenth-storage-binding")
        absence_options = {"expected_cookie": retirement["namespace_cookie"]}
        if verified_start:
            absence_options["original_withdrawal"] = True
        if image_copy:
            absence_options["private_image_removed"] = True
        _twelfth_resources_absent(configuration, selected, record, lease, rows, successor_bank, successor,
                                  **absence_options)
        after, _, after_stamp = installation._file(path, MAX_POLICY, private=True)
        require(store.read(lease) == record and (after, after_stamp) == (proof, stamp),
                "continuation-seventeenth-original-bank-drift")
    require(read_journal(retirement, parent) == rows and load_bootstrap(old.path, old.sha256) == old,
            "continuation-seventeenth-original-read-drift")


def _revalidate_oci_exit(lease, effect, exit_sha256, proof, *, exit_code=126):
    original_exit = effect["engine_exit"]
    ledger._validate_engine_exit(original_exit, effect)
    require(ledger.digest(original_exit) == exit_sha256 and original_exit["exit_code"] == exit_code
            and original_exit["signal"] is None and original_exit["stdout_state"] == "complete"
            and original_exit["stderr_state"] == "complete", "continuation-eighteenth-original-exit")
    expected = {
        "format": "podman-4.9-sqlite-and-containers-storage",
        "container_id_sha256": hashlib.sha256(effect["engine_container_id"].encode()).hexdigest(),
        "name": "lit-lease-" + lease, "engine_exit_sha256": exit_sha256,
        "manifest_sha256": effect["engine_capture"]["manifest_sha256"],
        "container_config_rows": 0, "container_state_rows": 0, "original_id_namespace_rows": 0,
        "storage_container_rows": 0, "cid_file_absent": True, "host_effects": 0,
    }
    engine._keys(proof, set(expected) | {"database_sha256", "volatile_catalogue_sha256"})
    require(all(type(proof[key]) is type(value) and proof[key] == value for key, value in expected.items())
            and engine._hash(proof["database_sha256"]) and engine._hash(proof["volatile_catalogue_sha256"]),
            "continuation-eighteenth-container-absence")


def _revalidate_twelfth_retirement(retirement, previous, successor_bank=None, successor=None):
    """Prove the original bank and the separate retirement without rewriting either."""
    require((successor_bank is None) == (successor is None), "continuation-twelfth-successor-pair")
    ref = retirement["original_bootstrap"]
    old = load_bootstrap(ref["path"], ref["sha256"])
    require(old.file_stamp[:2] == (ref["device"], ref["inode"]), "continuation-twelfth-original-bootstrap-identity")
    qualified = _continuation_receipt(old.value)
    original = retirement["original_record"]
    bank = retirement["original_bank"]
    lease_id = original["lease_id"]
    require(qualified is not None and qualified[0]["schema"] == 11 and qualified[1] == previous
            and qualified[0]["successor"]["source_sha"] == operating_cells.TWELFTH_MAIN
            and qualified[0]["successor"]["run_id"] == operating_cells.TWELFTH_RUN
            and qualified[0]["successor"]["reusable_sha"] == operating_cells.ELEVENTH_SUCCESSOR_REUSABLE
            and old.value["ledger_path"] == bank["path"] != successor_bank and lease_id == operating_cells.TWELFTH_LEASE,
            "continuation-twelfth-original-bootstrap")
    entries = {"configuration": retirement["new_entries"]["native_run_configuration_catalogue"],
               "intake": retirement["new_entries"]["native_intake_catalogue"]}
    _, configuration, origin = _retired_original_entries(old, entries, operating_cells.TWELFTH_MAIN,
        operating_cells.ELEVENTH_SUCCESSOR_REUSABLE, operating_cells.TWELFTH_RUN,
        operating_cells.TWELFTH_CHECKS[0], revalidating=True)
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selector = origin["invocation"]["selector"]
    selected = registry.select(selector)
    require(selected.ledger_path == bank["path"], "continuation-twelfth-original-registry")
    rows = _twelfth_journal(retirement)
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]):
        with ledger.Ledger(bank["path"], clock=time.time) as store:
            if successor_bank is not None:
                fd = installation._open_directory(successor_bank)
                try:
                    info = os.fstat(fd)
                    require((info.st_dev, info.st_ino) != (bank["device"], bank["inode"]),
                            "continuation-twelfth-bank-alias")
                finally:
                    os.close(fd)
            path = bank["path"] + "/state.json"
            proof, _, stamp = installation._file(path, MAX_POLICY, private=True, keep=False)
            require(proof.sha256 == bank["state_file_sha256"] and store.lease_ids() == (lease_id,),
                    "continuation-twelfth-original-bank")
            record = store.read(lease_id)
            require(ledger.digest(record) == original["sha256"] and record["state"] == "prepared"
                    and "owned_instance" not in record
                    and [(key, item["operation"], item["state"]) for key, item in record["effects"].items()
                         if item["state"] != "verified"] == [(original["unknown_effect_id"], "engine-start", "unknown")],
                    "continuation-twelfth-original-unknown-preserved")
            terminal = record["native_terminal"]
            start = record["effects"][original["unknown_effect_id"]]
            require("engine_capture" in start and not {"engine_container_id", "engine_process", "engine_exit"} & start.keys()
                    and terminal["source_sha"] == operating_cells.TWELFTH_MAIN
                    and terminal["controller_sha"] == operating_cells.ELEVENTH_SUCCESSOR_REUSABLE
                    and terminal["run_id"] == operating_cells.TWELFTH_RUN
                    and terminal["job_id"] == terminal["check_run_id"] == operating_cells.TWELFTH_CHECKS[0]
                    and terminal["run_attempt"] == 1 and terminal["conclusion"] == "failure"
                    and store.read_policy(record["policy_sha256"])["retention_seconds"] == 14400
                    and terminal["completed_at"] + 14400 == retirement["retain_until"] <= time.time(),
                    "continuation-twelfth-original-terminal-retention")
            _twelfth_resources_absent(configuration, selected, record, lease_id, rows, successor_bank, successor)
            after, _, after_stamp = installation._file(path, MAX_POLICY, private=True, keep=False)
            require(store.read(lease_id) == record and (after, after_stamp) == (proof, stamp),
                    "continuation-twelfth-original-bank-drift")
    require(_twelfth_journal(retirement) == rows and load_bootstrap(old.path, old.sha256) == old,
            "continuation-twelfth-original-read-drift")


def _twelfth_resources_absent(configuration, selected, record, lease_id, rows, successor_bank, successor,
                              *, expected_cookie=1359, sealed_tree_paths=False, original_withdrawal=False,
                              private_image_removed=False):
    from types import SimpleNamespace
    from . import cleanup_storage, engine_executor, incus_admin, incus_mutation, network_fence, storage_quota

    config, _, _ = preparation._config(configuration.preparation_config_path, configuration.preparation_config_sha256)
    cell, _, _ = cell_contract._sealed(selected.cell_config_path, selected.cell_sha256)
    environment = cell_contract._environment(cell, selected.identity, record["identity"])
    data = cell_contract._descriptor(cell["engine"], environment, selected.identity, lease_id,
                                     record["expires_at"], record["created_at"])
    descriptor = cell["engine"]["paths"]["descriptor"] + "/" + lease_id + ".json"
    paths = {
        "graph-remove": data["engine"]["storage_root"], "runroot-remove": data["engine"]["runroot"],
        "output-remove": data["output_path"], "context-remove": data["context_path"],
        "descriptor-unlink": descriptor,
    }
    cleanup_storage._absent(paths.values())
    descriptor_metadata = rows["descriptor-unlink-receipt.json"]["metadata"]
    require(descriptor_metadata.get("sha256") == ledger.digest(data), "continuation-twelfth-original-descriptor")
    fence, = (effect["fence"] for effect in record["effects"].values()
              if effect["operation"] == "fence-create" and effect["state"] == "verified")
    namespace = engine._keys(rows["complete-receipt.json"]["namespace"],
                             {"device", "inode", "host_ifindex", "cookie", "boot_id"})
    coordinates = (fence["netns_device"], fence["netns_inode"])
    require((namespace["device"], namespace["inode"]) == coordinates
            and namespace["boot_id"] == fence["boot_id"] and namespace["host_ifindex"] == fence["host_ifindex"],
            "continuation-twelfth-original-namespace")
    cookie = engine._integer(namespace["cookie"], 1, 2**64 - 1)
    require(cookie == expected_cookie, "continuation-twelfth-original-namespace-cookie")
    policy = network_fence._bound_policy(config.network_fence_policy_path, config.network_fence_policy_sha256, config)
    host = network_fence._host_namespace()
    _twelfth_host_fence(config, namespace["host_ifindex"], successor_bank, successor, original_lease=lease_id)
    target = cell_contract._incus(cell["incus"], environment, lease_id, selected.cell_sha256)
    owner = incus_mutation.Ownership(**target["ownership"])
    project = incus_mutation.ProjectSpec(target["project"], target["network"], target["pool"],
        incus_mutation.ProjectLimits(**target["project_limits"]), owner)
    bridge = incus_mutation.BridgeSpec(target["network"], target["ipv4_address"], target["dns_domain"], owner)
    client = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path,
        target["project"], target["network"], "default", target["pool"], ()))
    mutator = incus_mutation.RootIncusMutator(client, project, bridge)
    certificate, = (effect["certificate_scope"]["initial_fingerprint"] for effect in record["effects"].values()
                    if effect["operation"] == "certificate-create" and effect["state"] == "verified")
    if not original_withdrawal:
        require(rows["certificate-revoke-receipt.json"]["metadata"].get("fingerprint") == certificate,
                "continuation-twelfth-original-certificate-binding")
    for _ in range(2):
        require(all(mutator.readback(kind)["state"] == "absent_observed"
                    for kind in ("project", "bridge", "profile")), "continuation-twelfth-incus-resource-returned")
        if private_image_removed:
            require(mutator._image_observe() is None, "continuation-twenty-first-private-image-returned")
        certs, _ = incus_mutation._certificate_inventory(client)
        require(not any(v["name"] == "lit-lease-" + lease_id or target["project"] in v["projects"]
                        or v["fingerprint"] == certificate for v in certs), "continuation-twelfth-certificate-returned")
        links = network_fence._ip(policy, "link", "show")
        require(links and all(row.get("ifname") != "lth" + lease_id[:12]
                              and row.get("ifindex") != namespace["host_ifindex"] for row in links),
                "continuation-twelfth-host-link-returned")
        require(not os.path.lexists("/run/netns/lit-lease-" + lease_id), "continuation-twelfth-alias-returned")
        engine_executor._slice_inactive(lease_id)
    record_proof = rows["complete-receipt.json"]
    require(record_proof["storage_policy_sha256"] == config.storage_quota_policy_sha256,
            "continuation-twelfth-storage-policy")
    with (storage_quota._acquire_paths(config.storage_quota_policy_path, config.storage_quota_policy_sha256, ()),
          _historical_namespace_coordinates(successor_bank, successor,
            original_namespace=coordinates, original_cookie=cookie) as former):
        roots, opened = [], []
        maximum, seconds = cleanup_storage._cleanup_limits(config)
        identities = _twelfth_storage_identities(rows["storage-identities.json"], maximum)
        observed_identities = set() if successor_bank is not None and _twelfth_successor_storage_started(
            successor_bank, successor, record_proof["at"], original_lease=lease_id) else identities
        try:
            for step, path in paths.items():
                metadata = rows[step + "-receipt.json"]["metadata"]
                if sealed_tree_paths and step != "descriptor-unlink":
                    # These journals recorded the tree identity under its
                    # fixed role. Its path comes from the sealed old cell.
                    engine._keys(metadata, {"device", "inode", "owner_uid", "mode", "entries",
                                            "metadata_sha256", "mount_id", "unique_mount_id"})
                    require(metadata["unique_mount_id"] == record_proof["storage_unique_mount_id"],
                            "continuation-retirement-tree-mount-drift")
                else:
                    require(metadata.get("path") == path, "continuation-twelfth-original-storage-path")
                device = engine._integer(metadata["device"], 1, 2**63 - 1)
                inode = engine._integer(metadata["inode"], 1, 2**63 - 1)
                fd = installation._open_directory(str(Path(path).parent))
                opened.append(fd)
                require((device, inode) in identities and os.fstat(fd).st_dev == device
                        and storage_quota._mount_id(fd) == metadata["mount_id"]
                        and cleanup_storage._unique_mount_id(fd) == record_proof["storage_unique_mount_id"],
                        "continuation-twelfth-original-storage-mount")
                roots.append((path, device, metadata["mount_id"]))
            end = time.monotonic() + seconds
            mounts = cleanup_storage._consumer_mount_rows(cleanup_storage._consumer_read(
                Path("/proc/self/mountinfo"), 4 * 1024**2, end), end)
            targets = cleanup_storage._consumer_mount_targets(mounts, roots)
            for _ in range(2):
                cleanup_storage._no_consumers(data, descriptor, lease_id, opened, end, observed_identities, targets,
                                              forbidden_namespace=former)
        finally:
            for fd in reversed(opened):
                os.close(fd)
        historical = SimpleNamespace(st_dev=former[0], st_ino=former[1]) if former else None
        for _ in range(2):
            network_fence._namespace_refs_drained(-1, historical, cookie)
    cleanup_storage._absent(paths.values())
    _twelfth_host_fence(config, namespace["host_ifindex"], successor_bank, successor, original_lease=lease_id)
    require(network_fence._host_namespace() == host, "continuation-twelfth-host-namespace-drift")


def _twelfth_successor_storage_started(bank, successor, completed_at, *,
                                      original_lease=operating_cells.TWELFTH_LEASE):
    """Once exact storage allocation begins, released inode numbers can be reused.

    The immutable retirement journal already proves that all old objects were
    unlinked and had no surviving references. The old paths, mounts and
    namespace are still checked. Check the former inode numbers before the
    first authorized allocation, while those numbers are unambiguous.
    """
    with ledger.Ledger(bank, clock=time.time) as store, store._transaction(read_only=True) as state:
        allocated = False
        for identifier, record in state["leases"].items():
            who = record["identity"]
            require(identifier != original_lease and (who["run_id"], who["caller_sha"], who["reusable_sha"])
                    == (successor["run_id"], successor["source_sha"], successor["reusable_sha"])
                    and record["created_at"] >= completed_at, "continuation-twelfth-storage-generation")
            for row in record["effects"].values():
                operation = row["operation"]
                if operation in {"context-create", "engine-prepare"}:
                    target = "context:" + record["cell_sha256"] if operation == "context-create" else "engine:" + identifier
                    require(row["target"] == target and row["state"] in {"intent", "unknown", "verified"},
                            "continuation-twelfth-storage-intent")
                    allocated = True
        return allocated


def _twelfth_storage_identities(value, maximum):
    entries = engine._keys(value, {"identities"})["identities"]
    require(type(entries) is list and 1 <= len(entries) <= maximum, "continuation-twelfth-storage-identities")
    identities = set()
    for entry in entries:
        require(type(entry) is list and len(entry) == 2, "continuation-twelfth-storage-identity")
        device, inode = (engine._integer(number, 1, 2**63 - 1) for number in entry)
        identities.add((device, inode))
    require(len(identities) == len(entries), "continuation-twelfth-storage-duplicate")
    return identities


def _twelfth_successor_host_grant_snapshot(store, successor, original_lease, lease_ids):
    """Authenticate current leases and prove whether any host grant was bound."""
    reason = "continuation-twelfth-host-fence-withdrawn"
    snapshot = []
    granted = False
    for lease_id in lease_ids:
        record = store.read(lease_id)
        who = record["identity"]
        require(lease_id != original_lease
                and (who["run_id"], who["caller_sha"], who["reusable_sha"])
                == (successor["run_id"], successor["source_sha"], successor["reusable_sha"]),
                reason)
        granted = granted or any(
            "host_api_authorization" in effect for effect in record["effects"].values())
        snapshot.append((lease_id, ledger.canonical(record)))
    return granted, tuple(snapshot)


def _twelfth_retained_host_gate(store, baseline, original_ifindex, original_lease,
                                retained, deadline, lease_ids, successor_snapshot,
                                claimants):
    """Bind the unchanged host deadline to C55 before any C56 grant marker."""
    reason = "continuation-twelfth-host-fence-withdrawn"
    record = identity.decode_json(retained.canonical_record)
    require(ledger.canonical(record) == retained.canonical_record
            and type(retained.lease_id) is str
            and re.fullmatch(r"[0-9a-f]{32}", retained.lease_id) is not None
            and engine._integer(retained.host_ifindex), reason)
    if original_lease == retained.lease_id:
        require(original_ifindex == retained.host_ifindex, reason)
    _twelfth_original_withdrawn_host_gate(
        record, baseline, retained.host_ifindex, deadline,
        original_lease=retained.lease_id,
        original_identity=retained.source_identity)
    require(store.lease_ids() == lease_ids
            and all(ledger.canonical(store.read(lease_id)) == raw
                    for lease_id, raw in successor_snapshot)
            and store.host_api_claimants(
                baseline["policy_sha256"], baseline["baseline_sha256"]) == claimants,
            reason)


def _twelfth_host_fence(config, original_ifindex, successor_bank, successor, *,
                        original_lease=operating_cells.TWELFTH_LEASE):
    """The original tuple must stay absent even while a successor owns the table."""
    from . import host_api_fence

    policy = host_api_fence._bound(config.host_api_fence_policy_path, config.host_api_fence_policy_sha256, config)
    bank = nullcontext() if successor_bank is None else ledger.Ledger(successor_bank, clock=time.time)
    with host_api_fence._host(policy), bank as store:
        baseline = host_api_fence._baseline(policy)
        claimants = () if store is None else store.host_api_claimants(policy.sha256, baseline["baseline_sha256"])
        if not claimants:
            if store is None:
                handle, _, expires, deadline = host_api_fence._readback(policy, expected_deadline=0)
                require(deadline == 0, "continuation-twelfth-host-fence-baseline")
            else:
                handle, _, expires, deadline = host_api_fence._readback(policy)
            require(handle == baseline["nft_table_handle"] and expires == 0,
                    "continuation-twelfth-host-fence-baseline")
            if deadline:
                lease_ids = store.lease_ids()
                retained = (successor.retained_host_gate
                            if type(successor) is _BoundSuccessor else None)
                granted, successor_snapshot = _twelfth_successor_host_grant_snapshot(
                    store, successor, original_lease, lease_ids)
                if not granted and retained is not None:
                    _twelfth_retained_host_gate(
                        store, baseline, original_ifindex, original_lease,
                        retained, deadline, lease_ids, successor_snapshot, ())
                else:
                    _twelfth_withdrawn_host_gate(store, baseline, original_ifindex, successor, deadline,
                                                original_lease=original_lease)
            return
        require(len(claimants) == 1, "continuation-twelfth-host-fence-owner")
        active = store.read(claimants[0])
        who = active["identity"]
        require((who["run_id"], who["caller_sha"], who["reusable_sha"])
                == (successor["run_id"], successor["source_sha"], successor["reusable_sha"])
                and claimants[0] != original_lease and active["state"] != "closed",
                "continuation-twelfth-host-fence-successor")
        creators = [row for row in active["effects"].values()
                    if row["operation"] == "fence-create" and row["state"] == "verified"]
        require(len(creators) == 1 and creators[0].get("host_api") == baseline
                and "fence" in creators[0], "continuation-twelfth-host-fence-creator")
        archived = {ledger.digest(item) for item in active["authorizations"]}
        renewals = [row["host_api_authorization"] for row in active["effects"].values()
                    if row["operation"] == "fence-renew" and row["state"] == "verified"
                    and "host_api_authorization" in row
                    and row["host_api_authorization"]["authorization_sha256"] in archived]
        require(len({row["authorization_sha256"] for row in renewals}) == len(renewals),
                "continuation-twelfth-host-fence-authorization")
        grant = max(renewals, key=lambda row: row["issued_boot_ns"], default=None)
        lease_ids = store.lease_ids()
        granted, successor_snapshot = _twelfth_successor_host_grant_snapshot(
            store, successor, original_lease, lease_ids)
        retained = (successor.retained_host_gate
                    if type(successor) is _BoundSuccessor else None)
        pair = None
        if grant is not None:
            pair = (grant["host_ifindex"], grant["peer_ipv4"])
            require(pair[0] != original_ifindex and pair[0] == creators[0]["fence"]["host_ifindex"]
                    and grant["baseline_sha256"] == baseline["baseline_sha256"],
                    "continuation-twelfth-host-fence-original-tuple")
        handle, _, expires, deadline = host_api_fence._readback(
            policy, tuple_value=pair, maximum_ms=5400000, allow_expiring=True)
        if not granted and retained is not None and deadline:
            require(handle == baseline["nft_table_handle"] and expires == 0
                    and creators[0]["fence"]["host_ifindex"] != retained.host_ifindex,
                    "continuation-twelfth-host-fence-original-tuple")
            _twelfth_retained_host_gate(
                store, baseline, original_ifindex, original_lease,
                retained, deadline, lease_ids, successor_snapshot, claimants)
            return
        require(handle == baseline["nft_table_handle"]
                and (deadline == expires == 0 or grant is not None and deadline == grant["allow_expires_at"])
                and store.read(claimants[0]) == active
                and store.host_api_claimants(policy.sha256, baseline["baseline_sha256"]) == claimants,
                "continuation-twelfth-host-fence-read-drift")


def _twelfth_withdrawn_host_gate(store, baseline, original_ifindex, successor, deadline, *,
                                 original_lease=operating_cells.TWELFTH_LEASE):
    """Bind an empty gate's retained deadline to its last exact, withdrawn grant."""
    reason = "continuation-twelfth-host-fence-withdrawn"
    lease_ids = store.lease_ids()
    grants = []
    for lease_id in lease_ids:
        record = store.read(lease_id)
        identity = record["identity"]
        require(lease_id != original_lease
                and (identity["run_id"], identity["caller_sha"], identity["reusable_sha"])
                == (successor["run_id"], successor["source_sha"], successor["reusable_sha"]), reason)
        for effect in record["effects"].values():
            authorization = effect.get("host_api_authorization")
            if (effect["state"] == "verified" and authorization
                    and authorization["baseline_sha256"] == baseline["baseline_sha256"]):
                grants.append((authorization["issued_boot_ns"], lease_id, record, effect))
    require(grants, reason)
    newest = max(grant[0] for grant in grants)
    latest = [grant for grant in grants if grant[0] == newest]
    require(len(latest) == 1, reason)
    _, lease_id, record, grant = latest[0]
    authorization = grant["host_api_authorization"]
    target = "fence:" + lease_id
    creator = [row for row in record["effects"].values()
               if row["operation"] == "fence-create" and row["state"] == "verified" and row["target"] == target]
    withdrawal = [row for row in record["effects"].values()
                  if row["operation"] == "fence-disable" and row["state"] == "verified" and row["target"] == target]
    removal = [row for row in record["effects"].values()
               if row["operation"] == "fence-remove" and row["state"] == "verified" and row["target"] == target]
    require(len(creator) == len(withdrawal) == len(removal) == 1
            and creator[0].get("host_api") == baseline
            and creator[0].get("fence", {}).get("host_ifindex") == authorization["host_ifindex"] != original_ifindex
            and grant["operation"] == "fence-renew" and grant["state"] == "verified"
            and authorization["allow_expires_at"] == deadline
            and withdrawal[0].get("host_api_withdrawal") == {"baseline_sha256": baseline["baseline_sha256"]}
            and creator[0]["at"] <= grant["at"] <= withdrawal[0]["at"] <= removal[0]["at"]
            and store.read(lease_id) == record and store.lease_ids() == lease_ids
            and not store.host_api_claimants(baseline["policy_sha256"], baseline["baseline_sha256"]), reason)


def _twelfth_original_withdrawn_host_gate(record, baseline, original_ifindex, deadline, *,
                                          original_lease, original_identity):
    """Bind an empty successor bank to the exact retained original grant."""
    reason = "continuation-twelfth-host-fence-withdrawn"
    identity = record.get("identity", {})
    require(type(original_identity) is tuple and len(original_identity) == 3
            and record.get("state") == "closed"
            and (identity.get("run_id"), identity.get("caller_sha"), identity.get("reusable_sha"))
            == original_identity, reason)
    authorizations = {ledger.digest(row): row for row in record.get("authorizations", ())}
    require(len(authorizations) == len(record.get("authorizations", ())), reason)
    grants = []
    for effect in record.get("effects", {}).values():
        authorization = effect.get("host_api_authorization")
        if (effect.get("operation") == "fence-renew" and effect.get("state") == "verified"
                and authorization is not None
                and authorization.get("baseline_sha256") == baseline["baseline_sha256"]):
            source = authorizations.get(authorization.get("authorization_sha256"))
            require(source is not None, reason)
            grants.append((authorization["issued_boot_ns"], effect, authorization, source))
    require(grants, reason)
    newest = max(row[0] for row in grants)
    latest = [row for row in grants if row[0] == newest]
    require(len(latest) == 1, reason)
    _, grant, authorization, source = latest[0]
    target = "fence:" + original_lease
    creator = [row for row in record["effects"].values()
               if row.get("operation") == "fence-create" and row.get("state") == "verified"
               and row.get("target") == target]
    withdrawal = [row for row in record["effects"].values()
                  if row.get("operation") == "fence-disable" and row.get("state") == "verified"
                  and row.get("target") == target]
    removal = [row for row in record["effects"].values()
               if row.get("operation") == "fence-remove" and row.get("state") == "verified"
               and row.get("target") == target]
    require(len(creator) == len(withdrawal) == len(removal) == 1
            and creator[0].get("host_api") == baseline
            and creator[0].get("fence", {}).get("host_ifindex")
            == authorization.get("host_ifindex") == original_ifindex
            and grant.get("target") == target + ":" + source["token_id_sha256"]
            and authorization.get("allow_expires_at") == deadline
            and withdrawal[0].get("host_api_withdrawal")
            == {"baseline_sha256": baseline["baseline_sha256"]}
            and creator[0]["at"] <= grant["at"] <= withdrawal[0]["at"] <= removal[0]["at"], reason)


def _verify_closed_original_record(store, registry, selector, configuration, retirement):
    state_path = str(store.path / "state.json")
    proof, _, stamp = installation._file(state_path, MAX_POLICY, private=True, keep=False)
    lease = retirement["lease_id"]
    require(proof.sha256 == retirement["bank"]["state_file_sha256"] and store.lease_ids() == (lease,),
            "continuation-eleventh-original-bank-drift")
    record = store.read(lease)
    require(ledger.digest(record) == retirement["record_sha256"] and record["state"] == "closed"
            and "owned_instance" not in record
            and not any(effect["operation"] == "engine-start" for effect in record["effects"].values()),
            "continuation-eleventh-original-record-drift")
    terminal = record["native_terminal"]
    custody = record["partial_preparation_custody"]
    retention = store.read_policy(record["policy_sha256"])["retention_seconds"]
    require(terminal["run_id"] == operating_cells.ELEVENTH_RUN and terminal["run_attempt"] == 1
            and terminal["job_id"] == terminal["check_run_id"] == operating_cells.ELEVENTH_CHECKS[0]
            and terminal["source_sha"] == operating_cells.ELEVENTH_MAIN
            and terminal["controller_sha"] == operating_cells.TENTH_SUCCESSOR_REUSABLE
            and terminal["conclusion"] == "failure" and retention == 14400
            and terminal["completed_at"] + retention == custody["retain_until"] == retirement["retain_until"]
            <= record["closed_at"] == retirement["closed_at"] <= time.time(),
            "continuation-eleventh-original-retention")
    ledger.Ledger._cleanup_complete(list(record["effects"].values()))
    owner = cell_contract.partial_preparation_owner(registry, selector, store, lease)
    absent = _closed_preparation_absence(configuration, owner, store)
    after, _, after_stamp = installation._file(state_path, MAX_POLICY, private=True, keep=False)
    require(ledger.digest(absent) == retirement["native_absence_sha256"]
            and store.read(lease) == record and after.sha256 == proof.sha256 and after_stamp == stamp,
            "continuation-eleventh-original-absence-drift")


def _check_empty_previous_bank(bank, current_path):
    require(bank["path"] != current_path, "continuation-tenth-bank-reuse")
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]):
        with ledger.Ledger(bank["path"]) as old:
            require(old.lease_ids() == (), "continuation-tenth-original-lease")
            fd = installation._open_directory(current_path)
            try:
                current = os.fstat(fd)
                require((current.st_dev, current.st_ino) != (bank["device"], bank["inode"]),
                        "continuation-tenth-bank-alias")
            finally:
                os.close(fd)


def _revalidate_sixteenth_prelease(retirement, successor_bank):
    _revalidate_prelease_origin(retirement, successor_bank, 15, operating_cells.SIXTEENTH_RUN,
                                operating_cells.SIXTEENTH_MAIN, "continuation-sixteenth")


def _revalidate_thirty_fifth_prelease(receipt, successor_bank):
    retired = receipt["retirement"]
    previous = {
        "previous_bootstrap": retired["original_bootstrap"],
        "previous_bank": retired["original_bank"],
        "previous_qualification": receipt["previous_qualification"],
    }
    _revalidate_prelease_origin(previous, successor_bank, 34, operating_cells.THIRTY_FIFTH_RUN,
                                operating_cells.THIRTY_FIFTH_MAIN, "continuation-thirty-fifth")


def _revalidate_prelease_origin(retirement, successor_bank, schema, run_id, source, reason, *,
                               require_state_identity=False):
    """Preserve the failed start's bootstrap and bank before the first lease."""
    ref = retirement["previous_bootstrap"]
    bank = retirement["previous_bank"]
    original = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(original.value)
    require(original.file_stamp[:2] == (ref["device"], ref["inode"])
            and qualified is not None and qualified[0]["schema"] == schema
            and qualified[1] == retirement["previous_qualification"]
            and qualified[0]["successor"]["run_id"] == run_id
            and qualified[0]["successor"]["source_sha"] == source
            and original.value["ledger_path"] == bank["path"], reason + "-original-bootstrap")
    _check_empty_previous_bank(bank, successor_bank)
    path = str(Path(bank["path"]) / "state.json")
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]):
        with ledger.Ledger(bank["path"]) as store, store._transaction(read_only=True) as state:
            proof, _, _ = installation._file(path, MAX_POLICY, private=True)
            require(proof.sha256 == bank["state_file_sha256"] and not state["leases"] and not state["tokens"],
                    reason + "-original-prelease-state")
            if require_state_identity:
                require((proof.device, proof.inode) == (bank["state_file_device"], bank["state_file_inode"]),
                        reason + "-original-state-file-identity")
    require(load_bootstrap(original.path, original.sha256) == original, reason + "-original-drift")


def _revalidate_fiftieth_prelease(receipt, successor_bank, successor, *, current_successor=None):
    """Preserve C50's challenge-only bank and its exact Schema-49 history."""
    require(current_successor is None or type(current_successor) is _BoundSuccessor,
            "continuation-fiftieth-current-host-gate-binding")
    retired = receipt["retirement"]
    previous = {
        "previous_bootstrap": retired["original_bootstrap"],
        "previous_bank": retired["original_bank"],
        "previous_qualification": receipt["previous_qualification"],
    }
    _revalidate_prelease_origin(
        previous, successor_bank, 49, operating_cells.FIFTIETH_RUN,
        operating_cells.FIFTIETH_MAIN, "continuation-fiftieth")
    ref = retired["original_bootstrap"]
    original = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(original.value)
    require(qualified is not None and qualified[0]["schema"] == 49
            and qualified[1] == receipt["previous_qualification"]
            and qualified[0]["successor"]["source_sha"] == operating_cells.FIFTIETH_MAIN
            and qualified[0]["successor"]["run_id"] == operating_cells.FIFTIETH_RUN
            and qualified[0]["successor"]["reusable_sha"] == operating_cells.FIFTIETH_REUSABLE,
            "continuation-fiftieth-original-bootstrap")
    failed, _, _ = _failed_delivery_receipt(qualified[0])
    require(failed == receipt["previous_failed_delivery"],
            "continuation-fiftieth-previous-delivery")
    arguments = (failed, receipt["previous_qualification"], successor_bank, successor)
    if current_successor is None:
        bound_successor = _revalidate_forty_ninth_failed_delivery(*arguments)
    else:
        bound_successor = _revalidate_forty_ninth_failed_delivery(
            *arguments, current_successor=current_successor)
    require(load_bootstrap(original.path, original.sha256) == original,
            "continuation-fiftieth-original-drift")
    return bound_successor if current_successor is None else current_successor


def _revalidate_fifty_sixth_prelease(receipt, successor_bank, successor, *, current_successor=None):
    """Preserve C57's challenge-only bank and its exact Schema-55 history."""
    retired = receipt["retirement"]
    previous = {
        "previous_bootstrap": retired["original_bootstrap"],
        "previous_bank": retired["original_bank"],
        "previous_qualification": receipt["previous_qualification"],
    }
    _revalidate_prelease_origin(
        previous, successor_bank, 55, operating_cells.FIFTY_SIXTH_RUN,
        operating_cells.FIFTY_SIXTH_MAIN, "continuation-fifty-sixth")
    ref = retired["original_bootstrap"]
    original = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(original.value)
    require(qualified is not None and qualified[0]["schema"] == 55
            and qualified[1] == receipt["previous_qualification"]
            and qualified[0]["successor"]["source_sha"] == operating_cells.FIFTY_SIXTH_MAIN
            and qualified[0]["successor"]["run_id"] == operating_cells.FIFTY_SIXTH_RUN
            and qualified[0]["successor"]["reusable_sha"] == operating_cells.FIFTY_SIXTH_REUSABLE,
            "continuation-fifty-sixth-original-bootstrap")
    failed, _, _ = _failed_delivery_receipt(qualified[0])
    require(failed == receipt["previous_failed_delivery"],
            "continuation-fifty-sixth-previous-delivery")
    arguments = (failed, receipt["previous_qualification"], successor_bank, successor)
    if current_successor is None:
        bound_successor = _revalidate_fifty_fifth_failed_delivery(*arguments)
    else:
        bound_successor = _revalidate_fifty_fifth_failed_delivery(*arguments, current_successor=current_successor)
    require(load_bootstrap(original.path, original.sha256) == original,
            "continuation-fifty-sixth-original-drift")
    return bound_successor


def _revalidate_fifty_seventh_prelease(receipt, successor_bank):
    _revalidate_sealed_intake_only_prelease(
        receipt, successor_bank, 56, operating_cells.FIFTY_SEVENTH_RUN,
        operating_cells.FIFTY_SEVENTH_MAIN,
        operating_cells.FIFTY_SEVENTH_REUSABLE,
        operating_cells.FIFTY_SEVENTH_CHECKS[0],
        "continuation-fifty-seventh")


def _revalidate_fifty_first_prelease(receipt, successor_bank):
    _revalidate_sealed_intake_only_prelease(
        receipt, successor_bank, 50, operating_cells.FIFTY_FIRST_RUN,
        operating_cells.FIFTY_FIRST_MAIN, operating_cells.FIFTY_FIRST_REUSABLE,
        operating_cells.FIFTY_FIRST_CHECKS[0], "continuation-fifty-first")


def _revalidate_fifty_second_prelease(receipt, successor_bank):
    """Keep C52's exact unsealed intake prefix outside the next run."""
    retired = receipt["retirement"]
    previous = {
        "previous_bootstrap": retired["original_bootstrap"],
        "previous_bank": retired["original_bank"],
        "previous_qualification": receipt["previous_qualification"],
    }
    _revalidate_prelease_origin(
        previous, successor_bank, 51, operating_cells.FIFTY_SECOND_RUN,
        operating_cells.FIFTY_SECOND_MAIN, "continuation-fifty-second")
    _revalidate_fifty_second_intake_prefix(retired["intake_prefix"])


def _revalidate_fifty_third_prelease(receipt, successor_bank):
    _revalidate_sealed_intake_only_prelease(
        receipt, successor_bank, 52, operating_cells.FIFTY_THIRD_RUN,
        operating_cells.FIFTY_THIRD_MAIN, operating_cells.FIFTY_THIRD_REUSABLE,
        operating_cells.FIFTY_THIRD_CHECKS[0], "continuation-fifty-third")


def _revalidate_fifty_fourth_prelease(receipt, successor_bank):
    """Preserve C54's challenge-only bank and exact Schema-53 history."""
    retired = receipt["retirement"]
    previous = {
        "previous_bootstrap": retired["original_bootstrap"],
        "previous_bank": retired["original_bank"],
        "previous_qualification": receipt["previous_qualification"],
    }
    _revalidate_prelease_origin(
        previous, successor_bank, 53, operating_cells.FIFTY_FOURTH_RUN,
        operating_cells.FIFTY_FOURTH_MAIN, "continuation-fifty-fourth")


def _revalidate_fifty_second_intake_prefix(prefix):
    _revalidate_unsealed_intake_prefix(prefix, operating_cells.FIFTY_SECOND_RUN, operating_cells.FIFTY_SECOND_MAIN,
        operating_cells.FIFTY_SECOND_REUSABLE, operating_cells.FIFTY_SECOND_CHECKS[0], reason="continuation-fifty-second")


def _revalidate_unsealed_intake_prefix(prefix, run_id, source, reusable, check_run_id, *, reason):
    """Re-read the four archived intake files in their original root directory."""
    path = Path(run_intake.ROOT) / prefix["name"]
    fd = installation._open_directory(str(path))
    try:
        stamp = run_intake._directory_identity(fd)
        intent, digest, intent_stamp = run_intake._read_at(fd, "intent.json")
        require(stamp[:2] == (prefix["device"], prefix["inode"])
                and digest == prefix["intent_sha256"]
                and run_intake._entries(fd) == run_intake.INVENTORY - {"sealed.json"},
                reason + "-unsealed-intake")
        binding, job = intent["binding"], intent["original_job"]
        require(intent["schema"] == binding["schema"] == 1
                and ledger.digest(binding) == prefix["name"]
                and binding["source"] == {
                    "repository": SOURCE, "repository_id": 1103407173,
                    "commit_sha": source,
                }
                and binding["controller"] == {
                    "repository": VALIDATION, "repository_id": 1269461997,
                    "commit_sha": reusable,
                }
                and binding["artifact"]["run_id"] == job["run_id"] == run_id
                and binding["artifact"]["head_sha"] == source
                and binding["artifact"]["run_attempt"] == 1
                and job["job_id"] == job["check_run_id"] == check_run_id,
                reason + "-original-job")
        require(_fifth_retired_entry(path) == prefix["inventory_sha256"]
                and run_intake._read_at(fd, "intent.json")[1:] == (digest, intent_stamp)
                and run_intake._entries(fd) == run_intake.INVENTORY - {"sealed.json"}
                and run_intake._directory_identity(fd) == stamp,
                reason + "-original-intake-drift")
    finally:
        os.close(fd)


def _revalidate_twentieth_prelease(receipt, successor_bank):
    _revalidate_sealed_intake_only_prelease(
        receipt, successor_bank, 19, operating_cells.TWENTIETH_RUN, operating_cells.TWENTIETH_MAIN,
        operating_cells.NINETEENTH_SUCCESSOR_REUSABLE, operating_cells.TWENTIETH_CHECKS[0],
        "continuation-twentieth")


def _revalidate_forty_sixth_prelease(receipt, successor_bank):
    _revalidate_sealed_intake_only_prelease(
        receipt, successor_bank, 45, operating_cells.FORTY_SIXTH_RUN, operating_cells.FORTY_SIXTH_MAIN,
        operating_cells.FORTY_FIFTH_SUCCESSOR_REUSABLE, operating_cells.FORTY_SIXTH_CHECKS[0],
        "continuation-forty-sixth")


def _revalidate_forty_eighth_prelease(receipt, successor_bank, successor, *, current_successor=None):
    """Re-read the exact Schema-47 anchor, C47 delivery and C48 intake-only state."""
    ref = receipt["previous_bootstrap"]
    original = load_bootstrap(ref["path"], ref["sha256"])
    descriptor = original.value["operating_continuation"]
    qualified = _continuation_receipt(original.value)
    failed, _, _ = _failed_delivery_receipt(descriptor)
    require(original.file_stamp[:2] == (ref["device"], ref["inode"])
            and descriptor["schema"] == 47
            and qualified is not None
            and qualified[1] == receipt["previous_qualification"]
            and failed == receipt["previous_failed_delivery"],
            "continuation-forty-eighth-original-bootstrap")
    arguments = (receipt["previous_failed_delivery"], receipt["previous_qualification"],
                 successor_bank, successor)
    if current_successor is None:
        bound_successor = _revalidate_forty_seventh_failed_delivery(*arguments)
    else:
        bound_successor = _revalidate_forty_seventh_failed_delivery(
            *arguments, current_successor=current_successor)
    _revalidate_sealed_intake_only_prelease(
        receipt, successor_bank, 47, operating_cells.FORTY_EIGHTH_RUN,
        operating_cells.FORTY_EIGHTH_MAIN, operating_cells.FORTY_EIGHTH_REUSABLE,
        operating_cells.FORTY_EIGHTH_CHECKS[0], "continuation-forty-eighth")
    return bound_successor


def _revalidate_sealed_intake_only_prelease(receipt, successor_bank, original_schema, run, source, reusable, job, reason):
    """Verify the failed job's only completed effect and its empty lease bank."""
    ref, bank = receipt["previous_bootstrap"], receipt["previous_bank"]
    original = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(original.value)
    require(original.file_stamp[:2] == (ref["device"], ref["inode"])
            and qualified is not None and qualified[0]["schema"] == original_schema
            and qualified[1] == receipt["previous_qualification"]
            and qualified[0]["successor"]["run_id"] == run
            and qualified[0]["successor"]["source_sha"] == source
            and original.value["ledger_path"] == bank["path"], reason + "-original-bootstrap")
    _check_empty_previous_bank(bank, successor_bank)
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]):
        with ledger.Ledger(bank["path"]) as store, store._transaction(read_only=True) as state:
            proof, _, _ = installation._file(str(Path(bank["path"]) / "state.json"), MAX_POLICY, private=True)
            require(proof.sha256 == bank["state_file_sha256"] and not state["leases"] and not state["tokens"],
                    reason + "-original-prelease-state")
            if "state_file_inode" in bank:
                require((proof.device, proof.inode) == (bank["state_file_device"], bank["state_file_inode"]),
                        reason + "-original-state-file-identity")
    archive = receipt["sealed_intake"]
    directory = Path(run_intake.ROOT) / archive["name"]
    fd = installation._open_directory(str(directory))
    try:
        require(run_intake._directory_identity(fd)[:2] == (archive["device"], archive["inode"]),
                reason + "-intake-identity")
        intent, intent_sha, _ = run_intake._read_at(fd, "intent.json")
        who = intent["original_job"]
        binding = intent["binding"]
        require(intent_sha == archive["intent_sha256"]
                and (who["run_id"], who["job_id"], who["check_run_id"]) == (run, job, job)
                and binding["source"]["commit_sha"] == source
                and binding["controller"]["commit_sha"] == reusable,
                reason + "-intake-binding")
        run_intake._sealed_state_unchanged(fd, archive["seal_sha256"])
    finally:
        os.close(fd)
    require(load_bootstrap(original.path, original.sha256) == original, reason + "-original-drift")


def _revalidate_twenty_fourth_prelease(receipt, successor_bank):
    _revalidate_sealed_prelease(receipt, successor_bank, operating_cells.TWENTY_FOURTH_RUN,
                                operating_cells.TWENTY_FOURTH_MAIN, operating_cells.TWENTY_THIRD_SUCCESSOR_REUSABLE,
                                operating_cells.TWENTY_FOURTH_CHECKS[0], 23)


def _revalidate_sealed_prelease(receipt, successor_bank, run_id, source_sha, reusable_sha, job_id, original_schema):
    """Preserve the failed run's two seals and unconsumed predecessor bank."""
    retired = receipt["retirement"]
    ref, bank = retired["original_bootstrap"], retired["original_bank"]
    original = load_bootstrap(ref["path"], ref["sha256"])
    qualified = _continuation_receipt(original.value)
    require(original.file_stamp[:2] == (ref["device"], ref["inode"])
            and qualified is not None and qualified[0]["schema"] == original_schema
            and qualified[1] == receipt["previous_qualification"]
            and (qualified[0]["successor"]["run_id"], qualified[0]["successor"]["source_sha"],
                 qualified[0]["successor"]["reusable_sha"]) == (run_id, source_sha, reusable_sha)
            and original.value["ledger_path"] == bank["path"], "continuation-sealed-prelease-original-bootstrap")
    _check_empty_previous_bank(bank, successor_bank)
    path = str(Path(bank["path"]) / "state.json")
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]):
        with ledger.Ledger(bank["path"]) as store, store._transaction(read_only=True) as state:
            proof, _, _ = installation._file(path, MAX_POLICY, private=True)
            require(proof.sha256 == bank["state_file_sha256"] and not state["leases"] and not state["tokens"],
                    "continuation-sealed-prelease-original-prelease-state")
            _retired_original_entries(original, retired["entries"], source_sha, reusable_sha, run_id, job_id,
                                      revalidating=True)
            require(load_bootstrap(original.path, original.sha256) == original,
                    "continuation-sealed-prelease-original-drift")
            final, _, _ = installation._file(path, MAX_POLICY, private=True)
            require(final == proof, "continuation-sealed-prelease-original-prelease-state")


def _revalidate_thirtieth_prelease(receipt, successor_bank):
    """Keep the exact failed intake unsealed and separate from the next run."""
    retired = receipt["retirement"]
    previous = {"previous_bootstrap": retired["original_bootstrap"], "previous_bank": retired["original_bank"],
                "previous_qualification": receipt["previous_qualification"]}
    _revalidate_prelease_origin(previous, successor_bank, 29, operating_cells.THIRTIETH_RUN,
                                operating_cells.THIRTIETH_MAIN, "continuation-thirtieth")
    _revalidate_thirtieth_intake_prefix(retired["intake_prefix"])


def _revalidate_thirtieth_intake_prefix(prefix):
    path = Path(run_intake.ROOT) / prefix["name"]
    fd = installation._open_directory(str(path))
    try:
        stamp = run_intake._directory_identity(fd)
        intent, digest, intent_stamp = run_intake._read_at(fd, "intent.json")
        require(stamp[:2] == (prefix["device"], prefix["inode"])
                and digest == prefix["intent_sha256"]
                and run_intake._entries(fd) == run_intake.INVENTORY - {"sealed.json"},
                "continuation-thirtieth-unsealed-intake")
        binding, job = intent["binding"], intent["original_job"]
        require(intent["schema"] == binding["schema"] == 1 and ledger.digest(binding) == prefix["name"]
                and binding["source"] == {"repository": SOURCE, "repository_id": 1103407173,
                                          "commit_sha": operating_cells.THIRTIETH_MAIN}
                and binding["controller"] == {"repository": VALIDATION, "repository_id": 1269461997,
                                              "commit_sha": operating_cells.TWENTY_NINTH_SUCCESSOR_REUSABLE}
                and binding["artifact"]["run_id"] == job["run_id"] == operating_cells.THIRTIETH_RUN
                and binding["artifact"]["head_sha"] == operating_cells.THIRTIETH_MAIN
                and binding["artifact"]["run_attempt"] == 1
                and job["job_id"] == job["check_run_id"] == operating_cells.THIRTIETH_CHECKS[0],
                "continuation-thirtieth-original-job")
        require(_fifth_retired_entry(path) == prefix["inventory_sha256"]
                and run_intake._read_at(fd, "intent.json")[1:] == (digest, intent_stamp)
                and run_intake._entries(fd) == run_intake.INVENTORY - {"sealed.json"}
                and run_intake._directory_identity(fd) == stamp,
                "continuation-thirtieth-original-intake-drift")
    finally:
        os.close(fd)


@identity._diagnostic_step("native-histories")
def _continuation_native_histories(get, descriptor, receipt, *, allow_resume=None):
    """Join independent reads with two retries per worker and four overall."""
    generation = descriptor["schema"]
    fifty_seventh = receipt if generation == 57 else None
    if fifty_seventh is not None:
        receipt = fifty_seventh["previous_qualification"]
        generation = 56
    fifty_sixth = receipt if generation == 56 else None
    if fifty_sixth is not None:
        fifty_fifth = fifty_sixth["previous_failed_delivery"]
        receipt = fifty_sixth["previous_qualification"]
        generation = 54
    else:
        fifty_fifth = _failed_delivery_receipt(descriptor)[0] if generation == 55 else None
    if fifty_fifth is not None:
        generation = 54
    fifty_fourth = receipt if generation == 54 else None
    if fifty_fourth is not None:
        receipt = fifty_fourth["previous_qualification"]
        generation = 53
    fifty_third = receipt if generation == 53 else None
    if fifty_third is not None:
        receipt = fifty_third["previous_qualification"]
        generation = 52
    fifty_second = receipt if generation == 52 else None
    if fifty_second is not None:
        receipt = fifty_second["previous_qualification"]
        generation = 51
    fifty_first = receipt if generation == 51 else None
    if fifty_first is not None:
        receipt = fifty_first["previous_qualification"]
        generation = 50
    fiftieth = receipt if generation == 50 else None
    if fiftieth is not None:
        forty_ninth = fiftieth["previous_failed_delivery"]
        receipt = fiftieth["previous_qualification"]
        generation = 48
    else:
        forty_ninth = _failed_delivery_receipt(descriptor)[0] if generation == 49 else None
    if forty_ninth is not None:
        generation = 48
    forty_eighth = receipt if generation == 48 else None
    if forty_eighth is not None:
        forty_seventh = forty_eighth["previous_failed_delivery"]
        receipt = forty_eighth["previous_qualification"]
        generation = 46
    else:
        forty_seventh = _failed_delivery_receipt(descriptor)[0] if generation == 47 else None
    if forty_eighth is None and forty_seventh is not None:
        generation = 46
    forty_sixth = receipt if generation == 46 else None
    if forty_sixth is not None:
        receipt = forty_sixth["previous_qualification"]
        generation = 45
    forty_fifth = receipt if generation == 45 else None
    if forty_fifth is not None:
        receipt = forty_fifth["previous_qualification"]
        generation = 44
    forty_fourth = receipt if generation == 44 else None
    if forty_fourth is not None:
        receipt = forty_fourth["previous_qualification"]
        generation = 43
    forty_third = receipt if generation == 43 else None
    if forty_third is not None:
        receipt = forty_third["previous_qualification"]
        generation = 42
    forty_second = receipt if generation == 42 else None
    if forty_second is not None:
        receipt = forty_second["previous_qualification"]
        generation = 41
    forty_first = receipt if generation == 41 else None
    if forty_first is not None:
        receipt = forty_first["previous_qualification"]
        generation = 40
    fortieth = receipt if generation == 40 else None
    if fortieth is not None:
        receipt = fortieth["previous_qualification"]
        generation = 39
    thirty_ninth = receipt if generation == 39 else None
    if thirty_ninth is not None:
        receipt = thirty_ninth["previous_qualification"]
        generation = 38
    thirty_eighth = receipt if generation == 38 else None
    if thirty_eighth is not None:
        receipt = thirty_eighth["previous_qualification"]
        generation = 37
    thirty_seventh = receipt if generation == 37 else None
    if thirty_seventh is not None:
        receipt = thirty_seventh["previous_qualification"]
        generation = 36
    thirty_sixth = receipt if generation == 36 else None
    if thirty_sixth is not None:
        receipt = thirty_sixth["previous_qualification"]
        generation = 35
    thirty_fifth = receipt if generation == 35 else None
    if thirty_fifth is not None:
        receipt = thirty_fifth["previous_qualification"]
        generation = 34
    thirty_fourth = receipt if generation == 34 else None
    if thirty_fourth is not None:
        receipt = thirty_fourth["previous_qualification"]
        generation = 33
    thirty_third = receipt if generation == 33 else None
    if thirty_third is not None:
        receipt = thirty_third["previous_qualification"]
        generation = 32
    thirty_second = receipt if generation == 32 else None
    if thirty_second is not None:
        receipt = thirty_second["previous_qualification"]
        generation = 31
    thirty_first = receipt if generation == 31 else None
    if thirty_first is not None:
        receipt = thirty_first["previous_qualification"]
        generation = 30
    thirtieth = receipt if generation == 30 else None
    if thirtieth is not None:
        receipt = thirtieth["previous_qualification"]
        generation = 29
    twenty_ninth = receipt if generation == 29 else None
    if twenty_ninth is not None:
        receipt = twenty_ninth["previous_qualification"]
        generation = 28
    twenty_eighth = receipt if generation == 28 else None
    if twenty_eighth is not None:
        receipt = twenty_eighth["previous_qualification"]
        generation = 27
    twenty_seventh = receipt if generation == 27 else None
    if twenty_seventh is not None:
        receipt = twenty_seventh["previous_qualification"]
        generation = 26
    twenty_sixth = receipt if generation == 26 else None
    if twenty_sixth is not None:
        receipt = twenty_sixth["previous_qualification"]
        generation = 25
    twenty_fifth = receipt if generation == 25 else None
    if twenty_fifth is not None:
        receipt = twenty_fifth["previous_qualification"]
        generation = 24
    twenty_fourth = receipt if generation == 24 else None
    if twenty_fourth is not None:
        receipt = twenty_fourth["previous_qualification"]
        generation = 23
    twenty_third = receipt if generation == 23 else None
    if twenty_third is not None:
        receipt = twenty_third["previous_qualification"]
        generation = 22
    twenty_second = receipt if generation == 22 else None
    if twenty_second is not None:
        receipt = twenty_second["previous_qualification"]
        generation = 21
    twenty_first = receipt if generation == 21 else None
    if twenty_first is not None:
        receipt = twenty_first["previous_qualification"]
        generation = 20
    twentieth = receipt if generation == 20 else None
    if twentieth is not None:
        receipt = twentieth["previous_qualification"]
        generation = 19
    nineteenth = receipt if generation == 19 else None
    if nineteenth is not None:
        receipt = nineteenth["previous_qualification"]
        generation = 18
    eighteenth = receipt if generation == 18 else None
    if eighteenth is not None:
        receipt = eighteenth["previous_qualification"]
        generation = 17
    seventeenth = receipt if generation == 17 else None
    if seventeenth is not None:
        receipt = seventeenth["previous_qualification"]
        generation = 16
    sixteenth = receipt if generation == 16 else None
    if sixteenth is not None:
        receipt = sixteenth["previous_qualification"]
        generation = 15
    fifteenth = receipt if generation == 15 else None
    if fifteenth is not None:
        receipt = fifteenth["previous_qualification"]
        generation = 14
    fourteenth = receipt if generation == 14 else None
    if fourteenth is not None:
        receipt = fourteenth["previous_qualification"]
        generation = 13
    thirteenth = receipt if generation == 13 else None
    if thirteenth is not None:
        receipt = thirteenth["previous_qualification"]
        generation = 12
    twelfth = receipt if generation == 12 else None
    if twelfth is not None:
        receipt = twelfth["previous_qualification"]
        generation = 11
    eleventh = receipt if generation == 11 else None
    if eleventh is not None:
        receipt = eleventh["previous_qualification"]
    tenth_receipt = receipt if generation in {10, 11} else None
    if tenth_receipt is not None:
        receipt = tenth_receipt["previous_qualification"]
    ninth = generation in {9, 10, 11}
    eighth_receipt = receipt["previous_qualification"] if ninth else receipt
    eighth = generation in {8, 9, 10, 11}
    record = eighth_receipt["previous_qualification"] if eighth else receipt
    seventh = generation in {7, 8, 9, 10, 11}
    history = record["previous_qualification"] if seventh else record
    schema = 6 if seventh else generation
    fifth = history["previous_qualification"] if schema == 6 else history
    four = fifth["previous_qualification"] if schema in {5, 6} else fifth
    three = four["previous_qualification"] if schema in {4, 5, 6} else four
    previous = three["previous_qualification"] if schema in {3, 4, 5, 6} else three
    legacy = previous["legacy_qualification"] if schema in {2, 3, 4, 5, 6} else previous
    families = [(_continuation_original_native, {}, legacy["native_origin"], "continuation-original-native-drift")]
    if schema in {2, 3, 4, 5, 6}:
        families.append((_continuation_original_native, {"prior": True}, previous["native_prior"],
                         "continuation-prior-native-drift"))
    if schema in {3, 4, 5, 6}:
        families.append((_continuation_third_native, {}, three["native_third"], "continuation-third-native-drift"))
    if schema in {4, 5, 6}:
        families.append((_continuation_fourth_native, {}, four["native_fourth"], "continuation-fourth-native-drift"))
    if schema in {5, 6}:
        families.append((_continuation_fifth_native, {}, fifth["native_fifth"], "continuation-fifth-native-drift"))
    if schema == 6:
        families.append((_continuation_sixth_native, {}, history["native_sixth"], "continuation-sixth-native-drift"))
    if seventh:
        families.append((_continuation_seventh_native, {}, record["native_seventh"],
                         "continuation-seventh-native-drift"))
    if eighth:
        families.append((_continuation_eighth_native, {}, eighth_receipt["native_eighth"],
                         "continuation-eighth-native-drift"))
    if ninth:
        families.append((_continuation_ninth_native, {}, receipt["native_ninth"],
                         "continuation-ninth-native-drift"))
    if tenth_receipt is not None:
        families.append((_continuation_tenth_native, {}, tenth_receipt["native_tenth"],
                         "continuation-tenth-native-drift"))
    if eleventh is not None:
        families.append((_continuation_eleventh_native, {}, eleventh["native_eleventh"],
                         "continuation-eleventh-native-drift"))
    if twelfth is not None:
        families.append((_continuation_twelfth_native, {}, twelfth["native_twelfth"],
                         "continuation-twelfth-native-drift"))
    if thirteenth is not None:
        families.append((_continuation_thirteenth_native, {}, thirteenth["native_thirteenth"],
                         "continuation-thirteenth-native-drift"))
    if fourteenth is not None:
        families.append((_continuation_fourteenth_native, {}, fourteenth["native_fourteenth"],
                         "continuation-fourteenth-native-drift"))
    if fifteenth is not None:
        families.append((_continuation_fifteenth_native, {}, fifteenth["native_fifteenth"],
                         "continuation-fifteenth-native-drift"))
    if sixteenth is not None:
        families.append((_continuation_sixteenth_native, {}, sixteenth["native_sixteenth"],
                         "continuation-sixteenth-native-drift"))
    if seventeenth is not None:
        families.append((_continuation_seventeenth_native, {}, seventeenth["native_seventeenth"],
                         "continuation-seventeenth-native-drift"))
    if eighteenth is not None:
        families.append((_continuation_eighteenth_native, {}, eighteenth["native_eighteenth"],
                         "continuation-eighteenth-native-drift"))
    if nineteenth is not None:
        families.append((_continuation_nineteenth_native, {}, nineteenth["native_nineteenth"],
                         "continuation-nineteenth-native-drift"))
    if twentieth is not None:
        families.append((_continuation_twentieth_native, {}, twentieth["native_twentieth"],
                         "continuation-twentieth-native-drift"))
    if twenty_first is not None:
        families.append((_continuation_twenty_first_native, {}, twenty_first["native_twenty_first"],
                         "continuation-twenty-first-native-drift"))
    if twenty_second is not None:
        families.append((_continuation_twenty_second_native, {}, twenty_second["native_twenty_second"],
                         "continuation-twenty-second-native-drift"))
    if twenty_third is not None:
        families.append((_continuation_twenty_third_native, {}, twenty_third["native_twenty_third"],
                         "continuation-twenty-third-native-drift"))
    if twenty_fourth is not None:
        families.append((_continuation_twenty_fourth_native, {}, twenty_fourth["native_twenty_fourth"],
                         "continuation-twenty-fourth-native-drift"))
    if twenty_fifth is not None:
        families.append((_continuation_twenty_fifth_native, {}, twenty_fifth["native_twenty_fifth"],
                         "continuation-twenty-fifth-native-drift"))
    if twenty_sixth is not None:
        families.append((_continuation_twenty_sixth_native, {}, twenty_sixth["native_twenty_sixth"],
                         "continuation-twenty-sixth-native-drift"))
    if twenty_seventh is not None:
        families.append((_continuation_twenty_seventh_native, {}, twenty_seventh["native_twenty_seventh"],
                         "continuation-twenty-seventh-native-drift"))
    if twenty_eighth is not None:
        families.append((_continuation_twenty_eighth_native, {}, twenty_eighth["native_twenty_eighth"],
                         "continuation-twenty-eighth-native-drift"))
    if twenty_ninth is not None:
        families.append((_continuation_twenty_ninth_native, {}, twenty_ninth["native_twenty_ninth"],
                         "continuation-twenty-ninth-native-drift"))
    if thirtieth is not None:
        families.append((_continuation_thirtieth_native, {}, thirtieth["native_thirtieth"],
                         "continuation-thirtieth-native-drift"))
    if thirty_first is not None:
        families.append((_continuation_thirty_first_native, {}, thirty_first["native_thirty_first"],
                         "continuation-thirty-first-native-drift"))
    if thirty_second is not None:
        families.append((_continuation_thirty_second_native, {}, thirty_second["native_thirty_second"],
                         "continuation-thirty-second-native-drift"))
    if thirty_third is not None:
        families.append((_continuation_thirty_third_native, {}, thirty_third["native_thirty_third"],
                         "continuation-thirty-third-native-drift"))
    if thirty_fourth is not None:
        families.append((_continuation_thirty_fourth_native, {}, thirty_fourth["native_thirty_fourth"],
                         "continuation-thirty-fourth-native-drift"))
    if thirty_fifth is not None:
        families.append((_continuation_thirty_fifth_native, {}, thirty_fifth["native_thirty_fifth"],
                         "continuation-thirty-fifth-native-drift"))
    if thirty_sixth is not None:
        families.append((_continuation_thirty_sixth_native, {}, thirty_sixth["native_thirty_sixth"],
                         "continuation-thirty-sixth-native-drift"))
    if thirty_seventh is not None:
        families.append((_continuation_thirty_seventh_native, {}, thirty_seventh["native_thirty_seventh"],
                         "continuation-thirty-seventh-native-drift"))
    if thirty_eighth is not None:
        families.append((_continuation_thirty_eighth_native, {}, thirty_eighth["native_thirty_eighth"],
                         "continuation-thirty-eighth-native-drift"))
    if thirty_ninth is not None:
        families.append((_continuation_thirty_ninth_native, {}, thirty_ninth["native_thirty_ninth"],
                         "continuation-thirty-ninth-native-drift"))
    if fortieth is not None:
        families.append((_continuation_fortieth_native, {}, fortieth["native_fortieth"],
                         "continuation-fortieth-native-drift"))
    if forty_first is not None:
        families.append((_continuation_forty_first_native, {}, forty_first["native_forty_first"],
                         "continuation-forty-first-native-drift"))
    if forty_second is not None:
        families.append((_continuation_forty_second_native, {}, forty_second["native_forty_second"],
                         "continuation-forty-second-native-drift"))
    if forty_third is not None:
        families.append((_continuation_forty_third_native, {}, forty_third["native_forty_third"],
                         "continuation-forty-third-native-drift"))
    if forty_fourth is not None:
        families.append((_continuation_forty_fourth_native, {}, forty_fourth["native_forty_fourth"],
                         "continuation-forty-fourth-native-drift"))
    if forty_fifth is not None:
        families.append((_continuation_forty_fifth_native, {}, forty_fifth["native_forty_fifth"]["final_graph"],
                         "continuation-forty-fifth-final-graph-drift"))
    if forty_sixth is not None:
        families.append((_continuation_forty_sixth_native, {}, forty_sixth["native_forty_sixth"],
                         "continuation-forty-sixth-native-drift"))
    if forty_seventh is not None:
        families.append((_continuation_forty_seventh_native, {}, forty_seventh["native_forty_seventh"],
                         "continuation-forty-seventh-native-drift"))
    if forty_eighth is not None:
        families.append((_continuation_forty_eighth_native, {}, forty_eighth["native_forty_eighth"],
                         "continuation-forty-eighth-native-drift"))
    if forty_ninth is not None:
        families.append((_continuation_forty_ninth_native, {}, forty_ninth["native_forty_ninth"],
                         "continuation-forty-ninth-native-drift"))
    if fiftieth is not None:
        families.append((_continuation_fiftieth_native, {}, fiftieth["native_fiftieth"],
                         "continuation-fiftieth-native-drift"))
    if fifty_first is not None:
        families.append((_continuation_fifty_first_native, {}, fifty_first["native_fifty_first"],
                         "continuation-fifty-first-native-drift"))
    if fifty_second is not None:
        families.append((_continuation_fifty_second_native, {}, fifty_second["native_fifty_second"],
                         "continuation-fifty-second-native-drift"))
    if fifty_third is not None:
        families.append((_continuation_fifty_third_native, {}, fifty_third["native_fifty_third"],
                         "continuation-fifty-third-native-drift"))
    if fifty_fourth is not None:
        families.append((_continuation_fifty_fourth_native, {}, fifty_fourth["native_fifty_fourth"],
                         "continuation-fifty-fourth-native-drift"))
    if fifty_fifth is not None:
        families.append((_continuation_fifty_fifth_native, {}, fifty_fifth["native_fifty_fifth"],
                         "continuation-fifty-fifth-native-drift"))
    if fifty_sixth is not None:
        families.append((_continuation_fifty_sixth_native, {}, fifty_sixth["native_fifty_sixth"],
                         "continuation-fifty-sixth-native-drift"))
    if fifty_seventh is not None:
        families.append((_continuation_fifty_seventh_native, {}, fifty_seventh["native_fifty_seventh"],
                         "continuation-fifty-seventh-native-drift"))
        if _c60_prelease_followup(descriptor):
            failed, _, _ = _failed_delivery_receipt(descriptor)
            families.append((_continuation_c60_prelease_native, {}, failed["native"],
                             "continuation-c60-terminal-native-drift"))
        if "pre_intake" in descriptor:
            failed, _ = _c60_before_intake_receipt(descriptor)
            families.append((_continuation_c60_before_intake_native, {}, failed["native"],
                             "continuation-c60-before-intake-native-drift"))
        if "closed_vm" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor)
            families.append((_continuation_c60_closed_native, {}, failed["native"],
                             "continuation-c60-closed-vm-native-drift"))
        if "closed_renewal" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_renewal")
            families.append((_continuation_c60_renewed_native, {}, failed["native"],
                             "continuation-c60-closed-renewal-native-drift"))
            if (descriptor["successor"]["source_workflow_sha256"] == operating_cells.C60_TINY_FAILURE_WORKFLOW
                    or "unsealed_intake" in descriptor):
                families.append((_continuation_c60_tiny_failure_native, {}, operating_cells.C60_TINY_FAILURE_GRAPH,
                                 "continuation-c60-tiny-native-drift"))
        if "unsealed_intake" in descriptor:
            failed, _ = _c60_unsealed_intake_receipt(descriptor)
            families.append((_continuation_c60_unsealed_native, {}, failed["native"],
                             "continuation-c60-unsealed-native-drift"))
        if "closed_heartbeat" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_heartbeat")
            families.append((_continuation_c60_heartbeat_native, {}, failed["native"],
                             "continuation-c60-closed-heartbeat-native-drift"))
        if "successful_heavy" in descriptor:
            success, _ = _c60_closed_vm_receipt(descriptor, "successful_heavy")
            families.append((_continuation_c60_successful_heavy_native, {}, success["native"],
                             "continuation-c60-successful-heavy-native-drift"))
        if "closed_acceptance" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_acceptance")
            families.append((_continuation_c60_closed_acceptance_native, {}, failed["native"],
                             "continuation-c60-closed-acceptance-native-drift"))
        if "closed_acceptance_renewal" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_acceptance_renewal")
            families.append((_continuation_c60_acceptance_renewal_native, {}, failed["native"],
                             "continuation-c60-acceptance-renewal-native-drift"))
        if "closed_acceptance_pre_engine" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_acceptance_pre_engine")
            families.append((_continuation_c60_acceptance_pre_engine_native, {}, failed["native"],
                             "continuation-c60-acceptance-pre-engine-native-drift"))
        if "closed_acceptance_capture" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_acceptance_capture")
            families.append((_continuation_c60_acceptance_capture_native, {}, failed["native"],
                             "continuation-c60-acceptance-capture-native-drift"))
        if "acceptance_unsealed_intake" in descriptor:
            failed, _ = _c60_unsealed_intake_receipt(descriptor, "acceptance_unsealed_intake")
            families.append((_continuation_c60_acceptance_unsealed_native, {}, failed["native"],
                             "continuation-c60-acceptance-unsealed-native-drift"))
        if "closed_acceptance_upload" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_acceptance_upload")
            families.append((_continuation_c60_acceptance_upload_native, {}, failed["native"],
                             "continuation-c60-acceptance-upload-native-drift"))
        if "acceptance_sealed_intake" in descriptor:
            failed, _ = _c60_acceptance_sealed_intake_receipt(descriptor)
            families.append((_continuation_c60_acceptance_sealed_native, {}, failed["native"],
                             "continuation-c60-acceptance-sealed-native-drift"))
        if "closed_acceptance_observer" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_acceptance_observer")
            families.append((_continuation_c60_acceptance_final_observer_native, {}, failed["native"],
                             "continuation-c60-acceptance-final-observer-native-drift"))
        if "successful_acceptance" in descriptor:
            success, _ = _c60_closed_vm_receipt(descriptor, "successful_acceptance")
            families.append((_continuation_c60_successful_acceptance_native, {}, success["native"],
                             "continuation-c60-successful-acceptance-native-drift"))
        if "operating_skipped" in descriptor:
            skipped, _ = _c60_operating_skipped_receipt(descriptor)
            families.append((_continuation_c60_operating_skipped_native, {}, skipped["native"],
                             "continuation-c60-operating-skipped-native-drift"))
        if "operating_prelease" in descriptor:
            prelease, _ = _c60_operating_prelease_receipt(descriptor)
            families.append((_continuation_c60_operating_prelease_native, {}, prelease["native"],
                             "continuation-c60-operating-prelease-native-drift"))
        if "operating_unsealed_intake" in descriptor:
            unsealed, _ = _c60_unsealed_intake_receipt(descriptor, "operating_unsealed_intake")
            families.append((_continuation_c60_operating_unsealed_native, {}, unsealed["native"],
                             "continuation-c60-operating-unsealed-native-drift"))
        if "closed_operating_failure" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_operating_failure")
            families.append((_continuation_c60_operating_closed_native, {}, closed["native"],
                             "continuation-c60-operating-closed-native-drift"))
        if "closed_operating_observer" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_operating_observer")
            families.append((_continuation_c60_operating_observer_native, {}, closed["native"],
                             "continuation-c60-operating-observer-native-drift"))
        if "operating_preseal" in descriptor:
            failed, _ = _c60_unsealed_intake_receipt(descriptor, "operating_preseal")
            families.append((_continuation_c60_operating_preseal_native, {}, failed["native"],
                             "continuation-c60-operating-preseal-native-drift"))
        if "closed_operating_stop" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_operating_stop")
            families.append((_continuation_c60_operating_stop_native, {}, failed["native"],
                             "continuation-c60-operating-stop-native-drift"))
        if "closed_operating_result" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_operating_result")
            families.append((_continuation_c60_operating_result_native, {}, failed["native"],
                             "continuation-c60-operating-result-native-drift"))
        if "closed_broker_timeout" in descriptor:
            failed, _ = _c60_closed_vm_receipt(descriptor, "closed_broker_timeout")
            families.append((_continuation_c60_broker_timeout_native, {}, failed["native"],
                             "continuation-c60-broker-timeout-native-drift"))
        if "closed_broker_and_expiry" in descriptor:
            closed, _ = _c60_closed_vm_receipt(descriptor, "closed_broker_and_expiry")
            families.append((_continuation_c60_broker_and_expiry_native, {}, closed["native"],
                             "continuation-c60-broker-and-expiry-native-drift"))
    retry_lock = threading.Lock()
    retry_workers = {}
    retry_total = 0

    def read_history(path):
        nonlocal retry_total
        worker = threading.get_ident()
        retried = False
        while True:
            try:
                result = get(path)
            except Denied as error:
                if allow_resume is None or error.args != ("https-transient-read-failed",):
                    raise
                with retry_lock:
                    retries = retry_workers.get(worker, 0)
                    if retries >= 2 or retry_total >= 4:
                        raise
                    require(allow_resume(), "bootstrap-native-expired")
                    retry_workers[worker] = retries + 1
                    retry_total += 1
                retried = True
                continue
            if retried:
                require(allow_resume(), "bootstrap-native-expired")
            return result

    reader = get if allow_resume is None else read_history
    with ThreadPoolExecutor(max_workers=6) as executor:
        # The ninth family has ten dependent reads. Start it in the first
        # batch while retaining the bounded reader set and result validation order.
        schedule = sorted(families, key=lambda family: family[0] is not _continuation_ninth_native)
        pending = {reason: executor.submit(helper, reader, **arguments)
                   for helper, arguments, _, reason in schedule}
        for _, _, expected, reason in families:
            require(pending[reason].result() == expected, reason)
    if retry_total:
        require(allow_resume(), "bootstrap-native-expired")
    return bool(retry_total)


@identity._diagnostic_step("native-current")
def _native(connected, selected, nonce, token, api_token, *, check_origin=True, check_host_resources=True,
            history_resume_until=None, assignment_retry_until=None,
            maps_retry_until=None, finish_maps_retry_until=None, observer_until=None):
    admission._secret(token); admission._secret(api_token)
    resumed = False
    controls = _controls(selected.bootstrap, observer_until=observer_until)
    admission._socket(connected)
    if maps_retry_until is None and finish_maps_retry_until is None:
        worker, acquisition = collector.begin_worker_acquisition(connected, selected.bootstrap.collector)
    elif finish_maps_retry_until is None:
        worker, acquisition = collector.begin_worker_acquisition(
            connected, selected.bootstrap.collector, maps_retry_until=maps_retry_until)
    else:
        worker, acquisition = collector.begin_worker_acquisition(
            connected, selected.bootstrap.collector,
            finish_maps_retry_until=finish_maps_retry_until)
    try:
        require(type(worker) is ledger.Worker, "bootstrap-native-worker")
        worker.validate()
        base = selected.bootstrap.value["source_identity"]
        require(worker.runner_id == base["runner_id"] and worker.uid == base["service_uid"], "bootstrap-native-worker")
        continuation = selected.bootstrap.value.get("operating_continuation") or {}
        queue_deadline = assignment_retry_until
        if queue_deadline is None and continuation.get("schema") in {
            35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57,
        }:
            queue_deadline = history_resume_until
        who, workflow = identity.verify_github_workflow_assignment(token, selected.identity, audience=ledger.AUDIENCE + nonce,
            peer_uid=worker.uid, access_token=api_token, clock=time.time, queued_parent_retry_until=queue_deadline)
        reader = identity.HTTPSReader()
        prefix = identity.API + "/repos/" + SOURCE
        def get(path): return identity.decode_json(reader.read(prefix + path, bearer=api_token))
        require(workflow.get("type") == "file" and workflow.get("path") == ".github/workflows/collection-ci.yml"
                and workflow.get("encoding") == "base64" and type(workflow.get("content")) is str
                and len(workflow["content"]) <= 524288, "bootstrap-workflow-file")
        raw = base64.b64decode("".join(workflow["content"].split()), validate=True)
        require(type(workflow.get("size")) is int and workflow["size"] == len(raw)
                and hashlib.sha256(raw).hexdigest() == selected.bootstrap.value["source_workflow_sha256"],
                "bootstrap-workflow-sha")
        # Observe the job after the immutable workflow has passed validation.
        job = get("/actions/jobs/" + str(who.job_id))
        require(job.get("id") == who.job_id and job.get("run_id") == who.run_id and job.get("head_sha") == who.caller_sha
                and job.get("status") == "in_progress" and job.get("conclusion") is None
                and job.get("name") == selected.identity.required_native_job_name, "bootstrap-native-job")
        started = job.get("started_at")
        require(type(started) is str and re.fullmatch("[0-9]{4}(?:-[0-9]{2}){2}T[0-9]{2}(?::[0-9]{2}){2}Z", started),
                "bootstrap-job-started")
        stamp = int(dt.datetime.strptime(started, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp())
        require(0 < stamp <= int(time.time()), "bootstrap-job-started")
        qualified = _continuation_receipt(selected.bootstrap.value)
        if qualified is not None:
            descriptor, receipt, _, _ = qualified
            successor = descriptor["successor"]
            require((who.caller_sha, who.run_id, who.reusable_sha) ==
                    (successor["source_sha"], successor["run_id"], successor["reusable_sha"]),
                    "continuation-exact-current-native-tuple")
            # Historical terminal qualification is minted once into this
            # request's opaque proof. Current-run checks keep their reader,
            # and every historical response is fetched for this request.
            if check_origin:
                history_reader = identity.HTTPSReader(classify_transient=True)

                def get_history(path):
                    return identity.decode_json(history_reader.read(prefix + path, bearer=api_token))

                def allow_resume():
                    return (type(history_resume_until) is int
                            and int(time.time()) < min(history_resume_until, who.valid_until - 31))

                history = (identity.github_history_reader(SOURCE, api_token)
                           if descriptor["schema"] >= 41 else nullcontext(get_history))
                with history as read_history:
                    resumed = _continuation_native_histories(
                        read_history, descriptor, receipt, allow_resume=allow_resume)
                if resumed:
                    from . import runtime_entry

                    require(runtime_entry._anchor()[0] == {
                        "schema": 2, "bootstrap_path": selected.bootstrap.path,
                        "bootstrap_sha256": selected.bootstrap.sha256,
                    }, "bootstrap-policy-changed")
                    fresh, fresh_workflow = identity.verify_github_workflow_assignment(
                        token, selected.identity, audience=ledger.AUDIENCE + nonce,
                        peer_uid=worker.uid, access_token=api_token, clock=time.time)
                    refreshed = get("/actions/jobs/" + str(who.job_id))
                    fields = ("id", "run_id", "head_sha", "status", "conclusion", "name", "started_at")
                    require(fresh == who and fresh_workflow == workflow
                            and all(refreshed.get(k) == job.get(k) for k in fields)
                            and _continuation_receipt(selected.bootstrap.value) == qualified,
                            "bootstrap-native-drift")
                    require(allow_resume(), "bootstrap-native-expired")
            # Origin validation may read a network namespace cookie. Its observer
            # needs the process to be single-threaded after the history reads.
            if check_host_resources:
                _continuation_origin_absent(selected.bootstrap, qualified)
            needs_commit = descriptor["schema"] >= 3 or identity.decode_json(selected.template_bytes)["kind"] == "operating"
            if needs_commit:
                commit = get("/git/commits/" + who.caller_sha)
                operating_cells.validate_continuation_commit(commit, descriptor, who.caller_sha, who.run_id,
                                                             who.reusable_sha)
        elif identity.decode_json(selected.template_bytes)["kind"] == "operating":
            operating_cells.validate_initial_main(get("/git/commits/" + who.caller_sha), who.caller_sha)
        admission._socket(connected)
        require(collector.finish_worker_acquisition(acquisition, connected, selected.bootstrap.collector) == worker
                and _controls(selected.bootstrap, observer_until=observer_until) == controls,
                "bootstrap-native-drift")
        if resumed:
            require(runtime_entry._anchor()[0] == {
                "schema": 2, "bootstrap_path": selected.bootstrap.path,
                "bootstrap_sha256": selected.bootstrap.sha256,
            }, "bootstrap-policy-changed")
            require(allow_resume(), "bootstrap-native-expired")
        return worker, who, controls, stamp
    finally:
        collector.discard_worker_acquisition(acquisition)


@identity._diagnostic_step("bootstrap-initial-native")
def verify_bootstrap_native(connected, bootstrap, selector, nonce, token, api_token, *,
                            purpose="execution", snapshot_receipt_sha256=None, split_intake=False,
                            private_execution_locator=False, observer_expires_at=None, observer_request=None):
    _root()
    try:
        require((snapshot_receipt_sha256 is None and not split_intake) or purpose == "execution",
                "bootstrap-configuration-purpose")
        require(not private_execution_locator or (purpose == "execution"
                and snapshot_receipt_sha256 is None and not split_intake), "bootstrap-configuration-purpose")
        # Parse only a bounded locator. Signature, all claims and actual Main
        # assignment are verified independently by _native before registration.
        admission._secret(token)
        pieces = token.split(".")
        require(len(pieces) == 3, "bootstrap-token-shape")
        claims = identity.decode_json(identity.unbase(pieces[1]))
        observer_until = None
        if observer_expires_at is not None:
            require(purpose == "observer" and type(observer_expires_at) is int, "bootstrap-configuration-purpose")
            observer_until = time.monotonic() + (observer_expires_at - time.time())
        selected = derive_selection(bootstrap, selector, claims.get("sha"), purpose=purpose,
                                    observer_until=observer_until)
        before = _worker(connected, bootstrap)
        challenge = _challenge(selected, nonce, before, snapshot_receipt_sha256,
                               connected=connected, observer_request=observer_request)
        require(challenge["issued_at"] <= int(time.time()) < challenge["expires_at"], "bootstrap-challenge-expired")
        # Split intake checks the full host at its effect boundaries. The C39
        # observer also starts with private reads, then checks the full host
        # after catalogue resolution and again before returning a receipt.
        continuation = bootstrap.value.get("operating_continuation") or {}
        private_observation = purpose == "observer" and continuation.get("schema") in {39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57}
        worker, who, controls, started = _native(connected, selected, nonce, token, api_token,
            check_host_resources=not (split_intake or private_observation or private_execution_locator),
            history_resume_until=challenge["expires_at"], observer_until=observer_until)
        require(worker == before, "bootstrap-native-drift")
        remaining = min(600, who.valid_until - int(time.time()) - 31)
        require(remaining > 0, "bootstrap-native-expired")
        proof = BootstrapNativeProof(worker, who, nonce, selected, controls, ledger.digest(challenge), weakref.ref(connected),
            connected.fileno(), os.getpid(), threading.get_ident(), time.monotonic() + remaining, started,
            snapshot_receipt_sha256, observer_request)
        with _GUARD: _PROOFS.add(proof)
        return proof
    except Exception as error:
        identity._diagnostic_failed("bootstrap-initial-native", error)
        raise Denied("bootstrap-native-denied") from None


def require_bootstrap_native(proof, connected, selected, token, api_token, *, resample_maps=False):
    """Require current native authority and verify the earlier host resources."""
    return _require_bootstrap_native(proof, connected, selected, token, api_token, check_host_resources=True,
                                     resample_maps=resample_maps)


def require_bootstrap_intake_reader(proof, connected, selected, token, api_token, *, resample_finish_maps=False):
    """Revalidate the current job while reading or validating private intake bytes."""
    require(type(proof) is BootstrapNativeProof and proof.policy.purpose == "execution",
            "bootstrap-native-proof")
    return _require_bootstrap_native(proof, connected, selected, token, api_token,
                                     check_host_resources=False,
                                     resample_finish_maps=resample_finish_maps)


def require_bootstrap_observer_reader(proof, connected, selected, token, api_token):
    """Revalidate an observer between its full catalogue and final host checks."""
    require(type(proof) is BootstrapNativeProof and proof.policy.purpose == "observer",
            "bootstrap-native-proof")
    return _require_bootstrap_native(proof, connected, selected, token, api_token, check_host_resources=False)


def _require_bound_bootstrap_proof(proof, connected, selected):
    require(type(proof) is BootstrapNativeProof, "bootstrap-native-proof")
    with _GUARD:
        require(proof in _PROOFS, "bootstrap-native-proof")
    require(proof.pid == os.getpid() and proof.thread == threading.get_ident()
            and proof.connected() is connected and proof.fd == connected.fileno()
            and proof.policy == selected and time.monotonic() < proof.expires_monotonic,
            "bootstrap-native-proof")
    require(ledger.digest(_challenge(selected, proof.nonce, proof.worker, proof.snapshot_receipt_sha256,
                                     connected=connected, observer_request=proof.observer_request))
            == proof.challenge_sha256, "bootstrap-challenge-drift")


def _bootstrap_remaining(proof):
    remaining = min(600, int(proof.expires_monotonic - time.monotonic()),
                    proof.identity.valid_until - int(time.time()) - 31)
    require(remaining > 0, "bootstrap-native-expired")
    return remaining


def require_bootstrap_snapshot_discovery(proof, connected, selected):
    """Read metadata under the same newly authenticated snapshot-offer socket."""
    _root()
    _require_bound_bootstrap_proof(proof, connected, selected)
    require(proof.policy.purpose == "execution" and proof.snapshot_receipt_sha256 is None,
            "intake-snapshot-offer-proof")
    return proof.worker, proof.identity, _bootstrap_remaining(proof)


@identity._diagnostic_step("bootstrap-final-native")
def _require_bootstrap_native(proof, connected, selected, token, api_token, *, check_host_resources,
                              resample_maps=False, resample_finish_maps=False):
    _root()
    try:
        _require_bound_bootstrap_proof(proof, connected, selected)
        require(not (resample_maps and resample_finish_maps)
                and (not (resample_maps or resample_finish_maps)
                     or selected.purpose == "execution"),
                "bootstrap-configuration-purpose")
        assignment_retry_until = None
        if proof.snapshot_receipt_sha256 is not None:
            # A sealed snapshot can be reopened while unrelated jobs are being
            # scheduled. Retry only the existing current-assignment read within
            # the already authenticated configuration proof's remaining time.
            assignment_retry_until = int(time.time()) + _bootstrap_remaining(proof)
        worker, who, controls, started = _native(connected, selected, proof.nonce, token, api_token,
            check_origin=False, check_host_resources=check_host_resources,
            assignment_retry_until=assignment_retry_until,
            maps_retry_until=proof.expires_monotonic if resample_maps else None,
            finish_maps_retry_until=proof.expires_monotonic if resample_finish_maps else None,
            observer_until=proof.expires_monotonic if selected.purpose == "observer" else None)
        require((worker, who, controls, started) == (proof.worker, proof.identity, proof.controls_sha256, proof.job_started_at),
                "bootstrap-native-drift")
        return worker, who, _bootstrap_remaining(proof)
    except Exception as error:
        identity._diagnostic_failed("bootstrap-final-native", error)
        raise Denied("bootstrap-native-denied") from None


def _invocation(bootstrap, selector, who):
    return {"repository": SOURCE, "run_id": who.run_id, "run_attempt": 1, "check_run_id": who.check_run_id,
            "job_id": who.job_id, "source_sha": who.caller_sha, "reusable_sha": who.reusable_sha, "selector": selector,
            "bootstrap_sha256": bootstrap.sha256}


def _inventory(directory):
    require(not os.path.lexists(directory / "publish-intent.json") and not os.path.lexists(directory / "published.json"),
            "run-config-foreign-receipt")
    return sealing._inventory(directory)


def _result(directory, value, digest):
    require(type(value) is dict and set(value) == {"schema", "scope", "invocation", "snapshot_receipt_sha256",
        "created_at", "deadline", "worker", "directory_identity", "runtime", "registry", "preparation", "inventory"}
        and type(value["schema"]) is int and value["schema"] == 1
        and value["scope"] == "private-job-configuration-only", "run-config-receipt")
    require(type(value["worker"]) is dict, "run-config-worker")
    ledger.Worker(**value["worker"]).validate()
    for key, name in (("runtime", "runtime.json"), ("registry", "registry.json"), ("preparation", "preparation.json")):
        ref = engine._keys(value[key], {"path", "sha256"})
        require(ref["path"] == str(directory / name), "run-config-receipt-path")
        engine._hash(ref["sha256"])
    require(type(value["created_at"]) is int and type(value["deadline"]) is int
            and 0 < value["deadline"] - value["created_at"] <= 5400, "run-config-deadline")
    fd = installation._open_directory(str(directory))
    try:
        require(list(run_intake._directory_identity(fd)) == value["directory_identity"], "run-config-directory-drift")
        intent = run_intake._read_at(fd, "intent.json")[0]
        require(intent["created_at"] == value["created_at"] and intent["deadline"] == value["deadline"]
                and intent["invocation"] == value["invocation"]
                and intent["snapshot_receipt_sha256"] == value["snapshot_receipt_sha256"]
                and intent["worker"] == value["worker"], "run-config-intent-drift")
    finally:
        os.close(fd)
    require(_inventory(directory) == value["inventory"], "run-config-inventory-drift")
    registry = policy_registry.load_registry(value["registry"]["path"], value["registry"]["sha256"])
    config, _, _ = preparation._config(value["preparation"]["path"], value["preparation"]["sha256"])
    runtime = runtime_rpc._configuration(value["runtime"]["path"], value["runtime"]["sha256"])
    require(config.registry_path == registry.path == runtime.registry_path
            and config.registry_sha256 == registry.sha256 == runtime.registry_sha256
            and runtime.preparation_config_path == config.path
            and runtime.preparation_config_sha256 == config.sha256, "run-config-reference-drift")
    require(set(registry.policies) == {value["invocation"]["selector"]}
            and registry.select(value["invocation"]["selector"]).deadline == value["deadline"], "run-config-cell-drift")
    native = registry.select(value["invocation"]["selector"]).identity
    require(native.caller_sha == value["invocation"]["source_sha"]
            and native.reusable_sha == value["invocation"]["reusable_sha"]
            and native.runner_id == value["worker"]["runner_id"] and native.service_uid == value["worker"]["uid"],
            "run-config-identity-drift")
    return RootRunConfiguration(str(directory), runtime.path, runtime.sha256, registry.path, registry.sha256,
                                config.path, config.sha256, value["deadline"], digest)


def _read_complete(directory):
    fd = installation._open_directory(str(directory))
    try:
        value, digest, stamp = run_intake._read_at(fd, "sealed-inventory.json")
        result = _result(directory, value, digest)
        require(run_intake._read_at(fd, "sealed-inventory.json")[2] == stamp, "run-config-receipt-drift")
        return result, value
    finally:
        os.close(fd)


def _build(directory, selected, who, snapshot, created_at, deadline):
    bootstrap = selected.bootstrap.value
    template = identity.decode_json(selected.template_bytes)
    acquired = snapshot.snapshot.acquisition
    fds = []
    try:
        for name in run_intake.ARCHIVES:
            fds.append(os.open(str(Path(snapshot.directory) / name), installation.FILE_FLAGS))
        tuples = ((acquired.artifact_sha256, acquired.artifact_size),
                  (acquired.source.archive_sha256, acquired.source.archive_size),
                  (acquired.controller.archive_sha256, acquired.controller.archive_size))
        raw = [run_intake._archive_bytes(fd, *item) for fd, item in zip(fds, tuples)]
        workspace = sealing._git_archive(raw[1], acquired.source)
        controller = sealing._git_archive(raw[2], acquired.controller)
        candidates, candidate_name, _ = sealing._candidate(raw[0], workspace)
        candidates["source-provenance.json"] = ledger.canonical(sealing._source_provenance(acquired.source))
        operating = template["kind"] == "operating"
        prefix = ".github/actions/run-operating-drill/" if operating else ".github/actions/run-quality-profile/"
        names = {"controller.py"} if operating else engine.CONTROLLER_FILES
        projected = {name: controller[prefix + name] for name in names}
        sealing._mkdir(directory / "trees")
        trees = {"workspace": sealing._tree(directory / "trees/workspace", workspace,
            executable={entry.path for entry in acquired.source.files if entry.mode == "100755"}),
            "candidate": sealing._tree(directory / "trees/candidate", candidates),
            "controller": sealing._tree(directory / "trees/controller", projected,
                executable={entry.path[len(prefix):] for entry in acquired.controller.files
                            if entry.mode == "100755" and entry.path.startswith(prefix) and entry.path[len(prefix):] in names})}
        sealing._mkdir(directory / "archives")
        candidate_sha = sealing._write(directory / "archives/candidate.tar.gz", candidates[candidate_name])
        payload = {"schema": 1, "candidate": {"repository": acquired.source.repository,
            "source_sha": acquired.source.commit_sha, "artifact": acquired.artifact.name, "archive_sha256": candidate_sha},
            "controller": {"repository": acquired.controller.repository, "source_sha": acquired.controller.commit_sha,
                "archive_sha256": acquired.controller.archive_sha256, "files": trees["controller"]["files"]},
            "github": template["github"], "engine": template["engine"], "incus": template["incus"]}
        payload["operating" if operating else "matrix"] = template["operating" if operating else "matrix"]
        if operating: payload["kind"] = "operating"
        payload["engine"]["trees"] = trees
        payload["engine"]["archives"] = {"candidate": {"path": str(directory / "archives/candidate.tar.gz"), "sha256": candidate_sha},
            "controller": {"path": str(Path(snapshot.directory) / "controller.tar.gz"), "sha256": acquired.controller.archive_sha256}}
        env = operating_cells.environment(payload, selected.identity, asdict(who)) if operating else cell_contract._environment(payload, selected.identity, asdict(who))
        cell_contract._validate_engine_template(payload["engine"], env, selected.identity, deadline, created_at)
        cell_contract._validate_incus_template(payload["incus"], env)
        require(all(bootstrap["runtime"]["capture"][key] == payload["engine"]["capture"][key]
                    for key in ("stdout_limit", "stderr_limit", "total_limit")), "run-config-capture-binding")
        cell_path = directory / "cell.json"
        cell_sha = sealing._json(cell_path, payload)
        native = {**bootstrap["source_identity"], "caller_sha": who.caller_sha}
        registry = {"schema": 1, "collector": bootstrap["collector"], "identity": native,
            "ledger_path": selected.ledger_path, "api_read_token_path": None,
            "cells": {selected.selector: {"native_job_name": selected.identity.required_native_job_name,
                "cell_config_path": str(cell_path), "cell_sha256": cell_sha,
                "custody_policy_sha256": selected.custody_policy_sha256, "deadline": deadline}}}
        registry_path = directory / "registry.json"
        registry_sha = sealing._json(registry_path, registry)
        prep = {"schema": 1, **bootstrap["preparation"], "registry_path": str(registry_path), "registry_sha256": registry_sha}
        prep_path = directory / "preparation.json"
        prep_sha = sealing._json(prep_path, prep)
        runtime = {"schema": 2, **bootstrap["runtime"], "capacity": bootstrap["capacity"], "registry_path": str(registry_path), "registry_sha256": registry_sha,
            "preparation_config_path": str(prep_path), "preparation_config_sha256": prep_sha}
        runtime_path = directory / "runtime.json"
        runtime_sha = sealing._json(runtime_path, runtime)
        return {"runtime": {"path": str(runtime_path), "sha256": runtime_sha},
                "registry": {"path": str(registry_path), "sha256": registry_sha},
                "preparation": {"path": str(prep_path), "sha256": prep_sha}}
    finally:
        for fd in fds: os.close(fd)


@identity._diagnostic_step("bootstrap-configuration")
def create_run_configuration(proof, connected, bootstrap, selector, token, api_token, sealed_snapshot=None):
    """One immutable original-job config. Unknown/partial directories stay held."""
    _root()
    root = None
    try:
        require(type(proof) is BootstrapNativeProof and proof.policy.purpose == "execution", "run-config-proof")
        selected = derive_selection(bootstrap, selector, proof.identity.caller_sha)
        worker, who, _ = require_bootstrap_intake_reader(proof, connected, selected, token, api_token)
        if proof.snapshot_receipt_sha256 is None:
            observed = run_intake.stage_run_snapshot(proof, connected, selected, token, api_token)
        else:
            observed = run_intake.stage_run_snapshot(proof, connected, selected, token, api_token,
                expected_receipt_sha256=proof.snapshot_receipt_sha256)
        require(sealed_snapshot is None or (type(sealed_snapshot) is run_intake.SealedRunSnapshot and observed == sealed_snapshot),
                "run-config-snapshot")
        require(observed.snapshot.acquisition.source.commit_sha == who.caller_sha
                and observed.snapshot.acquisition.controller.commit_sha == who.reusable_sha, "run-config-source")
        invocation = _invocation(bootstrap, selector, who)
        name = ledger.digest({key: invocation[key] for key in ("repository", "run_id", "check_run_id", "selector")})
        revalidate = (require_bootstrap_intake_reader if proof.snapshot_receipt_sha256 is not None
                      else require_bootstrap_native)
        root = installation._open_directory(ROOT)
        run_intake._directory_identity(root)
        directory = Path(ROOT) / name
        try:
            os.mkdir(name, 0o700, dir_fd=root); os.fsync(root)
        except FileExistsError:
            result, receipt = _read_complete(directory)
            require(receipt["invocation"] == invocation and receipt["snapshot_receipt_sha256"] == observed.receipt_sha256,
                    "run-config-replay-drift")
            revalidate(proof, connected, selected, token, api_token)
            require(_read_complete(directory)[0] == result, "run-config-final-drift")
            return result
        created = int(time.time())
        deadline = min(proof.job_started_at + selected.job_timeout_seconds, created + selected.lease_seconds)
        require(created < deadline <= created + 5400, "run-config-native-deadline")
        intent = {"schema": 1, "invocation": invocation, "snapshot_receipt_sha256": observed.receipt_sha256,
            "created_at": created, "deadline": deadline, "worker": asdict(worker), "job_started_at": proof.job_started_at,
            "template_sha256": selected.template_sha256}
        sealing._json(directory / "intent.json", intent)
        refs = _build(directory, selected, who, observed, created, deadline)
        # Split intake has a full host check immediately before creation.
        # Reauthenticate while sealing and again before handoff. Unsplit
        # intake keeps the full host check; a split locator gets its fresh
        # origin check before any lease or VM authority is admitted.
        current_worker, current_who, _ = revalidate(proof, connected, selected, token, api_token)
        require((current_worker, current_who) == (worker, who), "run-config-native-drift")
        receipt = {"schema": 1, "scope": "private-job-configuration-only", "invocation": invocation,
            "snapshot_receipt_sha256": observed.receipt_sha256, "created_at": created, "deadline": deadline,
            "worker": asdict(worker), **refs, "inventory": _inventory(directory)}
        check = installation._open_directory(str(directory))
        try: receipt["directory_identity"] = list(run_intake._directory_identity(check))
        finally: os.close(check)
        sealing._json(directory / "sealed-inventory.json", receipt)
        result, again = _read_complete(directory)
        require(again == receipt, "run-config-readback")
        revalidate(proof, connected, selected, token, api_token)
        require(_read_complete(directory)[0] == result, "run-config-final-drift")
        return result
    except Exception as error:
        identity._diagnostic_failed("bootstrap-configuration", error)
        raise Denied("run-configuration-held") from None
    finally:
        if root is not None: os.close(root)


def _current_configuration_catalogue(bootstrap, root, *, check_origin_before_read=True, check_origin_after_read=True):
    """Read current complete configs, preserving authenticated retired history.

    Revalidate retired entries, original resource absence and every successor
    addition after the read. The standard path also checks before reading.
    Reading a partial directory still fails closed.
    """
    qualified = _continuation_receipt(bootstrap.value)
    retired = {}
    if qualified is not None:
        if check_origin_before_read:
            _continuation_origin_absent(bootstrap, qualified)
        descriptor, receipt, _, _ = qualified
        if descriptor["schema"] in {7, 8}:
            retired = receipt["failed_prefix"]["catalogues"]["native_run_configuration_catalogue"]
        elif descriptor["schema"] == 55:
            failed, _, _ = _failed_delivery_receipt(descriptor)
            retired = _fifty_fifth_retired_catalogues(
                failed, receipt)["native_run_configuration_catalogue"]
        elif descriptor["schema"] == 57:
            retired = _fifty_seventh_retired_catalogues(
                descriptor, receipt)["native_run_configuration_catalogue"]
        elif descriptor["schema"] in {20, 32, 39, 46, 48, 51, 53}:
            retired = receipt["catalogues"]["native_run_configuration_catalogue"]
        elif descriptor["schema"] == 49:
            failed, _, _ = _failed_delivery_receipt(descriptor)
            retired = _forty_ninth_retired_catalogues(
                failed, receipt)["native_run_configuration_catalogue"]
        elif descriptor["schema"] == 47:
            failed, _, _ = _failed_delivery_receipt(descriptor)
            retired = _forty_seventh_retired_catalogues(
                failed, receipt)["native_run_configuration_catalogue"]
        elif descriptor["schema"] == 10:
            retired = receipt["previous_qualification"]["retirement"]["catalogues"]["native_run_configuration_catalogue"]
        elif descriptor["schema"] in {5, 6, 9, 11, 12, 13, 14, 15, 17, 18, 19, 21, 22, 23, 24, 25, 26, 28, 29, 30, 31, 33, 34, 35, 36, 37, 38, 40, 41, 42, 43, 44, 45, 50, 52, 54, 56}:
            retired = receipt["retirement"]["catalogues"]["native_run_configuration_catalogue"]
        elif descriptor["schema"] == 27:
            retired = receipt["previous_qualification"]["retirement"]["catalogues"]["native_run_configuration_catalogue"]
        elif descriptor["schema"] == 16:
            retired = receipt["previous_qualification"]["retirement"]["catalogues"]["native_run_configuration_catalogue"]
    directory_identity = run_intake._directory_identity(root)
    names = run_intake._entries(root)
    require(len(names) <= 256 and all(re.fullmatch("[0-9a-f]{64}", name) for name in names)
            and set(retired) <= names, "run-config-catalogue-bound")
    rows = [_read_complete(Path(ROOT) / name) for name in sorted(names - set(retired))]
    if qualified is not None and check_origin_after_read:
        _continuation_origin_absent(bootstrap, qualified)
    current = installation._open_directory(ROOT)
    try:
        require(run_intake._directory_identity(current) == directory_identity
                and run_intake._entries(root) == names, "run-config-catalogue-drift")
    finally:
        os.close(current)
    return rows


def find_existing_configuration(bootstrap, selector, observer_proof, *, closure_read_only=False):
    return _find_existing_configuration(
        bootstrap, selector, observer_proof, purpose="observer", closure_read_only=closure_read_only)


def find_existing_execution_configuration(bootstrap, selector, execution_proof, *, private_locator=False):
    """Read-only SAME job locator; no archive reacquisition or new admission."""
    return _find_existing_configuration(bootstrap, selector, execution_proof, purpose="execution",
                                        private_execution_locator=private_locator)


@identity._diagnostic_step("observer-lookup")
def _find_existing_configuration(bootstrap, selector, observer_proof, *, purpose,
                                 private_execution_locator=False, closure_read_only=False):
    """Read-only original-execution locator; caller freshly revalidates proof.

    This cannot create/renew a lease or reconfigure an execution. Historical
    observer admission remains subject to current-Main/in-progress checks.
    """
    _root()
    root = None
    try:
        require(type(observer_proof) is BootstrapNativeProof, "run-config-observer")
        with _GUARD: require(observer_proof in _PROOFS, "run-config-observer")
        observer_until = observer_proof.expires_monotonic if purpose == "observer" else None
        selected = derive_selection(bootstrap, selector, observer_proof.identity.caller_sha, purpose=purpose,
                                    observer_until=observer_until)
        require(observer_proof.policy == selected and observer_proof.pid == os.getpid()
                and observer_proof.thread == threading.get_ident() and time.monotonic() < observer_proof.expires_monotonic
                and observer_proof.identity.valid_until > int(time.time()) + 31, "run-config-observer")
        connected = observer_proof.connected()
        require(connected is not None and connected.fileno() == observer_proof.fd
                and _worker(connected, bootstrap) == observer_proof.worker
                and _controls(bootstrap, observer_until=observer_until) == observer_proof.controls_sha256, "run-config-observer")
        root = installation._open_directory(ROOT); run_intake._directory_identity(root)
        found = []
        who = observer_proof.identity
        continuation = bootstrap.value.get("operating_continuation") or {}
        private_observation = purpose == "observer" and continuation.get("schema") in {39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57}
        require(not closure_read_only or private_observation, "run-config-observer")
        # A closure-only request cannot bind a native terminal or perform any
        # other mutation. Its one full host check is deferred until signing.
        for result, receipt in _current_configuration_catalogue(bootstrap, root,
                check_origin_before_read=not (private_observation or private_execution_locator),
                check_origin_after_read=not closure_read_only):
            row = receipt["invocation"]
            if ((row["repository"], row["run_id"], row["source_sha"], row["reusable_sha"], row["selector"])
                    == (SOURCE, who.run_id, who.caller_sha, who.reusable_sha, selector)):
                require(row["bootstrap_sha256"] == bootstrap.sha256, "run-config-lookup-policy")
                if purpose == "execution":
                    require((row["job_id"], row["check_run_id"]) == (who.job_id, who.check_run_id)
                            and receipt["worker"] == asdict(observer_proof.worker), "run-config-lookup-execution-job")
                found.append(result)
        require(len(found) == 1, "run-config-lookup-unique")
        require(time.monotonic() < observer_proof.expires_monotonic
                and observer_proof.identity.valid_until > int(time.time()) + 31
                and connected.fileno() == observer_proof.fd and _worker(connected, bootstrap) == observer_proof.worker,
                "run-config-observer")
        return found[0]
    except Exception as error:
        identity._diagnostic_failed("observer-lookup", error)
        raise Denied("run-configuration-lookup-held") from None
    finally:
        if root is not None: os.close(root)


def read_configuration_origin(configuration):
    """Re-read fixed private manifest before comparing fresh native Who.

    The returned tuple is metadata, never a replacement for native admission.
    RuntimeRPC must compare its actual verified run/job/check before ANY lease
    preparation or signer call. A dataclass or public manifest locator alone
    cannot grant that authority.
    """
    _root()
    try:
        require(type(configuration) is RootRunConfiguration, "run-config-locator")
        directory = Path(configuration.directory)
        require(directory.parent == Path(ROOT) and re.fullmatch("[0-9a-f]{64}", directory.name), "run-config-locator")
        actual, receipt = _read_complete(directory)
        require(actual == configuration, "run-config-locator-drift")
        return {**receipt["invocation"], "worker": dict(receipt["worker"])}
    except Exception:
        raise Denied("run-configuration-origin-held") from None


def resolve_configuration(bootstrap, selector, manifest_sha256, *, heartbeat=False, initial_run=False,
                          post_read_origin_only=False):
    """Read-only catalogue selection; caller still performs fresh native auth."""
    _root()
    root = None
    try:
        require(type(bootstrap) is RootBootstrapPolicy
                and load_bootstrap(bootstrap.path, bootstrap.sha256, heartbeat=heartbeat) == bootstrap
                and type(selector) is str and selector in bootstrap.value["cells"], "run-config-resolver")
        require(type(heartbeat) is bool and type(initial_run) is bool and type(post_read_origin_only) is bool
                and not (post_read_origin_only and (heartbeat or initial_run)), "run-config-resolver-mode")
        engine._hash(manifest_sha256)
        root = installation._open_directory(ROOT); run_intake._directory_identity(root)
        found = []
        # An initial derived run, authenticated upload, or heartbeat only reads the sealed
        # configuration here. The complete origin check after the read and
        # catalogue readback still precede the fresh native challenge.
        if heartbeat:
            # Share only pure qualification checks for identical bytes during
            # this lookup. Each use reopens the file and verifies its digest.
            # The catalogue and live origin checks still run in full.
            with operating_cells._pure_qualification_checks():
                catalogue = _current_configuration_catalogue(bootstrap, root, check_origin_before_read=False)
        else:
            catalogue = _current_configuration_catalogue(
                bootstrap, root, check_origin_before_read=not (initial_run or post_read_origin_only))
        for configuration, receipt in catalogue:
            if configuration.manifest_sha256 == manifest_sha256:
                require(receipt["invocation"]["bootstrap_sha256"] == bootstrap.sha256
                        and receipt["invocation"]["selector"] == selector, "run-config-resolver-domain")
                found.append(configuration)
        require(len(found) == 1, "run-config-resolver-unique")
        return found[0]
    except Exception:
        raise Denied("run-configuration-resolve-held") from None
    finally:
        if root is not None: os.close(root)


def _continuation_seventh_native(get):
    prefix = "/actions/runs/" + str(operating_cells.SEVENTH_RUN)
    path = prefix + "/attempts/1/jobs?per_page=100&page=1"
    run, inventory = get(prefix), get(path)
    checks = [get("/check-runs/" + str(identifier)) for identifier in operating_cells.SEVENTH_CHECKS]
    result = operating_cells.seventh_native_projection(run, inventory, checks)
    require(get(path) == inventory, "continuation-seventh-native-inventory-drift")
    return result


def _seventh_failed_prefix_projection(successor_ledger_path, original_bootstrap, previous_qualification, *,
                                      revalidating=False):
    """Authenticate immutable failed prelease history without sealing or adopting it."""
    operating_cells._validate_sixth_preparation_qualification(previous_qualification)
    require(ledger.digest(previous_qualification) == operating_cells.SEVENTH_PREVIOUS_QUALIFICATION,
            "continuation-seventh-exact-previous-qualification")
    old = load_bootstrap(original_bootstrap["path"], original_bootstrap["sha256"])
    require(old.sha256 == operating_cells.SEVENTH_BOOTSTRAP, "continuation-seventh-separate-bank-required")
    old_value = old.value
    require(old_value["ledger_path"] != successor_ledger_path, "continuation-seventh-separate-bank-required")
    qualified = _continuation_receipt(old_value)
    require(qualified is not None and qualified[0]["schema"] == 6 and qualified[1] == previous_qualification
            and qualified[0]["successor"]["source_sha"] == operating_cells.SEVENTH_MAIN
            and qualified[0]["successor"]["run_id"] == operating_cells.SEVENTH_RUN
            and qualified[0]["successor"]["reusable_sha"] == operating_cells.SEVENTH_REUSABLE,
            "continuation-seventh-original-bootstrap")
    with ledger.Ledger(old_value["ledger_path"], clock=time.time) as store:
        require(store.lease_ids() == (), "continuation-seventh-original-lease-present")
        info = os.fstat(store.fd)
        bank = {"path": old_value["ledger_path"], "device": info.st_dev, "inode": info.st_ino}
        if os.path.lexists(successor_ledger_path):
            new = installation._open_directory(successor_ledger_path)
            try:
                current = os.fstat(new)
                require((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino),
                        "continuation-seventh-aliased-original-bank")
            finally: os.close(new)
    entries = {}
    for kind, parent, name, marker, fixed in (
            ("configuration", ROOT, operating_cells.SEVENTH_CONFIGURATION, "intent.json", operating_cells.SEVENTH_CONFIG_INTENT),
            ("intake", run_intake.ROOT, operating_cells.SEVENTH_INTAKE, "sealed.json", operating_cells.SEVENTH_INTAKE_RECEIPT)):
        directory = Path(parent) / name
        fd = installation._open_directory(str(directory))
        try:
            device, inode, *_ = run_intake._directory_identity(fd)
            names = run_intake._entries(fd)
            receipt, sha, stamp = run_intake._read_at(fd, marker)
            require(sha == fixed, "continuation-seventh-prefix-receipt")
            if kind == "configuration":
                require(names == {"archives", "trees", "intent.json", "cell.json", "preparation.json", "registry.json", "runtime.json"},
                        "continuation-seventh-partial-configuration-inventory")
                who = receipt["invocation"]
                require(who["source_sha"] == operating_cells.SEVENTH_MAIN
                        and who["reusable_sha"] == operating_cells.SEVENTH_REUSABLE
                        and who["run_id"] == operating_cells.SEVENTH_RUN and type(who["run_attempt"]) is int
                        and who["run_attempt"] == 1
                        and who["job_id"] == who["check_run_id"] == operating_cells.SEVENTH_JOB
                        and who["bootstrap_sha256"] == old.sha256
                        and receipt["snapshot_receipt_sha256"] == operating_cells.SEVENTH_INTAKE_RECEIPT,
                        "continuation-seventh-partial-configuration-origin")
            else:
                require(names == run_intake.INVENTORY, "continuation-seventh-intake-inventory")
                intent, intent_sha, _ = run_intake._read_at(fd, "intent.json")
                require(receipt["binding"] == intent["binding"] and receipt["intent_sha256"] == intent_sha,
                        "continuation-seventh-intake-intent")
                who = intent["original_job"]
                proven = run_intake._proven(receipt["snapshot"]["acquisition"])
                require(proven.source.commit_sha == operating_cells.SEVENTH_MAIN
                        and proven.controller.commit_sha == operating_cells.SEVENTH_REUSABLE
                        and proven.artifact.run_id == operating_cells.SEVENTH_RUN
                        and who["run_id"] == operating_cells.SEVENTH_RUN
                        and who["job_id"] == who["check_run_id"] == operating_cells.SEVENTH_JOB,
                        "continuation-seventh-intake-origin")
                current_stamps = {name: list(installation._stamp(os.stat(name,dir_fd=fd,follow_symlinks=False)))
                                  for name in run_intake.ARCHIVES}
                require(current_stamps == receipt["archive_stamps"], "continuation-seventh-intake-archive-drift")
            entries[kind] = {"name": name, "device": device, "inode": inode,
                             "receipt_sha256": sha, "inventory_sha256": _fifth_retired_entry(directory)}
            require(run_intake._read_at(fd, marker)[1:] == (sha, stamp)
                    and run_intake._entries(fd) == names, "continuation-seventh-prefix-drift")
        finally: os.close(fd)
    old_catalogues = previous_qualification["retirement"]["catalogues"]
    catalogues = {}
    for kind, parent, entry in (("native_intake_catalogue", run_intake.ROOT, entries["intake"]),
                                ("native_run_configuration_catalogue", ROOT, entries["configuration"])):
        root = installation._open_directory(parent)
        try:
            names = run_intake._entries(root)
            historical = set(old_catalogues[kind]) | {entry["name"]}
            # Collection fixes the entire original catalogue. Revalidation
            # rehashes that same history; _continuation_origin_absent separately
            # authenticates every addition through _continuation_catalogue.
            require(historical <= names if revalidating else historical == names,
                    "continuation-seventh-extra-catalogue-entry")
            rows = {name: _fifth_retired_entry(Path(parent) / name) for name in historical}
            require(all(rows[name] == sha for name, sha in old_catalogues[kind].items())
                    and rows[entry["name"]] == entry["inventory_sha256"]
                    and run_intake._entries(root) == names, "continuation-seventh-catalogue-drift")
            catalogues[kind] = rows
        finally: os.close(root)
    with ledger.Ledger(old_value["ledger_path"], clock=time.time) as store:
        info = os.fstat(store.fd)
        require(store.lease_ids() == () and (info.st_dev, info.st_ino) == (bank["device"], bank["inode"]),
                "continuation-seventh-original-bank-drift")
    result = {"schema": 1, "kind": "original-seventh-staged-prelease-no-lease-preserved",
              "original_bootstrap": original_bootstrap, "original_bank": bank,
              **entries, "catalogues": catalogues}
    operating_cells._validate_seventh_failed_prefix(result)
    return result


def collect_seventh_prelease_history(successor_ledger_path, original_bootstrap, previous_qualification):
    """Read-only exact failed prefix, preserving all six prior histories."""
    _root(); engine._path(successor_ledger_path)
    previous = previous_qualification["previous_qualification"]["retirement"]
    _revalidate_fifth_retirement(previous, successor_ledger_path)
    _revalidate_sixth_retirement(previous_qualification["retirement"], successor_ledger_path)
    value = _seventh_failed_prefix_projection(successor_ledger_path, original_bootstrap, previous_qualification)
    _revalidate_fifth_retirement(previous, successor_ledger_path)
    _revalidate_sixth_retirement(previous_qualification["retirement"], successor_ledger_path)
    require(_seventh_failed_prefix_projection(successor_ledger_path, original_bootstrap, previous_qualification) == value,
            "continuation-seventh-prefix-collection-drift")
    return value


def _continuation_eighth_native(get):
    prefix = "/actions/runs/" + str(operating_cells.EIGHTH_RUN)
    path = prefix + "/attempts/1/jobs?per_page=100&page=1"
    run, inventory = get(prefix), get(path)
    checks = [get("/check-runs/" + str(identifier)) for identifier in operating_cells.EIGHTH_CHECKS]
    result = operating_cells.eighth_native_projection(run, inventory, checks)
    require(get(path) == inventory, "continuation-eighth-native-inventory-drift")
    return result


def _eighth_failed_prefix_projection(successor_ledger_path, original_bootstrap, previous_qualification, *,
                                     revalidating=False, defer_catalogues=False):
    """Read exact complete prelease history; never reseal, renew or adopt it."""
    require(type(revalidating) is bool and type(defer_catalogues) is bool
            and (not defer_catalogues or revalidating), "continuation-eighth-catalogue-composition")
    operating_cells._validate_seventh_prelease_qualification(previous_qualification)
    require(ledger.digest(previous_qualification) == operating_cells.EIGHTH_PREVIOUS_QUALIFICATION,
            "continuation-eighth-exact-previous-qualification")
    old = load_bootstrap(original_bootstrap["path"], original_bootstrap["sha256"])
    require(old.sha256 == operating_cells.EIGHTH_BOOTSTRAP
            and old.file_stamp[:2] == operating_cells.EIGHTH_BOOTSTRAP_IDENTITY
            and original_bootstrap["path"].endswith(
                "/oidc-config-successor-18aec68429f14f8ea94a90217f9ffe70/immutable-bootstrap-locator-repair/candidate-bootstrap.json"),
            "continuation-eighth-immutable-original-bootstrap")
    old_value = old.value
    require(old_value["ledger_path"] != successor_ledger_path, "continuation-eighth-separate-bank-required")
    qualified = _continuation_receipt(old_value)
    require(qualified is not None and qualified[0]["schema"] == 7 and qualified[1] == previous_qualification
            and qualified[0]["successor"]["source_sha"] == operating_cells.EIGHTH_MAIN
            and qualified[0]["successor"]["run_id"] == operating_cells.EIGHTH_RUN
            and qualified[0]["successor"]["reusable_sha"] == operating_cells.EIGHTH_REUSABLE,
            "continuation-eighth-original-bootstrap")
    # Revalidate every older history while allowing only the outer current
    # descriptor to classify additions. Reusing old _continuation_origin_absent
    # here would incorrectly classify the next legitimate caller as old work.
    sixth = previous_qualification["previous_qualification"]
    _revalidate_fifth_retirement(sixth["previous_qualification"]["retirement"], successor_ledger_path)
    _revalidate_sixth_retirement(sixth["retirement"], successor_ledger_path)
    require(_seventh_failed_prefix_projection(old_value["ledger_path"],
                previous_qualification["failed_prefix"]["original_bootstrap"], sixth, revalidating=True)
            == previous_qualification["failed_prefix"], "continuation-eighth-preserved-seventh-prefix")
    with ledger.Ledger(old_value["ledger_path"], clock=time.time) as store:
        require(store.lease_ids() == (), "continuation-eighth-original-lease-present")
        info = os.fstat(store.fd)
        bank = {"path": old_value["ledger_path"], "device": info.st_dev, "inode": info.st_ino}
        if os.path.lexists(successor_ledger_path):
            new = installation._open_directory(successor_ledger_path)
            try:
                current = os.fstat(new)
                require((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino),
                        "continuation-eighth-aliased-original-bank")
            finally: os.close(new)
    entries = {}
    for kind, parent, name, marker, fixed in (
            ("configuration", ROOT, operating_cells.EIGHTH_CONFIGURATION, "sealed-inventory.json", operating_cells.EIGHTH_CONFIG_RECEIPT),
            ("intake", run_intake.ROOT, operating_cells.EIGHTH_INTAKE, "sealed.json", operating_cells.EIGHTH_INTAKE_RECEIPT)):
        directory = Path(parent) / name
        fd = installation._open_directory(str(directory))
        try:
            device, inode, *_ = run_intake._directory_identity(fd)
            names = run_intake._entries(fd)
            receipt, sha, stamp = run_intake._read_at(fd, marker)
            require(sha == fixed, "continuation-eighth-prefix-receipt")
            if kind == "configuration":
                require(names == {"archives", "trees", "intent.json", "cell.json", "preparation.json", "registry.json", "runtime.json", "sealed-inventory.json"},
                        "continuation-eighth-complete-configuration-inventory")
                _, inventory_sha = _read_retired_configuration(directory, fd, receipt, sha, stamp)
                who = receipt["invocation"]
                require(who["source_sha"] == operating_cells.EIGHTH_MAIN
                        and who["reusable_sha"] == operating_cells.EIGHTH_REUSABLE
                        and who["run_id"] == operating_cells.EIGHTH_RUN and type(who["run_attempt"]) is int
                        and who["run_attempt"] == 1
                        and who["job_id"] == who["check_run_id"] == operating_cells.EIGHTH_JOB
                        and who["bootstrap_sha256"] == old.sha256
                        and receipt["snapshot_receipt_sha256"] == operating_cells.EIGHTH_INTAKE_RECEIPT
                        and receipt["worker"]["runner_id"] == old_value["source_identity"]["runner_id"]
                        and receipt["worker"]["uid"] == old_value["source_identity"]["service_uid"],
                        "continuation-eighth-complete-configuration-origin")
            else:
                require(names == run_intake.INVENTORY, "continuation-eighth-intake-inventory")
                intent, intent_sha, _ = run_intake._read_at(fd, "intent.json")
                require(receipt["binding"] == intent["binding"] and receipt["intent_sha256"] == intent_sha,
                        "continuation-eighth-intake-intent")
                who = intent["original_job"]
                proven = run_intake._proven(receipt["snapshot"]["acquisition"])
                require(proven.source.commit_sha == operating_cells.EIGHTH_MAIN
                        and proven.controller.commit_sha == operating_cells.EIGHTH_REUSABLE
                        and proven.artifact.run_id == operating_cells.EIGHTH_RUN
                        and type(proven.artifact.run_attempt) is int and proven.artifact.run_attempt == 1
                        and who["run_id"] == operating_cells.EIGHTH_RUN
                        and who["job_id"] == who["check_run_id"] == operating_cells.EIGHTH_JOB,
                        "continuation-eighth-intake-origin")
                fds = []
                try:
                    for archive in run_intake.ARCHIVES:
                        fds.append(os.open(archive, installation.FILE_FLAGS, dir_fd=fd))
                    require(len(set(fds)) == 3, "continuation-eighth-distinct-archive-fds")
                    stamps = [installation._stamp(os.fstat(archive)) for archive in fds]
                    require(stamps == [tuple(receipt["archive_stamps"][name]) for name in run_intake.ARCHIVES],
                            "continuation-eighth-intake-archive-stamps")
                    if revalidating:
                        # Strict collection has reconstructed these exact fixed
                        # bytes. Freshly verify every byte/FD again, without
                        # repeating inert semantic unpacking on each native
                        # proof. The seal, provenance and full inventory remain
                        # exact; no previous-call cache or pathname-only proof.
                        expected = ((proven.artifact_sha256, proven.artifact_size),
                                    (proven.source.archive_sha256, proven.source.archive_size),
                                    (proven.controller.archive_sha256, proven.controller.archive_size))
                        for archive, pair in zip(fds, expected): run_intake._archive_bytes(archive, *pair)
                    else:
                        snapshot = run_intake._validate_archives(proven,
                            **dict(zip(("artifact_fd", "source_fd", "controller_fd"), fds)))
                        require(ledger.canonical(asdict(snapshot)) == ledger.canonical(receipt["snapshot"]),
                                "continuation-eighth-intake-archives")
                    require([installation._stamp(os.fstat(archive)) for archive in fds] == stamps,
                            "continuation-eighth-intake-archive-drift")
                finally:
                    for archive in fds: os.close(archive)
                run_intake._sealed_state_unchanged(fd, sha)
                inventory_sha = _fifth_retired_entry(directory)
            entries[kind] = {"name": name, "device": device, "inode": inode,
                             "receipt_sha256": sha, "inventory_sha256": inventory_sha}
            require(run_intake._read_at(fd, marker)[1:] == (sha, stamp)
                    and run_intake._entries(fd) == names, "continuation-eighth-prefix-drift")
        finally: os.close(fd)
    catalogues = {}
    old_catalogues = previous_qualification["failed_prefix"]["catalogues"]
    for kind, parent, entry in (("native_intake_catalogue", run_intake.ROOT, entries["intake"]),
                                ("native_run_configuration_catalogue", ROOT, entries["configuration"])):
        if defer_catalogues:
            # Only the composed origin check uses this path. The complete
            # seventh prefix and both exact eighth entries were freshly read
            # above; its following _continuation_catalogue must freshly verify
            # every historical digest, root identity, name and current entry.
            # Collection and standalone projection retain their full pass.
            catalogues[kind] = {**old_catalogues[kind], entry["name"]: entry["inventory_sha256"]}
            continue
        root = installation._open_directory(parent)
        try:
            names = run_intake._entries(root)
            historical = set(old_catalogues[kind]) | {entry["name"]}
            require(len(names) <= 256 and all(re.fullmatch("[0-9a-f]{64}", name) for name in names)
                    and (historical <= names if revalidating else historical == names),
                    "continuation-eighth-extra-catalogue-entry")
            rows = {name: _fifth_retired_entry(Path(parent) / name) for name in historical}
            require(all(rows[name] == sha for name, sha in old_catalogues[kind].items())
                    and rows[entry["name"]] == entry["inventory_sha256"]
                    and run_intake._entries(root) == names, "continuation-eighth-catalogue-drift")
            catalogues[kind] = rows
        finally: os.close(root)
    with ledger.Ledger(old_value["ledger_path"], clock=time.time) as store:
        info = os.fstat(store.fd)
        require(store.lease_ids() == () and (info.st_dev, info.st_ino) == (bank["device"], bank["inode"]),
                "continuation-eighth-original-bank-drift")
    result = {"schema": 1, "kind": "original-eighth-complete-prelease-no-lease-preserved",
              "original_bootstrap": original_bootstrap, "original_bank": bank,
              **entries, "catalogues": catalogues}
    operating_cells._validate_eighth_failed_prefix(result)
    return result


def collect_eighth_prelease_history(successor_ledger_path, original_bootstrap, previous_qualification):
    """Collect exact complete original history twice; no same-run resume or publication."""
    _root(); engine._path(successor_ledger_path)
    value = _eighth_failed_prefix_projection(successor_ledger_path, original_bootstrap, previous_qualification)
    require(_eighth_failed_prefix_projection(successor_ledger_path, original_bootstrap, previous_qualification) == value,
            "continuation-eighth-prefix-collection-drift")
    return value



def _continuation_ninth_native(get):
    return _terminal_family(get, operating_cells.NINTH_RUN, operating_cells.NINTH_CHECKS,
                            operating_cells.ninth_native_projection)


def _continuation_tenth_native(get):
    return _terminal_family(get, operating_cells.TENTH_RUN, operating_cells.TENTH_CHECKS,
                            operating_cells.tenth_native_projection)


def _continuation_eleventh_native(get):
    return _terminal_family(get, operating_cells.ELEVENTH_RUN, operating_cells.ELEVENTH_CHECKS,
                            operating_cells.eleventh_native_projection)


def _continuation_twelfth_native(get):
    return _terminal_family(get, operating_cells.TWELFTH_RUN, operating_cells.TWELFTH_CHECKS,
                            operating_cells.twelfth_native_projection)


def _continuation_thirteenth_native(get):
    return _terminal_family(get, operating_cells.THIRTEENTH_RUN, operating_cells.THIRTEENTH_CHECKS,
                            operating_cells.thirteenth_native_projection)


def _continuation_fourteenth_native(get):
    return _terminal_family(get, operating_cells.FOURTEENTH_RUN, operating_cells.FOURTEENTH_CHECKS,
                            operating_cells.fourteenth_native_projection)


def _continuation_fifteenth_native(get):
    return _terminal_family(get, operating_cells.FIFTEENTH_RUN, operating_cells.FIFTEENTH_CHECKS,
                            operating_cells.fifteenth_native_projection)


def _continuation_sixteenth_native(get):
    return _terminal_family(get, operating_cells.SIXTEENTH_RUN, operating_cells.SIXTEENTH_CHECKS,
                            operating_cells.sixteenth_native_projection)


def _continuation_seventeenth_native(get):
    return _terminal_family(get, operating_cells.SEVENTEENTH_RUN, operating_cells.SEVENTEENTH_CHECKS,
                            operating_cells.seventeenth_native_projection)


def _continuation_eighteenth_native(get):
    return _terminal_family(get, operating_cells.EIGHTEENTH_RUN, operating_cells.EIGHTEENTH_CHECKS,
                            operating_cells.eighteenth_native_projection)


def _terminal_family(get, run_id, check_ids, projection):
    prefix = "/actions/runs/" + str(run_id)
    path = prefix + "/attempts/1/jobs?per_page=100&page=1"
    run, inventory = get(prefix), get(path)
    checks = [get("/check-runs/" + str(identifier)) for identifier in check_ids]
    result = projection(run, inventory, checks)
    require(get(path) == inventory, "continuation-ninth-native-inventory-drift")
    return result



def _ninth_preserved_journals():
    """Re-read the exact separate Root effects, never resolve the old UNKNOWN."""
    fixed = operating_cells.NINTH_RETIRED_PARTIAL
    result = {}
    def read_at(root, leaf):
        fd = os.open(leaf, installation.FILE_FLAGS, dir_fd=root)
        try:
            proof, raw, stamp = installation._hash_file(fd, leaf, 32768, private=True, keep=True)
            value = identity.decode_json(raw)
            require(raw == ledger.canonical(value) + b"\n", "continuation-ninth-journal-canonical")
            return value, proof.sha256, stamp
        finally:
            os.close(fd)
    for name in ("native_journal", "prior_journal"):
        expected = fixed[name]
        root = installation._open_directory(expected["path"])
        try:
            names = run_intake._entries(root)
            require(names == set(expected["members"]), "continuation-ninth-journal-member-scope")
            members = {}
            for leaf in sorted(names):
                row, sha, stamp = read_at(root, leaf)
                require(sha == expected["members"][leaf], "continuation-ninth-journal-member-drift")
                if name == "native_journal":
                    require(row.get("operation") == "ab89fd156df44bcca52d9be9f697f6fb",
                            "continuation-ninth-journal-operation")
                    if leaf == "complete-receipt.json":
                        require(type(row.get("retention_deadline")) is int
                                and row["retention_deadline"] == fixed["retain_until"]
                                and type(row.get("at")) in {int, float}
                                and fixed["retain_until"] <= row["at"] <= time.time()
                                and row.get("original_unknown_resolved") is False
                                and row.get("prior_retirement_unknown_preserved") is True
                                and row.get("native_case_acceptance") is False
                                and row.get("all_original_paths_absent") is True
                                and row.get("own_project_bridge_absent") is True
                                and row.get("owned_namespace_alias_mounts_absent") is True,
                                "continuation-ninth-separate-retirement-not-complete")
                    elif leaf.endswith("-receipt.json"):
                        require(row.get("state") == "separate-effect-verified"
                                and row.get("original_unknown_resolved") is False,
                                "continuation-ninth-separate-effect-not-verified")
                require(read_at(root, leaf)[1:] == (sha, stamp),
                        "continuation-ninth-journal-read-drift")
                members[leaf] = sha
            require(run_intake._entries(root) == names, "continuation-ninth-journal-inventory-drift")
            result[name] = {"path": expected["path"], "members": members}
        finally:
            os.close(root)
    for name in ("certificate_receipt", "veth_receipt"):
        expected = fixed[name]
        proof, raw, stamp = installation._file(expected["path"], 32768, private=True, keep=True)
        row = identity.decode_json(raw)
        require(raw == ledger.canonical(row) + b"\n" and proof.sha256 == expected["sha256"]
                and row.get("original_unknown_resolved") is False
                and row.get("metadata", {}).get("lease_id") == fixed["original_record"]["lease_id"]
                and row["metadata"].get("original_record_sha256") == fixed["original_record"]["sha256"],
                "continuation-ninth-withdrawal-receipt")
        after, after_raw, after_stamp = installation._file(expected["path"], 32768, private=True, keep=True)
        require((after.sha256, after_raw, after_stamp) == (proof.sha256, raw, stamp),
                "continuation-ninth-withdrawal-receipt-drift")
        result[name] = {"path": expected["path"], "sha256": proof.sha256}
    return result



def _ninth_original_entries(old, *, revalidating=False):
    return _retired_original_entries(old, operating_cells.NINTH_RETIRED_PARTIAL,
        operating_cells.NINTH_MAIN, operating_cells.NINTH_REUSABLE, operating_cells.NINTH_RUN,
        operating_cells.NINTH_JOB, revalidating=revalidating)


def _retired_original_entries(old, pinned, source_sha, reusable_sha, run_id, job_id, *, revalidating,
                              intake_job_id=None):
    """Verify the original config and intake and return the verified config read."""
    require(type(revalidating) is bool, "continuation-ninth-entry-mode")
    intake_job_id = job_id if intake_job_id is None else intake_job_id
    old_value = old.value
    entries = {}
    for kind, parent, name, marker, fixed in (
            ("configuration", ROOT, pinned["configuration"]["name"], "sealed-inventory.json", pinned["configuration"]["receipt_sha256"]),
            ("intake", run_intake.ROOT, pinned["intake"]["name"], "sealed.json", pinned["intake"]["receipt_sha256"])):
        directory = Path(parent) / name
        fd = installation._open_directory(str(directory))
        try:
            device, inode, *_ = run_intake._directory_identity(fd)
            names = run_intake._entries(fd)
            receipt, sha, stamp = run_intake._read_at(fd, marker)
            require(sha == fixed, "continuation-ninth-prefix-receipt")
            if kind == "configuration":
                require(names == {"archives", "trees", "intent.json", "cell.json", "preparation.json", "registry.json", "runtime.json", "sealed-inventory.json"},
                        "continuation-ninth-complete-configuration-inventory")
                configuration, inventory_sha = _read_retired_configuration(directory, fd, receipt, sha, stamp)
                configuration_receipt = receipt
                who = receipt["invocation"]
                require(who["source_sha"] == source_sha
                        and who["reusable_sha"] == reusable_sha
                        and who["run_id"] == run_id and type(who["run_attempt"]) is int
                        and who["run_attempt"] == 1
                        and who["job_id"] == who["check_run_id"] == job_id
                        and who["bootstrap_sha256"] == old.sha256
                        and receipt["snapshot_receipt_sha256"] == pinned["intake"]["receipt_sha256"]
                        and receipt["worker"]["runner_id"] == old_value["source_identity"]["runner_id"]
                        and receipt["worker"]["uid"] == old_value["source_identity"]["service_uid"],
                        "continuation-ninth-complete-configuration-origin")
            else:
                require(names == run_intake.INVENTORY, "continuation-ninth-intake-inventory")
                intent, intent_sha, _ = run_intake._read_at(fd, "intent.json")
                require(receipt["binding"] == intent["binding"] and receipt["intent_sha256"] == intent_sha,
                        "continuation-ninth-intake-intent")
                who = intent["original_job"]
                proven = run_intake._proven(receipt["snapshot"]["acquisition"])
                require(proven.source.commit_sha == source_sha
                        and proven.controller.commit_sha == reusable_sha
                        and proven.artifact.run_id == run_id
                        and type(proven.artifact.run_attempt) is int and proven.artifact.run_attempt == 1
                        and who["run_id"] == run_id
                        and who["job_id"] == who["check_run_id"] == intake_job_id,
                        "continuation-ninth-intake-origin")
                fds = []
                try:
                    for archive in run_intake.ARCHIVES:
                        fds.append(os.open(archive, installation.FILE_FLAGS, dir_fd=fd))
                    require(len(set(fds)) == 3, "continuation-ninth-distinct-archive-fds")
                    stamps = [installation._stamp(os.fstat(archive)) for archive in fds]
                    require(stamps == [tuple(receipt["archive_stamps"][name]) for name in run_intake.ARCHIVES],
                            "continuation-ninth-intake-archive-stamps")
                    if revalidating:
                        # Strict collection has reconstructed these exact fixed
                        # bytes. Freshly verify every byte/FD again, without
                        # repeating inert semantic unpacking on each native
                        # proof. The seal, provenance and full inventory remain
                        # exact; no previous-call cache or pathname-only proof.
                        expected = ((proven.artifact_sha256, proven.artifact_size),
                                    (proven.source.archive_sha256, proven.source.archive_size),
                                    (proven.controller.archive_sha256, proven.controller.archive_size))
                        for archive, pair in zip(fds, expected): run_intake._archive_bytes(archive, *pair)
                    else:
                        snapshot = run_intake._validate_archives(proven,
                            **dict(zip(("artifact_fd", "source_fd", "controller_fd"), fds)))
                        require(ledger.canonical(asdict(snapshot)) == ledger.canonical(receipt["snapshot"]),
                                "continuation-ninth-intake-archives")
                    require([installation._stamp(os.fstat(archive)) for archive in fds] == stamps,
                            "continuation-ninth-intake-archive-drift")
                finally:
                    for archive in fds: os.close(archive)
                run_intake._sealed_state_unchanged(fd, sha)
                inventory_sha = _fifth_retired_entry(directory)
            entries[kind] = {"name": name, "device": device, "inode": inode,
                             "receipt_sha256": sha, "inventory_sha256": inventory_sha}
            require(run_intake._read_at(fd, marker)[1:] == (sha, stamp)
                    and run_intake._entries(fd) == names, "continuation-ninth-prefix-drift")
        finally: os.close(fd)
    require(entries == {key: pinned[key] for key in ("configuration", "intake")},
            "continuation-ninth-original-entry-identity-drift")
    return entries, configuration, configuration_receipt



def _ninth_original_bank(old, successor_ledger_path):
    """Keep the sole original partial lease immutable in its separate bank."""
    fixed = operating_cells.NINTH_RETIRED_PARTIAL
    path = old.value["ledger_path"]
    engine._path(successor_ledger_path)
    require(path == fixed["original_bank"]["path"] and path != successor_ledger_path,
            "continuation-ninth-separate-bank-required")
    with ledger.Ledger(path, clock=time.time) as store:
        info = os.fstat(store.fd)
        require((info.st_dev, info.st_ino) == (fixed["original_bank"]["device"], fixed["original_bank"]["inode"]),
                "continuation-ninth-original-bank-identity")
        if os.path.lexists(successor_ledger_path):
            fd = installation._open_directory(successor_ledger_path)
            try:
                other = os.fstat(fd)
                require((other.st_dev, other.st_ino) != (info.st_dev, info.st_ino),
                        "continuation-ninth-aliased-original-bank")
            finally:
                os.close(fd)
        original = fixed["original_record"]
        require(store.lease_ids() == (original["lease_id"],), "continuation-ninth-original-bank-scope")
        row = store.read(original["lease_id"])
        require(ledger.digest(row) == original["sha256"] and row["state"] == "prepared"
                and "owned_instance" not in row and len(row["effects"]) == 8
                and [(key, effect["operation"], effect["state"]) for key, effect in row["effects"].items()
                     if effect["state"] != "verified"] == [(original["unknown_effect_id"], "fence-create", "unknown")]
                and not any(effect["operation"] == "engine-start" for effect in row["effects"].values()),
                "continuation-ninth-original-unknown-preserved")
        terminal = row["native_terminal"]
        require(terminal["source_sha"] == operating_cells.NINTH_MAIN
                and terminal["controller_sha"] == operating_cells.NINTH_REUSABLE
                and type(terminal["run_id"]) is int and terminal["run_id"] == operating_cells.NINTH_RUN
                and type(terminal["run_attempt"]) is int and terminal["run_attempt"] == 1
                and terminal["job_id"] == terminal["check_run_id"] == operating_cells.NINTH_JOB
                and type(terminal["completed_at"]) is int
                and terminal["completed_at"] + 14400 == fixed["retain_until"] <= time.time()
                and store.read_policy(row["policy_sha256"])["retention_seconds"] == 14400,
                "continuation-ninth-original-terminal-retention")
        effects = {key: {"operation": effect["operation"], "state": effect["state"],
                         "effect_sha256": ledger.digest(effect)} for key, effect in row["effects"].items()}
        record = {"lease_id": original["lease_id"], "sha256": ledger.digest(row), "state": row["state"],
                  "unknown_effect_id": original["unknown_effect_id"], "effects": effects}
        proof, _, stamp = installation._file(path + "/state.json", MAX_POLICY, private=True, keep=False)
        bank = {"path": path, "device": info.st_dev, "inode": info.st_ino, "state_file_sha256": proof.sha256}
        require(bank == fixed["original_bank"] and record == original,
                "continuation-ninth-original-bank-bytes-drift")
        after, _, after_stamp = installation._file(path + "/state.json", MAX_POLICY, private=True, keep=False)
        require(after.sha256 == proof.sha256 and after_stamp == stamp
                and store.lease_ids() == (original["lease_id"],) and store.read(original["lease_id"]) == row,
                "continuation-ninth-original-bank-read-drift")
        return {"original_bank": bank, "original_record": record}



def _ninth_storage_census_continuity(config):
    """Bind the later complete volume census to the same continuously mounted filesystem.

    The original unlink journal retained root inodes only. The independent
    post-retirement census accounted for every allocated ext4 inode, including
    reserved and quota inodes. Its only regular files were two authenticated
    single-link journal entries predating the ninth run. No retired data inode
    remained at that point. Its evidence SHA256 is 73b1235911cfcbf1cde9fb92829df68b283ee9f1e6690493f20a03b874dc8bdd.
    """
    from . import cleanup_storage, storage_quota

    policy_sha = config.storage_quota_policy_sha256
    require(policy_sha == "7d5c3d95206f6ee455867b2038488bd442f7b44f86b17ac16b251c963135bccb", "continuation-ninth-census-policy")
    policy_path = config.storage_quota_policy_path
    # The pinned policy checks boot, namespace, mount, loop association and
    # backing file on entry and exit. Replacing or remounting invalidates
    # the census even if the filesystem or an ordinary mount ID is reused.
    with storage_quota._acquire_paths(policy_path, policy_sha, ()):
        policy, _, _ = storage_quota._policy(policy_path, policy_sha)
        mount = installation._open_directory(policy["mount"]["path"])
        try:
            unique_mount = cleanup_storage._unique_mount_id(mount)
        finally:
            os.close(mount)
        device = storage_quota._open_file(policy["loop_device"])
        try:
            # ext4 superblock offset 1024, s_uuid offset 0x68, 16 bytes.
            uuid = os.pread(device, 16, 1024 + 0x68)
        finally:
            os.close(device)
        require(len(uuid) == 16 and ledger.digest([policy_sha, unique_mount, uuid.hex()]) ==
                "ccf207f4408979cf96465e8f6a696c8ffb36f5082dee79b192e7894432bbc001", "continuation-ninth-census-volume-changed")


def _ninth_host_network_absent(config, lease):
    from . import network_fence
    fixed = operating_cells.NINTH_RETIRED_PARTIAL
    ref = fixed["veth_receipt"]
    proof, raw, _ = installation._file(ref["path"], 32768, private=True, keep=True)
    require(proof.sha256 == ref["sha256"], "continuation-ninth-withdrawal-receipt")
    metadata = identity.decode_json(raw)["metadata"]
    name = "lth" + lease[:12]
    index = metadata["host_ifindex"]
    require(lease == fixed["original_record"]["lease_id"] == metadata["lease_id"]
            and metadata["host"] == name and type(index) is int and index > 0,
            "continuation-ninth-withdrawal-receipt")
    policy = network_fence._bound_policy(config.network_fence_policy_path, config.network_fence_policy_sha256, config)
    host = network_fence._host_namespace()
    rows = network_fence._ip(policy, "link", "show")
    require(rows and all(type(row.get("ifname")) is str and type(row.get("ifindex")) is int
                         and row["ifname"] != name and row["ifindex"] != index for row in rows),
            "continuation-ninth-host-link-returned")
    parent = installation._open_directory("/run/netns")
    try:
        require("lit-lease-" + lease not in os.listdir(parent), "continuation-ninth-alias-returned")
    finally:
        os.close(parent)
    require(network_fence._host_namespace() == host, "fence-host-namespace-changed")


_NINTH_NAMESPACE = (4, 4026532529)
_NINTH_NAMESPACE_COOKIE = 25882


@contextmanager
def _historical_namespace_coordinates(successor_bank, successor, *,
                                      original_namespace=_NINTH_NAMESPACE, original_cookie=_NINTH_NAMESPACE_COOKIE):
    """Pin a proven successor generation while scanning for the old one."""
    from . import kernel, network_fence

    if successor is None:
        yield original_namespace
        return
    with ledger.Ledger(successor_bank, clock=time.time) as store:
        matches = []
        for lease_id in store.lease_ids():
            row = store.read(lease_id)
            who = row["identity"]
            require((who["run_id"], who["caller_sha"], who["reusable_sha"])
                    == (successor["run_id"], successor["source_sha"], successor["reusable_sha"]),
                    "continuation-namespace-successor-origin")
            if row["state"] == "closed" or any(e["operation"] == "fence-remove" and e["state"] == "verified"
                                               for e in row["effects"].values()):
                continue
            for effect in row["effects"].values():
                fence = effect.get("fence")
                if fence and (fence["netns_device"], fence["netns_inode"]) == original_namespace:
                    require(effect["operation"] == "fence-create" and effect["target"] == "fence:" + lease_id
                            and effect["state"] == "verified" and fence["boot_id"] == kernel.read_boot_id()
                            and "host_api" in effect
                            and not any(e["operation"] == "fence-remove" for e in row["effects"].values()),
                            "continuation-namespace-successor-fence")
                    matches.append((lease_id, effect))
        require(len(matches) <= 1, "continuation-namespace-successor-unique")
        if not matches:
            yield original_namespace
            return
        lease_id, original = matches[0]
        name = "lit-lease-" + lease_id
        with network_fence._namespace_witness(name) as (fd, info):
            require((info.st_dev, info.st_ino) == original_namespace
                    and (original_cookie is None or network_fence._namespace_cookie(fd, info) != original_cookie),
                    "continuation-namespace-kernel-generation")
            yield None
            # Keep the FD open so those coordinates cannot be recycled during
            # either census. The verified creator binds a new live namespace.
            with network_fence._namespace_witness(name) as (_, after):
                require((after.st_dev, after.st_ino) == original_namespace,
                        "continuation-namespace-successor-alias")
            row = store.read(lease_id)
            require(original in row["effects"].values() and row["state"] != "closed"
                    and not any(e["operation"] == "fence-remove" for e in row["effects"].values()),
                    "continuation-namespace-successor-changed")


def _ninth_original_resources_absent(old, configuration, successor_bank, successor=None):
    """Fresh original-scope product/process absence, without adopting its lease."""
    from types import SimpleNamespace
    from . import cleanup_storage, incus_admin, incus_mutation, network_fence
    fixed = operating_cells.NINTH_RETIRED_PARTIAL
    origin = read_configuration_origin(configuration)
    registry = policy_registry.load_registry(configuration.registry_path, configuration.registry_sha256)
    selected = registry.select(origin["selector"])
    require(selected.ledger_path == old.value["ledger_path"] == fixed["original_bank"]["path"],
            "continuation-ninth-original-resource-bank")
    config, _, _ = preparation._config(configuration.preparation_config_path,
                                       configuration.preparation_config_sha256)
    _ninth_storage_census_continuity(config)
    with ledger.Ledger(selected.ledger_path, clock=time.time) as store:
        lease = fixed["original_record"]["lease_id"]
        row = store.read(lease)
        require(store.lease_ids() == (lease,) and ledger.digest(row) == fixed["original_record"]["sha256"],
                "continuation-ninth-original-resource-record")
        cell, _, _ = cell_contract._sealed(selected.cell_config_path, selected.cell_sha256)
        environment = cell_contract._environment(cell, selected.identity, row["identity"])
        data = cell_contract._descriptor(cell["engine"], environment, selected.identity,
                                         lease, row["expires_at"], row["created_at"])
        require(ledger.digest(data) == "ba016eb00a5855d95a04e39937384932a2e68749a01e7680c60eaf66bfbd4737",
                "continuation-ninth-original-descriptor")
        descriptor = cell["engine"]["paths"]["descriptor"] + "/" + lease + ".json"
        paths = (data["engine"]["storage_root"], data["engine"]["runroot"],
                 data["output_path"], data["context_path"], descriptor)
        cleanup_storage._absent(paths)
        _ninth_host_network_absent(config, lease)
        with _historical_namespace_coordinates(successor_bank, successor) as coordinates:
            roots, opened, identities = [], [], set()
            try:
                for index, path in enumerate(paths):
                    leaf = "private-tree-" + str(index) + "-receipt.json" if index < 4 else "descriptor-unlink-receipt.json"
                    name = fixed["native_journal"]["path"] + "/" + leaf
                    proof, raw, _ = installation._file(name, 32768, private=True, keep=True)
                    require(proof.sha256 == fixed["native_journal"]["members"][leaf],
                            "continuation-ninth-original-storage-receipt")
                    receipt = identity.decode_json(raw)
                    metadata = receipt["metadata"]
                    require(metadata.get("path", path) == path, "continuation-ninth-original-storage-path")
                    device, inode = metadata["device"], metadata["inode"]
                    require(type(device) is int and device == 1792 and type(inode) is int and inode > 0,
                            "continuation-ninth-original-storage-identity")
                    identities.add((device, inode))
                    fd = installation._open_directory(str(Path(path).parent))
                    opened.append(fd)
                    require(os.fstat(fd).st_dev == device, "continuation-ninth-original-storage-parent")
                    roots.append((path, device, cleanup_storage.storage_quota._mount_id(fd)))
                end = time.monotonic() + 60
                rows = cleanup_storage._consumer_mount_rows(cleanup_storage._consumer_read(
                    Path("/proc/self/mountinfo"), 4 * 1024**2, end), end)
                targets = cleanup_storage._consumer_mount_targets(rows, roots)
                for _ in range(2):
                    cleanup_storage._no_consumers(data, descriptor, lease, opened, end, identities, targets,
                                                  forbidden_namespace=coordinates)
            finally:
                for fd in reversed(opened):
                    os.close(fd)
            # Historical coordinates are only a negative search target, never a
            # live FD witness or a global refcount/queued-rights attestation.
            historical = SimpleNamespace(st_dev=coordinates[0], st_ino=coordinates[1]) if coordinates else None
            network_fence._namespace_refs_drained(-1, historical, _NINTH_NAMESPACE_COOKIE)
            network_fence._namespace_refs_drained(-1, historical, _NINTH_NAMESPACE_COOKIE)
        target = cell_contract._incus(cell["incus"], environment, lease, selected.cell_sha256)
        owner = incus_mutation.Ownership(**target["ownership"])
        project = incus_mutation.ProjectSpec(target["project"], target["network"], target["pool"],
                    incus_mutation.ProjectLimits(**target["project_limits"]), owner)
        bridge = incus_mutation.BridgeSpec(target["network"], target["ipv4_address"], target["dns_domain"], owner)
        client = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path,
                    target["project"], target["network"], "default", target["pool"], ()))
        mutator = incus_mutation.RootIncusMutator(client, project, bridge)
        for _ in range(2):
            require(all(mutator.readback(kind)["state"] == "absent_observed"
                        for kind in ("project", "bridge", "profile")), "continuation-ninth-original-resource-returned")
            certificates, _ = incus_mutation._certificate_inventory(client)
            require(not any(item["name"] == "lit-lease-" + lease or target["project"] in item["projects"]
                            or item["fingerprint"] == "b5463e5f4508e89e8e58c11c5b198360aa75501829605549161e9d91ca2c7626"
                            for item in certificates), "continuation-ninth-original-certificate-returned")
        cleanup_storage._absent(paths)
        _ninth_host_network_absent(config, lease)
        require(store.read(lease) == row, "continuation-ninth-original-resource-record-drift")
    _ninth_storage_census_continuity(config)



def _ninth_retired_partial_projection(successor_ledger_path, original_bootstrap, previous_qualification, *,
                                       revalidating=False, defer_catalogues=False, successor=None):
    """Compose all eight histories and the separate ninth retirement, read-only."""
    require(type(revalidating) is bool and type(defer_catalogues) is bool
            and (not defer_catalogues or revalidating), "continuation-ninth-catalogue-composition")
    fixed = operating_cells.NINTH_RETIRED_PARTIAL
    operating_cells._validate_eighth_prelease_qualification(previous_qualification)
    require(ledger.digest(previous_qualification) == operating_cells.NINTH_PREVIOUS_QUALIFICATION,
            "continuation-ninth-exact-previous-qualification")
    require(ledger.canonical(original_bootstrap) == ledger.canonical(fixed["original_bootstrap"]),
            "continuation-ninth-immutable-original-bootstrap-reference")
    old = load_bootstrap(original_bootstrap["path"], original_bootstrap["sha256"])
    require(old.file_stamp[:2] == (original_bootstrap["device"], original_bootstrap["inode"]),
            "continuation-ninth-immutable-original-bootstrap-identity")
    qualified = _continuation_receipt(old.value)
    require(qualified is not None and qualified[0]["schema"] == 8 and qualified[1] == previous_qualification
            and qualified[0]["successor"]["source_sha"] == operating_cells.NINTH_MAIN
            and qualified[0]["successor"]["run_id"] == operating_cells.NINTH_RUN
            and qualified[0]["successor"]["reusable_sha"] == operating_cells.NINTH_REUSABLE,
            "continuation-ninth-original-bootstrap")
    original = _ninth_original_bank(old, successor_ledger_path)
    require(_eighth_failed_prefix_projection(successor_ledger_path,
                previous_qualification["failed_prefix"]["original_bootstrap"],
                previous_qualification["previous_qualification"], revalidating=True, defer_catalogues=True)
            == previous_qualification["failed_prefix"], "continuation-ninth-preserved-eighth-prefix")
    entries, configuration, _ = _ninth_original_entries(old, revalidating=revalidating)
    journals = _ninth_preserved_journals()
    _ninth_original_resources_absent(old, configuration, successor_ledger_path, successor)
    catalogues = {}
    old_catalogues = previous_qualification["failed_prefix"]["catalogues"]
    for kind, parent, entry in (("native_intake_catalogue", run_intake.ROOT, entries["intake"]),
                                ("native_run_configuration_catalogue", ROOT, entries["configuration"])):
        require(entry["name"] not in old_catalogues[kind], "continuation-ninth-already-retired-entry")
        if defer_catalogues:
            # Only a composed origin check may defer this pass. Its following
            # complete outer catalogue reader authenticates every historical
            # digest and classifies all additions as the exact current caller.
            catalogues[kind] = {**old_catalogues[kind], entry["name"]: entry["inventory_sha256"]}
            continue
        root = installation._open_directory(parent)
        try:
            names = run_intake._entries(root)
            historical = set(old_catalogues[kind]) | {entry["name"]}
            require(len(names) <= 256 and all(re.fullmatch("[0-9a-f]{64}", name) for name in names)
                    and (historical <= names if revalidating else historical == names),
                    "continuation-ninth-extra-catalogue-entry")
            rows = {name: _fifth_retired_entry(Path(parent) / name) for name in historical}
            require(all(rows[name] == sha for name, sha in old_catalogues[kind].items())
                    and rows[entry["name"]] == entry["inventory_sha256"]
                    and run_intake._entries(root) == names, "continuation-ninth-catalogue-drift")
            catalogues[kind] = rows
        finally:
            os.close(root)
    _ninth_original_resources_absent(old, configuration, successor_ledger_path, successor)
    require(_ninth_preserved_journals() == journals
            and _ninth_original_bank(old, successor_ledger_path) == original
            and load_bootstrap(old.path, old.sha256) == old, "continuation-ninth-original-read-drift")
    result = {"schema": 1, "kind": "original-ninth-partial-separately-retired-unknown-preserved",
              "original_bootstrap": original_bootstrap, **original, **entries, **journals,
              "retain_until": fixed["retain_until"], "catalogues": catalogues}
    operating_cells._validate_ninth_retirement(result)
    return result


def collect_ninth_retired_partial_history(successor_ledger_path, original_bootstrap, previous_qualification):
    """Strict whole-history collection twice; no reset, retry or new resources."""
    _root(); engine._path(successor_ledger_path)
    bank = operating_cells.NINTH_RETIRED_PARTIAL["original_bank"]
    with ledger._observe_historical_bank(bank["path"], bank["device"], bank["inode"]):
        before = _ninth_retired_partial_projection(successor_ledger_path, original_bootstrap, previous_qualification)
        require(_ninth_retired_partial_projection(successor_ledger_path, original_bootstrap, previous_qualification) == before,
                "continuation-ninth-retirement-collection-drift")
        return before


def _continuation_nineteenth_native(get):
    return _terminal_family(get, operating_cells.NINETEENTH_RUN, operating_cells.NINETEENTH_CHECKS,
                            operating_cells.nineteenth_native_projection)


def _continuation_twentieth_native(get):
    return _terminal_family(get, operating_cells.TWENTIETH_RUN, operating_cells.TWENTIETH_CHECKS,
                            operating_cells.twentieth_native_projection)


def _continuation_twenty_first_native(get):
    return _terminal_family(get, operating_cells.TWENTY_FIRST_RUN, operating_cells.TWENTY_FIRST_CHECKS,
                            operating_cells.twenty_first_native_projection)


def _continuation_twenty_second_native(get):
    return _terminal_family(get, operating_cells.TWENTY_SECOND_RUN, operating_cells.TWENTY_SECOND_CHECKS,
                            operating_cells.twenty_second_native_projection)


def _continuation_twenty_third_native(get):
    return _terminal_family(get, operating_cells.TWENTY_THIRD_RUN, operating_cells.TWENTY_THIRD_CHECKS,
                            operating_cells.twenty_third_native_projection)


def _continuation_twenty_fourth_native(get):
    return _terminal_family(get, operating_cells.TWENTY_FOURTH_RUN, operating_cells.TWENTY_FOURTH_CHECKS,
                            operating_cells.twenty_fourth_native_projection)


def _continuation_twenty_fifth_native(get):
    return _terminal_family(get, operating_cells.TWENTY_FIFTH_RUN, operating_cells.TWENTY_FIFTH_CHECKS,
                            operating_cells.twenty_fifth_native_projection)


def _continuation_twenty_sixth_native(get):
    return _terminal_family(get, operating_cells.TWENTY_SIXTH_RUN, operating_cells.TWENTY_SIXTH_CHECKS,
                            operating_cells.twenty_sixth_native_projection)



def _continuation_twenty_seventh_native(get):
    return _terminal_family(get, operating_cells.TWENTY_SEVENTH_RUN, operating_cells.TWENTY_SEVENTH_CHECKS,
                            operating_cells.twenty_seventh_native_projection)


def _continuation_twenty_eighth_native(get):
    return _terminal_family(get, operating_cells.TWENTY_EIGHTH_RUN, operating_cells.TWENTY_EIGHTH_CHECKS,
                            operating_cells.twenty_eighth_native_projection)


def _continuation_twenty_ninth_native(get):
    return _terminal_family(get, operating_cells.TWENTY_NINTH_RUN, operating_cells.TWENTY_NINTH_CHECKS,
                            operating_cells.twenty_ninth_native_projection)


def _continuation_thirtieth_native(get):
    return _terminal_family(get, operating_cells.THIRTIETH_RUN, operating_cells.THIRTIETH_CHECKS,
                            operating_cells.thirtieth_native_projection)


def _continuation_thirty_first_native(get):
    return _terminal_family(get, operating_cells.THIRTY_FIRST_RUN, operating_cells.THIRTY_FIRST_CHECKS,
                            operating_cells.thirty_first_native_projection)


def _continuation_thirty_second_native(get):
    return _terminal_family(get, operating_cells.THIRTY_SECOND_RUN, operating_cells.THIRTY_SECOND_CHECKS,
                            operating_cells.thirty_second_native_projection)


def _continuation_thirty_third_native(get):
    return _terminal_family(get, operating_cells.THIRTY_THIRD_RUN, operating_cells.THIRTY_THIRD_CHECKS,
                            operating_cells.thirty_third_native_projection)


def _continuation_thirty_fourth_native(get):
    return _terminal_family(get, operating_cells.THIRTY_FOURTH_RUN, operating_cells.THIRTY_FOURTH_CHECKS,
                            operating_cells.thirty_fourth_native_projection)


def _continuation_thirty_fifth_native(get):
    return _terminal_family(get, operating_cells.THIRTY_FIFTH_RUN, operating_cells.THIRTY_FIFTH_CHECKS,
                            operating_cells.thirty_fifth_native_projection)


def _continuation_thirty_sixth_native(get):
    return _terminal_family(get, operating_cells.THIRTY_SIXTH_RUN, operating_cells.THIRTY_SIXTH_CHECKS,
                            operating_cells.thirty_sixth_native_projection)


def _continuation_thirty_seventh_native(get):
    return _terminal_family(get, operating_cells.THIRTY_SEVENTH_RUN, operating_cells.THIRTY_SEVENTH_CHECKS,
                            operating_cells.thirty_seventh_native_projection)


def _continuation_thirty_eighth_native(get):
    return _terminal_family(get, operating_cells.THIRTY_EIGHTH_RUN, operating_cells.THIRTY_EIGHTH_CHECKS,
                            operating_cells.thirty_eighth_native_projection)


def _continuation_thirty_ninth_native(get):
    return _terminal_family(get, operating_cells.THIRTY_NINTH_RUN, operating_cells.THIRTY_NINTH_CHECKS,
                            operating_cells.thirty_ninth_native_projection)


def _continuation_fortieth_native(get):
    return _terminal_family(get, operating_cells.FORTIETH_RUN, operating_cells.FORTIETH_CHECKS,
                            operating_cells.fortieth_native_projection)


def _continuation_forty_first_native(get):
    return _terminal_family(get, operating_cells.FORTY_FIRST_RUN, operating_cells.FORTY_FIRST_CHECKS,
                            operating_cells.forty_first_native_projection)


def _continuation_forty_second_native(get):
    return _terminal_family(get, operating_cells.FORTY_SECOND_RUN, operating_cells.FORTY_SECOND_CHECKS,
                            operating_cells.forty_second_native_projection)


def _continuation_forty_third_native(get):
    return _terminal_family(get, operating_cells.FORTY_THIRD_RUN, operating_cells.FORTY_THIRD_CHECKS,
                            operating_cells.forty_third_native_projection)


def _continuation_forty_fourth_native(get):
    return _terminal_family(get, operating_cells.FORTY_FOURTH_RUN, operating_cells.FORTY_FOURTH_CHECKS,
                            operating_cells.forty_fourth_native_projection)


def _continuation_forty_fifth_native(get):
    return _terminal_family(get, operating_cells.FORTY_FIFTH_RUN, operating_cells.FORTY_FIFTH_CHECKS,
                            operating_cells.forty_fifth_native_projection)


def _continuation_forty_sixth_native(get):
    return _terminal_family(get, operating_cells.FORTY_SIXTH_RUN, operating_cells.FORTY_SIXTH_CHECKS,
                            operating_cells.forty_sixth_native_projection)


def _continuation_forty_seventh_native(get):
    return _terminal_family(get, operating_cells.FORTY_SEVENTH_RUN,
                            operating_cells.FORTY_SEVENTH_CHECKS,
                            operating_cells.forty_seventh_native_projection)


def _continuation_forty_eighth_native(get):
    return _terminal_family(get, operating_cells.FORTY_EIGHTH_RUN,
                            operating_cells.FORTY_EIGHTH_CHECKS,
                            operating_cells.forty_eighth_native_projection)


def _continuation_forty_ninth_native(get):
    return _terminal_family(get, operating_cells.FORTY_NINTH_RUN,
                            operating_cells.FORTY_NINTH_CHECKS,
                            operating_cells.forty_ninth_native_projection)


def _continuation_fiftieth_native(get):
    return _terminal_family(get, operating_cells.FIFTIETH_RUN,
                            operating_cells.FIFTIETH_CHECKS,
                            operating_cells.fiftieth_native_projection)


def _continuation_fifty_first_native(get):
    return _terminal_family(get, operating_cells.FIFTY_FIRST_RUN,
                            operating_cells.FIFTY_FIRST_CHECKS,
                            operating_cells.fifty_first_native_projection)


def _continuation_fifty_second_native(get):
    return _terminal_family(get, operating_cells.FIFTY_SECOND_RUN,
                            operating_cells.FIFTY_SECOND_CHECKS,
                            operating_cells.fifty_second_native_projection)


def _continuation_fifty_third_native(get):
    return _terminal_family(get, operating_cells.FIFTY_THIRD_RUN,
                            operating_cells.FIFTY_THIRD_CHECKS,
                            operating_cells.fifty_third_native_projection)


def _continuation_fifty_fourth_native(get):
    return _terminal_family(get, operating_cells.FIFTY_FOURTH_RUN,
                            operating_cells.FIFTY_FOURTH_CHECKS,
                            operating_cells.fifty_fourth_native_projection)


def _continuation_fifty_fifth_native(get):
    return _terminal_family(get, operating_cells.FIFTY_FIFTH_RUN,
                            operating_cells.FIFTY_FIFTH_CHECKS,
                            operating_cells.fifty_fifth_native_projection)


def _continuation_fifty_sixth_native(get):
    return _terminal_family(get, operating_cells.FIFTY_SIXTH_RUN,
                            operating_cells.FIFTY_SIXTH_CHECKS,
                            operating_cells.fifty_sixth_native_projection)


def _continuation_fifty_seventh_native(get):
    return _terminal_family(get, operating_cells.FIFTY_SEVENTH_RUN,
                            operating_cells.FIFTY_SEVENTH_CHECKS,
                            operating_cells.fifty_seventh_native_projection)


def _continuation_c60_prelease_native(get):
    return _terminal_family(get, operating_cells.C60_PRELEASE_RUN, operating_cells.C60_PRELEASE_CHECKS,
                            operating_cells.c60_prelease_native_projection)


def _continuation_c60_before_intake_native(get):
    return _terminal_family(get, operating_cells.C60_PRE_INTAKE_RUN, operating_cells.C60_PRE_INTAKE_CHECKS,
                            operating_cells.c60_before_intake_native_projection)


def _continuation_c60_closed_native(get):
    return _terminal_family(get, operating_cells.C60_CLOSED_RUN, operating_cells.C60_CLOSED_CHECKS,
                            operating_cells.c60_closed_native_projection)


def _continuation_c60_renewed_native(get):
    return _terminal_family(get, operating_cells.C60_RENEWED_RUN, operating_cells.C60_RENEWED_CHECKS,
                            operating_cells.c60_renewed_native_projection)


def _continuation_c60_tiny_failure_native(get):
    graph = _terminal_family(get, operating_cells.C60_TINY_FAILURE_RUN, operating_cells.C60_TINY_FAILURE_CHECKS,
                             operating_cells.c60_tiny_failure_native_projection)
    return ledger.digest(graph)


def _continuation_c60_unsealed_native(get):
    return _terminal_family(get, operating_cells.C60_UNSEALED_RUN, operating_cells.C60_UNSEALED_CHECKS,
                            operating_cells.c60_unsealed_native_projection)


def _continuation_c60_heartbeat_native(get):
    return _terminal_family(get, operating_cells.C60_HEARTBEAT_RUN, operating_cells.C60_HEARTBEAT_CHECKS,
                            operating_cells.c60_heartbeat_native_projection)


def _continuation_c60_successful_heavy_native(get):
    return _terminal_family(get, operating_cells.C60_HEAVY_SUCCESS_RUN, operating_cells.C60_HEAVY_SUCCESS_CHECKS,
                            operating_cells.c60_successful_heavy_native_projection)


def _continuation_c60_closed_acceptance_native(get):
    return _terminal_family(get, operating_cells.C60_ACCEPTANCE_CLOSED_RUN,
                            operating_cells.C60_ACCEPTANCE_CLOSED_CHECKS,
                            operating_cells.c60_closed_acceptance_native_projection)


def _continuation_c60_acceptance_renewal_native(get):
    return _terminal_family(get, operating_cells.C60_ACCEPTANCE_RENEWAL_RUN,
                            operating_cells.C60_ACCEPTANCE_RENEWAL_CHECKS,
                            operating_cells.c60_acceptance_renewal_native_projection)


def _continuation_c60_acceptance_pre_engine_native(get):
    return _terminal_family(get, operating_cells.C60_ACCEPTANCE_PRE_ENGINE_RUN,
                            operating_cells.C60_ACCEPTANCE_PRE_ENGINE_CHECKS,
                            operating_cells.c60_acceptance_pre_engine_native_projection)


def _continuation_c60_acceptance_upload_native(get):
    return _terminal_family(get, operating_cells.C60_ACCEPTANCE_UPLOAD_RUN,
                            operating_cells.C60_ACCEPTANCE_UPLOAD_CHECKS,
                            operating_cells.c60_acceptance_upload_native_projection)


def _continuation_c60_acceptance_capture_native(get):
    return _terminal_family(get, operating_cells.C60_ACCEPTANCE_CAPTURE_RUN,
                            operating_cells.C60_ACCEPTANCE_CAPTURE_CHECKS,
                            operating_cells.c60_acceptance_capture_native_projection)


def _continuation_c60_acceptance_unsealed_native(get):
    return _terminal_family(get, operating_cells.C60_ACCEPTANCE_UNSEALED_RUN,
                            operating_cells.C60_ACCEPTANCE_UNSEALED_CHECKS,
                            operating_cells.c60_acceptance_unsealed_native_projection)


def _continuation_c60_acceptance_sealed_native(get):
    return _terminal_family(get, operating_cells.C60_ACCEPTANCE_SEALED_RUN,
                            operating_cells.C60_ACCEPTANCE_SEALED_CHECKS,
                            operating_cells.c60_acceptance_sealed_native_projection)

def _continuation_c60_acceptance_final_observer_native(get):
    return _terminal_family(get, operating_cells.C60_ACCEPTANCE_FINAL_OBSERVER_RUN,
                            operating_cells.C60_ACCEPTANCE_FINAL_OBSERVER_CHECKS,
                            operating_cells.c60_acceptance_final_observer_native_projection)


def _continuation_c60_successful_acceptance_native(get):
    return _terminal_family(get, operating_cells.C60_ACCEPTANCE_SUCCESS_RUN,
                            operating_cells.C60_ACCEPTANCE_SUCCESS_CHECKS,
                            operating_cells.c60_successful_acceptance_native_projection)


def _continuation_c60_operating_skipped_native(get):
    return _terminal_family(get, operating_cells.C60_OPERATING_SKIPPED_RUN,
                            operating_cells.C60_OPERATING_SKIPPED_CHECKS,
                            operating_cells.c60_operating_skipped_native_projection)


def _continuation_c60_operating_prelease_native(get):
    return _terminal_family(get, operating_cells.C60_OPERATING_PRELEASE_RUN,
                            operating_cells.C60_OPERATING_PRELEASE_CHECKS,
                            operating_cells.c60_operating_prelease_native_projection)


def _continuation_c60_operating_unsealed_native(get):
    return _terminal_family(get, operating_cells.C60_OPERATING_UNSEALED_RUN,
                            operating_cells.C60_OPERATING_UNSEALED_CHECKS,
                            operating_cells.c60_operating_unsealed_native_projection)


def _continuation_c60_operating_closed_native(get):
    return _terminal_family(get, operating_cells.C60_OPERATING_CLOSED_RUN,
                            operating_cells.C60_OPERATING_CLOSED_CHECKS,
                            operating_cells.c60_operating_closed_native_projection)


def _continuation_c60_operating_preseal_native(get):
    return _terminal_family(get, operating_cells.C60_OPERATING_PRESEAL_RUN,
                            operating_cells.C60_OPERATING_PRESEAL_CHECKS,
                            operating_cells.c60_operating_preseal_native_projection)


def _continuation_c60_operating_observer_native(get):
    return _terminal_family(get, operating_cells.C60_OPERATING_OBSERVER_RUN,
                            operating_cells.C60_OPERATING_OBSERVER_CHECKS,
                            operating_cells.c60_operating_observer_native_projection)


def _continuation_c60_operating_stop_native(get):
    return _terminal_family(get, operating_cells.C60_OPERATING_STOP_RUN,
                            operating_cells.C60_OPERATING_STOP_CHECKS,
                            operating_cells.c60_operating_stop_native_projection)


def _continuation_c60_broker_timeout_native(get):
    return _terminal_family(get, operating_cells.C60_BROKER_TIMEOUT_RUN,
                            operating_cells.C60_BROKER_TIMEOUT_CHECKS,
                            operating_cells.c60_broker_timeout_native_projection)


def _continuation_c60_broker_and_expiry_native(get):
    return _terminal_family(get, operating_cells.C60_BROKER_AND_EXPIRY_RUN,
                            operating_cells.C60_BROKER_AND_EXPIRY_CHECKS,
                            operating_cells.c60_broker_and_expiry_native_projection)


def _continuation_c60_operating_result_native(get):
    return _terminal_family(get, operating_cells.C60_OPERATING_RESULT_RUN,
                            operating_cells.C60_OPERATING_RESULT_CHECKS,
                            operating_cells.c60_operating_result_native_projection)
