"""Separately enrolled Runner01 gateway; the existing C44 anchor does not use it."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import os
from pathlib import Path
import secrets
import time

from . import (admission, cell_contract, cleanup_storage, engine_executor, engine_policy, finalization,
               generation_acquisition, identity,
               installation, ledger, network_fence, operating_custody,
               policy_registry, root_session, runner01_admission as fixed, runtime_rpc, signed_context,
               startup_retirement)
from .identity import require


@dataclass(frozen=True)
class EnrolledGateway:
    path: str
    sha256: str
    stamp: tuple
    value: dict
    enrollment: fixed.Enrollment
    native_reader: fixed.NativeReaderConfig
    prior: fixed.ClosedGeneration


def _reference(value):
    engine_policy._keys(value, {"path", "sha256"})
    return engine_policy._path(value["path"]), engine_policy._hash(value["sha256"])


def _read(value, *, maximum=8 * 1024 * 1024):
    path, digest = _reference(value)
    proof, raw, _ = installation._file(path, maximum, private=True, keep=True)
    require(proof.sha256 == digest, "g06-fixed-reference-drift")
    return raw


def _json(value, *, maximum=16384):
    raw = _read(value, maximum=maximum)
    parsed = identity.decode_json(raw)
    require(type(parsed) is dict and ledger.canonical(parsed) == raw, "g06-fixed-private-proof")
    return parsed


def load(path, sha256):
    require(os.geteuid() == 0, "g06-fixed-gateway-root")
    proof, raw, stamp = installation._file(engine_policy._path(path), 16384, private=True, keep=True)
    require(proof.sha256 == engine_policy._hash(sha256), "g06-fixed-gateway-drift")
    value = identity.decode_json(raw)
    engine_policy._keys(value, {"schema", "enrollment", "native_reader", "runtime", "prior", "prior_payload",
        "prior_signature", "installed_package", "closure_key_path", "closure_state_dir", "management_run_id",
        "acquired_candidate"})
    require(type(value["schema"]) is int and value["schema"] == 1 and ledger.canonical(value) == raw,
            "g06-fixed-gateway-schema")
    enrollment = dict(value["enrollment"])
    key = fixed._sha(enrollment.pop("closure_public_key_hex"), fixed.HEX64, "g06-fixed-closure-key")
    enrollment = fixed.Enrollment(**enrollment, closure_public_key=bytes.fromhex(key))
    fixed._validate_enrollment(enrollment)
    native_reader = fixed.NativeReaderConfig(**value["native_reader"])
    engine_policy._path(native_reader.credential_path)
    engine_policy._hash(native_reader.credential_sha256)
    engine_policy._path(value["closure_key_path"])
    engine_policy._path(value["closure_state_dir"])
    for name in ("runtime", "prior_payload", "prior_signature", "installed_package", "acquired_candidate"):
        _reference(value[name])
    prior = fixed.ClosedGeneration(**value["prior"])
    fixed.verify_closure(_read(value["prior_payload"]), _read(value["prior_signature"], maximum=64), enrollment, prior)
    fixed._id(value["management_run_id"], "g06-fixed-management-run")
    for item in (enrollment.management_source_sha, enrollment.gateway_sha):
        require(item != "0" * 40, "g06-fixed-missing-enrollment")
    for item in (enrollment.package_sha256, enrollment.management_workflow_sha256,
                 enrollment.dispatcher_workflow_sha256, enrollment.gateway_workflow_sha256, key):
        require(item != "0" * 64, "g06-fixed-missing-enrollment")
    return EnrolledGateway(path, sha256, stamp, value, enrollment, native_reader, prior)


def _selectors():
    return (policy_registry.profile_selector("heavy", "keycloak-heavy", "ubuntu-24.04"),
            policy_registry.profile_selector("application_acceptance", "keycloak-application-acceptance", "ubuntu-24.04"),
            *("operating-" + case for case in fixed.SUITE[2:]))


def stage_candidate(verified, request, *, artifact_fd, source_fd, controller_fd):
    """Build the private candidate readback from exact native ZIP and source bytes."""
    from . import run_intake

    require(os.geteuid() == 0 and type(verified) is fixed.VerifiedAdmission
            and type(request) is generation_acquisition.AcquisitionRequest
            and request.artifact == verified.candidate_artifact
            and request.source.commit_sha == verified.source_sha
            and request.controller.commit_sha == verified.gateway_sha, "g06-fixed-candidate-acquisition")
    fds = dict(artifact_fd=artifact_fd, source_fd=source_fd, controller_fd=controller_fd)
    acquired = generation_acquisition.acquire(request, **fds)
    snapshot = run_intake._validate_archives(acquired, **fds, fixed_admission=verified)
    return snapshot, {"schema": 1, "candidate_artifact": asdict(verified.candidate_artifact),
                      "candidate_sha256": snapshot.candidate_sha256,
                      "controller_sha256": acquired.controller.archive_sha256}


class Gateway:
    def __init__(self, path, sha256, check_anchor):
        self._enrolled = load(path, sha256)
        self._check_anchor = check_anchor
        self._runtime = runtime_rpc.RuntimeRPC(*_reference(self._enrolled.value["runtime"]), fixed_gateway=self,
                                               g06_no_wait_scope_sha256=no_wait_scope(self._enrolled))
        require(set(self._runtime._registry.policies) == set(_selectors()), "g06-fixed-suite-cells")
        for selector, (job, _) in zip(_selectors(), fixed.BUSINESS_JOBS):
            selected = self._runtime._registry.select(selector)
            require(type(selected.identity) is identity.FixedRunner01Policy
                    and selected.identity.required_native_job_name == fixed.NATIVE_JOB_PREFIX + job
                    and selected.identity.workflow_id == self._enrolled.enrollment.dispatcher_workflow_id
                    and selected.identity.reusable_sha == self._enrolled.enrollment.gateway_sha,
                    "g06-fixed-runtime-job-pin")
        first = self._runtime._registry.select(_selectors()[0])
        require(all(p.ledger_path == first.ledger_path and p.collector == first.collector
                    and p.identity.fixed_runner01_run_id == first.identity.fixed_runner01_run_id
                    and p.identity.caller_sha == first.identity.caller_sha
                    for p in self._runtime._registry.policies.values()), "g06-fixed-single-run-bank")

    def _check(self):
        from . import operating_watchdog

        self._check_anchor()
        require(load(self._enrolled.path, self._enrolled.sha256) == self._enrolled, "g06-fixed-gateway-drift")
        watch = operating_watchdog._anchor()[0]
        require(watch.get("schema") == 2 and (watch.get("fixed_gateway_path"), watch.get("fixed_gateway_sha256"))
                == (self._enrolled.path, self._enrolled.sha256), "g06-fixed-watchdog-anchor")

    def _claim(self, item):
        value = self._consume_readback(item.generation)
        require(value["admission"] == asdict(item), "g06-fixed-claimed-admission-drift")
        return value

    def _consume_readback(self, generation):
        path = Path(self._enrolled.value["closure_state_dir"]) / f"generation-{generation}.json"
        _, raw, _ = installation._file(str(path), 16384, private=True, keep=True)
        value = identity.decode_json(raw)
        engine_policy._keys(value, {"schema", "generation", "receipt_sha256", "management_run_id", "run_id", "job_id",
                                   "admission"})
        require(type(value["schema"]) is int and value["schema"] == 1 and ledger.canonical(value) == raw
                and type(value["generation"]) is int and value["generation"] == generation
                and value["management_run_id"] == self._enrolled.value["management_run_id"],
                "g06-fixed-active-admission")
        fixed._id(value["job_id"], "g06-fixed-opener")
        return value

    def preflight(self, registry, selector):
        self._check()
        enrolled = self._enrolled
        config = enrolled.value
        selected = registry.select(selector)
        package = _json(config["installed_package"])
        require(package == {"schema": 1, "package_sha256": enrolled.enrollment.package_sha256},
                "g06-fixed-package-readback")
        try:
            spent = self._consume_readback(enrolled.prior.generation + 1)
        except FileNotFoundError:
            require(selector == _selectors()[0], "g06-fixed-opener-not-admitted")
            verified = fixed.verify_live(
                enrollment=enrolled.enrollment, native_reader=enrolled.native_reader, prior=enrolled.prior,
                closure_payload=_read(config["prior_payload"]), closure_signature=_read(config["prior_signature"], maximum=64),
                management_run_id=config["management_run_id"], dispatcher_run_id=selected.identity.fixed_runner01_run_id,
                installed_package_sha256=package["package_sha256"],
            )
        else:
            saved = dict(spent["admission"])
            artifact = generation_acquisition.FixedCandidateArtifactRequest(**saved.pop("candidate_artifact"))
            verified = fixed.VerifiedAdmission(**saved, candidate_artifact=artifact)
            require(verified.generation == enrolled.prior.generation + 1
                    and verified.receipt_sha256 == spent["receipt_sha256"]
                    and verified.management_run_id == config["management_run_id"]
                    and verified.dispatcher_run_id == spent["run_id"]
                    and verified.package_sha256 == package["package_sha256"], "g06-fixed-claimed-admission-drift")
        staged = _json(config["acquired_candidate"])
        artifact = asdict(verified.candidate_artifact)
        engine_policy._keys(staged, {"schema", "candidate_artifact", "candidate_sha256", "controller_sha256"})
        require(type(staged["schema"]) is int and staged["schema"] == 1 and staged["candidate_artifact"] == artifact,
                "g06-fixed-staged-artifact")
        cell, _, _ = cell_contract._sealed(selected.cell_config_path, selected.cell_sha256)
        require(cell["candidate"] == {"repository": fixed.SUPPLEMENTARY, "source_sha": verified.source_sha,
                    "artifact": verified.candidate_artifact.name, "archive_sha256": staged["candidate_sha256"]}
                and cell["controller"]["source_sha"] == verified.gateway_sha
                and cell["controller"]["archive_sha256"] == staged["controller_sha256"],
                "g06-fixed-staged-cell")
        rooted = fixed.identity_policy(verified, runner_name=selected.identity.runner_name,
                                      service_uid=selected.identity.service_uid,
                                      native_job_name=selected.identity.required_native_job_name)
        require(rooted == selected.identity, "g06-fixed-staged-identity")
        self._check()
        return verified

    def admit(self, verified, selected, who, store, session):
        """Authoritative one-use guard immediately before the existing lease path."""
        self._check()
        root_session._require_session(session)
        require(type(store) is ledger.Ledger and str(store.path) == selected.ledger_path, "g06-fixed-ledger")
        fixed.require_current_job(verified, who, selected.identity)
        # This one-generation bank contains only the enrolled suite. A held
        # cell never becomes eligible through a later test or callback.
        records = [store.read(lease) for lease in store.lease_ids()]
        require(all(record["state"] == "closed" and record["identity"]["run_id"] == who.run_id for record in records),
                "g06-fixed-active-resources")
        for policy in self._runtime._registry.policies.values():
            custody = store.read_policy(policy.custody_policy_sha256)
            require(custody["retention_seconds"] == 0
                    and custody.get(ledger.G06_NO_WAIT_MARKER) == no_wait_scope(self._enrolled),
                    "g06-fixed-immediate-custody")
        opener = self._runtime._registry.select(_selectors()[0])
        if selected == opener:
            require(not records, "g06-fixed-opener-bank-not-empty")
            fixed.consume(verified, claims_identity=who, policy=selected.identity, state_dir=self._enrolled.value["closure_state_dir"])
        else:
            claim = self._claim(verified)
            require(any(record["identity"]["job_id"] == claim["job_id"] for record in records)
                    and all(record["cell_sha256"] != selected.cell_sha256 for record in records),
                    "g06-fixed-case-already-started")
        root_session._require_session(session)

    @contextmanager
    def open(self, connected, locator):
        """Root-owned closure callback, only constructed by the explicit anchor."""
        require(locator == self._enrolled.value["management_run_id"], "g06-fixed-locator-not-enrolled")
        selected = self._runtime._registry.select(_selectors()[0])
        worker = admission._worker(connected, selected)
        item = self.preflight(self._runtime._registry, _selectors()[0])
        self._claim(item)
        config = self._runtime._check()
        with root_session._session(config.path, config.sha256) as session:
            yield SuiteObserver(self, connected, selected, worker, item, session)

    def handle(self, connected):
        """Reuse the normal engine/lease path; only the distinct observers are new."""
        self._check()
        admission._socket(connected)
        message = runtime_rpc._read(connected, 1024, runtime_rpc.IO_SECONDS)
        operation = message.get("operation")
        if operation == fixed.CLOSURE_OPERATION:
            # The sealed gateway supplies the actual read-only Root implementation.
            return runtime_rpc.BootstrapRuntimeRPC(
                self._enrolled.path, self._enrolled.sha256, check_anchor=self._check, fixed_closure=self
            )._observe_fixed_suite(connected, message)
        require(set(message) == {"schema", "cell", "operation", "admission_run_id"}
                and type(message["schema"]) is int and message["schema"] == 2 and message["cell"] in _selectors()
                and fixed._id(message["admission_run_id"], "g06-fixed-locator")
                == self._enrolled.value["management_run_id"], "g06-fixed-runtime-request")
        if operation in runtime_rpc.OBSERVER_OPERATIONS:
            return self._observe_cell(connected, message["cell"], operation)
        return self._runtime._handle_selected(connected, (message["cell"], operation))

    def _observe_cell(self, connected, selector, operation):
        index = _selectors().index(selector)
        require((index < 2 and operation == "observe-profile") or (index >= 2 and operation == "observe-operating"),
                "g06-fixed-observation-kind")
        registry = self._runtime._registry
        selected = registry.select(selector)
        worker = admission._worker(connected, selected)
        item = self.preflight(registry, selector)
        self._claim(item)
        policy = fixed.identity_policy(item, runner_name=selected.identity.runner_name, service_uid=worker.uid,
                                       native_job_name=fixed.NATIVE_JOB_PREFIX + fixed.BUSINESS_JOBS[index][1])
        request, who = _observer_auth(connected, selected, worker, policy, operation, self._runtime._config.authentication_timeout_seconds)
        with ledger.Ledger(selected.ledger_path, clock=time.time) as store:
            matching = [lease for lease in store.lease_ids() if store.read(lease)["cell_sha256"] == selected.cell_sha256]
            require(len(matching) == 1, "g06-fixed-observation-lease")
            lease = matching[0]
            current = store.read(lease)
            require(current["identity"]["run_id"] == who.run_id and current["identity"]["job_id"] != who.job_id,
                    "g06-fixed-observation-origin")
            if "native_terminal" not in current:
                terminal = operating_custody.observe_native_terminal(registry, selector, store, lease,
                                                                     api_token=request["api_token"])
                store.bind_native_terminal(lease, terminal)
            end = time.monotonic() + min(120, who.valid_until - int(time.time()) - 31)
            while store.read(lease)["state"] != "closed":
                require(time.monotonic() < end and not any(
                    effect["state"] == "unknown" for effect in store.read(lease)["effects"].values()),
                    "g06-fixed-observation-custody-held")
                time.sleep(1)
            config = self._runtime._check()
            if index < 2:
                signer = signed_context.RootSigner(config.signing_key_path, config.signing_public_key)
                kind, receipt = "final-receipt", signer.issue_final_receipt(registry, selector, store, lease)
            else:
                from types import SimpleNamespace
                config_ref = SimpleNamespace(runtime_config_path=self._runtime._config.path,
                                             runtime_config_sha256=self._runtime._config.sha256)
                kind = "operating-receipt"
                receipt = _wait_operating_closed_receipt(config_ref, registry, selector, store, lease, end)
        require(_current(connected, selected, worker, policy, request) == who, "g06-fixed-observation-drift")
        self._check()
        frame = {"schema": 2, "type": kind, "operation": operation, "cell": selector, "receipt": receipt}
        runtime_rpc._write(connected, frame)
        return frame


def no_wait_scope(enrolled):
    return ledger.digest({"schema": 1, "purpose": "g06-fixed-runner01", "runner_id": fixed.RUNNER["id"],
                          "dispatcher_workflow_id": enrolled.enrollment.dispatcher_workflow_id,
                          "gateway_sha": enrolled.enrollment.gateway_sha,
                          "management_run_id": enrolled.value["management_run_id"]})


def _challenge(ttl):
    nonce = secrets.token_hex(32)
    return {"nonce": nonce, "audience": ledger.AUDIENCE + nonce, "expires_at": int(time.time()) + ttl}


def _current(connected, selected, worker, policy, request):
    require(admission._worker(connected, selected) == worker, "g06-fixed-observer-worker")
    who, _ = identity.verify_github_workflow_assignment(request["token"], policy,
        audience=ledger.AUDIENCE + request["nonce"], peer_uid=worker.uid, access_token=request["api_token"], clock=time.time)
    require(admission._worker(connected, selected) == worker, "g06-fixed-observer-worker-drift")
    return who


def _observer_auth(connected, selected, worker, policy, operation, ttl):
    challenge = _challenge(ttl)
    runtime_rpc._write(connected, {"schema": 2, "type": "challenge", "operation": operation,
                                   "phase": "observer", **challenge})
    request = runtime_rpc._authentication(connected, operation, challenge["nonce"], ttl)
    require(int(time.time()) < challenge["expires_at"], "g06-fixed-observer-expired")
    return request, _current(connected, selected, worker, policy, request)


def _wait_operating_closed_receipt(configuration, registry, selector, store, lease, end):
    """Wait for the watchdog to release its lock after durable closure."""
    while time.monotonic() < end:
        receipt = runtime_rpc._operating_closed_receipt(configuration, registry, selector, store, lease)
        if receipt is not None:
            require(time.monotonic() < end, "g06-fixed-observation-receipt-held")
            require(type(receipt) is dict and receipt.get("state") == "closed", "g06-fixed-observation-not-closed")
            return receipt
        time.sleep(min(1, max(0, end - time.monotonic())))
    raise identity.Denied("g06-fixed-observation-receipt-held")


def _engine_absence(owner, store, lease, record, config):
    """Live absence for a closed lease with a verified engine start."""
    target = owner.incus
    client, cleanup = finalization.RootFinalizer._post_engine_transport(config, owner, store)
    observed = {kind: cleanup.readback(kind) for kind in ("project", "profile", "bridge")}
    require(all(row.get("state") == "absent_observed" for row in observed.values())
            and cleanup.certificates_absent()
            and all(type(row.get("project")) is str and row["project"] != target["project"] for row in client.pool_volumes()),
            "g06-fixed-absence-incus")
    descriptor = identity.decode_json(owner.engine_descriptor_bytes)
    cleanup_storage._absent((descriptor["engine"]["storage_root"], descriptor["engine"]["runroot"],
                            descriptor["output_path"], descriptor["context_path"], owner.engine_descriptor_path))
    require(any(row["operation"] == "fence-remove" and row["state"] == "verified" for row in record["effects"].values()),
            "g06-fixed-absence-fence")
    fence = network_fence.verify_disabled(owner, store, ledger.Worker(**record["worker"]), config)
    require(fence["admitted"] == 0, "g06-fixed-absence-fence")
    engine_executor._slice_inactive(lease)
    _, seconds = cleanup_storage._cleanup_limits(config)
    cleanup_storage._no_consumers(descriptor, owner.engine_descriptor_path, lease, (), time.monotonic() + seconds,
                                  set(), ())
    require(store.read(lease) == record, "g06-fixed-absence-drift")
    return {"incus": observed, "certificate_scope_absent": True, "project_volumes": [], "fence": fence,
            "slice": "absent", "local_consumer_census": "verified"}, cleanup


def _closed_partial_evidence(registry, selector, store, lease, record, config):
    owner = cell_contract.partial_preparation_owner(registry, selector, store, lease)
    locator = finalization.RootFinalizer._pre_vm_archive(store, lease, record)
    require(locator is not None, "g06-fixed-closure-partial-archive")
    directory, archive_digest = locator
    observe = (startup_retirement.observe_published_without_engine if "fence-create" in owner.creators
               else startup_retirement.observe_before_context)
    resources = observe(owner, store, config, closed=True)
    bound = record["partial_preparation_custody"]["pre_vm_retirement"]
    require(startup_retirement.readback_confirmed(directory, lease, record, bound, resources=resources),
            "g06-fixed-closure-partial-readback")
    return resources, {"private_manifest_sha256": archive_digest}


def _closed_post_engine_evidence(owner, store, lease, record, config, resources, cleanup):
    """Authenticate the stored pre-close witness with read-only live absence."""
    startup_retirement._post_engine_opt_in(store, record, owner.selector)
    path = startup_retirement._post_engine_archive_path(owner)
    with startup_retirement._post_engine_evidence_quota(config, path):
        permit = startup_retirement._locate_post_engine_permit(store, lease, path)
        require(permit is not None and permit["scope_sha256"] == ledger.digest(owner.incus)
                and permit["policy_sha256"] == record["policy_sha256"]
                and permit["observed_at"] <= record["closed_at"], "g06-fixed-closure-post-engine-permit")
        journal = startup_retirement._read_post_engine_cleanup_journal(
            store, lease, permit["archive_sha256"], path, closed=True)
    resources = resources | {"default_image_sha256": finalization.RootFinalizer._check_post_engine_default_image(
        record, cleanup, permit)}
    readback_path = str(startup_retirement._post_engine_readback_path(store, lease))
    proof = installation._file(readback_path, 65536, private=True)
    saved = startup_retirement._read_post_engine_readback(store, lease, proof[0].sha256)
    expected = journal | {"state": "verified-absence", "permit_sha256": permit["permit_sha256"],
                          "resources_sha256": ledger.digest(resources)}
    require(saved == expected and installation._file(readback_path, 65536, private=True) == proof,
            "g06-fixed-closure-post-engine-readback")
    return resources, {"private_manifest_sha256": permit["archive_sha256"], "absence_sha256": proof[0].sha256}


def _closure_evidence(session, registry, selector, store, lease, record, config):
    require(record["state"] == "closed", "g06-fixed-closure-custody")
    if "partial_preparation_custody" in record:
        result = _closed_partial_evidence(registry, selector, store, lease, record, config)
    else:
        owner = cell_contract.owned_cell_for_cleanup(registry, selector, store, lease)
        resources, cleanup = _engine_absence(owner, store, lease, record, config)
        if record.get("custody") is not None:
            _, digest = startup_retirement.preserve_custody_failure(session, owner, store, record, released=True)
            result = resources, {"private_manifest_sha256": digest}
        elif record.get("uploaded_evidence") is not None:
            digest = engine_policy._hash(record["uploaded_evidence"].get("digest_sha256"))
            result = resources, {"native_evidence_sha256": digest}
        else:
            result = _closed_post_engine_evidence(owner, store, lease, record, config, resources, cleanup)
    require(store.read(lease) == record, "g06-fixed-absence-drift")
    return result


class SuiteObserver:
    def __init__(self, gateway, connected, selected, worker, item, session):
        self.gateway, self.connected, self.selected, self.worker, self.admission, self.session = (
            gateway, connected, selected, worker, item, session)
        self.authentication_timeout_seconds = gateway._runtime._config.authentication_timeout_seconds
        self._policy = fixed.identity_policy(item, runner_name=selected.identity.runner_name,
                                             service_uid=worker.uid, native_job_name=fixed.CLOSURE_JOB)
        info = gateway._enrolled
        self.signer = signed_context.RootSigner(info.value["closure_key_path"], info.enrollment.closure_public_key)
        self._challenge = _challenge(self.authentication_timeout_seconds)

    def challenge(self):
        return dict(self._challenge)

    def authorize(self, nonce, token, api_token):
        require(nonce == self._challenge["nonce"] and int(time.time()) < self._challenge["expires_at"],
                "g06-fixed-observer-expired")
        return self.revalidate(nonce, token, api_token)

    def revalidate(self, nonce, token, api_token):
        root_session._require_session(self.session)
        require(nonce == self._challenge["nonce"], "g06-fixed-observer-nonce")
        self._api_token = api_token
        return _current(self.connected, self.selected, self.worker, self._policy,
                        {"token": token, "api_token": api_token, "nonce": nonce}), self._policy

    def observe(self):
        gateway = self.gateway
        gateway._check()
        config = root_session._require_session(self.session)
        registry = gateway._runtime._registry
        run_id = self.admission.dispatcher_run_id
        reader = identity.HTTPSReader()
        repository = f"/repos/{fixed.SUPPLEMENTARY}"
        prefix = identity.API + repository + f"/actions/runs/{run_id}"
        def read(url):
            return identity.decode_json(reader.read(url, bearer=self._api_token))
        native, attempt = read(prefix), read(prefix + "/attempts/1")
        jobs = generation_acquisition._attempt_jobs(repository, run_id, self._api_token, time.monotonic() + 30)
        with ledger.Ledger(self.selected.ledger_path, clock=time.time) as store:
            leases = store.lease_ids()
            observed, records, archives = {}, [], {}
            for lease in leases:
                record = store.read(lease)
                matches = [selector for selector, policy in registry.policies.items()
                           if policy.cell_sha256 == record["cell_sha256"]]
                require(len(matches) == 1 and record["state"] == "closed", "g06-fixed-closure-custody")
                observed[lease], archives[lease] = _closure_evidence(
                    self.session, registry, matches[0], store, lease, record, config)
                records.append(record)
            require(store.lease_ids() == leases and tuple(store.read(lease) for lease in leases) == tuple(records),
                    "g06-fixed-closure-bank-drift")
            bank, _, _ = installation._file(str(store.path / "state.json"), 256 * 1024 * 1024, private=True)
        root_session._require_session(self.session)
        from . import runtime_entry

        return fixed.SuiteCustodyReadback(native, attempt, jobs, tuple(records), runtime_entry._anchor()[1].sha256,
             bank.sha256, ledger.digest(archives), ledger.digest(observed))
