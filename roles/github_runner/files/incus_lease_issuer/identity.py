"""Verify GitHub OIDC and its independently acquired current job assignment.

This component does not issue TLS credentials, create leases, or grant engine
access. A future root-owned issuer must additionally enforce its one-use
challenge/worker binding, replay ledger, cell policy, custody and cleanup.
Use verify_github_assignment at that boundary: request-body metadata must never
be supplied as the run/jobs arguments of the pure verification helper.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import hashlib
import http.client
import json
import math
import os
import re
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from dataclasses import replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ISSUER = "https://token.actions.githubusercontent.com"
JWKS_URL = ISSUER + "/.well-known/jwks"
API = "https://api.github.com"
HISTORY_HTTPS_TIMEOUT = 6
SHA = re.compile(r"[0-9a-f]{40}\Z")
REPOSITORY = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*\Z")
WORKFLOW = re.compile(r"\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml\Z")


class Denied(ValueError):
    """Safe reason code only; never include token, key or HTTP response data."""


_ASSIGNMENT_HTTP_REASONS = {
    status: f"native-assignment-http-{status}"
    for status in (401, 403, 404, 429, 500, 502, 503, 504)
}
_ASSIGNMENT_RETRYABLE_HTTP = frozenset({500, 502, 503, 504})


_DIAGNOSTIC_STAGES = frozenset({
    "bootstrap", "bootstrap-policy", "bootstrap-selector", "bootstrap-authentication",
    "bootstrap-initial-native", "bootstrap-configuration", "bootstrap-final-native",
    "collector", "installation", "native-controls", "native-worker", "native-assignment",
    "native-current", "native-histories", "intake-stage", "intake-discovery",
    "snapshot-acquisition", "snapshot-readback", "observer", "observer-lookup",
    "observer-native", "runtime-selected", "continuation-origin",
    "continuation-origin-c12", "continuation-origin-c11", "continuation-origin-c10",
    "continuation-origin-c9", "continuation-commit",
    "namespace-census", "collector-finish", "fence-create", "host-api-grant", "engine-prestart",
    "engine-spawn", "runtime-native-heartbeat",
    "runtime-native-heartbeat-finish", "runtime-native-heartbeat-consume", "runtime-heartbeat-refresh",
    "runtime-ledger-open", "runtime-challenge-issue", "operating-outcome",
})
_CONTINUATION_ORIGIN_PHASES = frozenset({
    "continuation-origin-c12", "continuation-origin-c11",
    "continuation-origin-c10", "continuation-origin-c9",
})
_CONTINUATION_ORIGIN_REASONS = frozenset({
    "cleanup-storage-budget", "cleanup-consumers-acquire-unstable",
})
_OPERATING_OUTCOME_REASONS = frozenset({
    "operating-outcome-session-domain", "root-session-lock-drift", "root-session-lock-not-held",
    "operating-outcome-unknown", "operating-outcome-original-exit", "operating-outcome-capture",
    "operating-outcome-not-expected-failure", "operating-outcome-not-broker-cancel",
    "operating-outcome-not-real-expiry", "operating-outcome-root-ready-required",
    "mutation-instance-inventory", "mutation-instance-operation-held", "mutation-instance-owner",
    "mutation-instance-state", "mutation-instance-drift", "mutation-stopped-instance-pid",
    "mutation-stop-readback-scope", "mutation-stop-readback-drift",
    "operating-outcome-unsafe", "operating-outcome-withdrawal",
})
_DIAGNOSTIC_REASONS = frozenset({
    "host-api-authorization-budget", "host-api-authorization-drift", "host-api-baseline-handle-drift",
    "host-api-baseline-busy", "host-api-baseline-not-empty", "host-api-creator-drift",
    "host-api-creator-unbound", "host-api-endpoint-binding", "host-api-endpoint-not-local",
    "host-api-host-namespace-drift", "host-api-kernel-slot-busy", "host-api-policy-drift",
    "host-api-grant-not-live", "host-api-paired-namespace-not-live", "host-api-grant-replay",
    "invalid-host-api-authorization", "fence-authorization-expired",
    "fence-command-failed", "fence-command-timeout", "fence-worker-not-live",
    "fence-proc-acquire-unstable", "fence-proc-bounds", "fence-pidfd-getfd",
    "dead-or-invalid-process", "invalid-proc-stat", "invalid-proc-file", "proc-read-limit",
    "fence-proc-tasks", "fence-proc-terminal-group-unproven", "cleanup-consumers-fd-table-unavailable",
    "fence-namespace-task-live", "fence-namespace-fd-live", "fence-namespace-socket-live",
    "fence-socket-namespace-unavailable", "fence-socket-namespace-type", "fence-socket-cookie",
    "fence-thread-file-table-observation", "fence-thread-private-fds-live", "fence-thread-fd-table-changed",
    "bootstrap-challenge-expired", "bootstrap-native-denied", "bootstrap-native-drift",
    "bootstrap-native-expired", "bootstrap-policy-changed", "bootstrap-workflow-sha",
    "bootstrap-native-job", "collector-acquisition-denied", "collector-maps-changed",
    "collector-maps-retry-expired",
    "collector-process-changed", "collector-peer-changed", "collector-trust-changed",
    "process-root-tree-changed", "process-root-inventory-mismatch", "process-root-file-mismatch",
    "process-root-directory-changed", "process-diagnostics-enabled", "process-privilege-state",
    "process-apparmor-profile", "jit-backing-changed", "io-uring-backing-changed",
    "installation-filesystem", "installation-file-hash", "installation-tree-changed",
    "installation-manifest-changed", "installation-root-changed", "installation-acquisition-denied", "installation-entry-changed", "installation-directory-changed",
    "installation-inventory-limit", "installation-hash-workers-not-joined",
    "https-read-failed", "https-transient-read-failed", "https-status", "https-body-limit", "token-time", "invalid-signature",
    "issuer-or-audience", "stale-observation", "native-run-mismatch", "native-run-readback-mismatch",
    "native-run-queued",
    "native-job-assignment",
    "native-job-cell-name", "native-check-job-join", "incomplete-job-inventory",
    "current-protected-main", "native-reusable-workflow", "native-repository-mismatch",
    "native-actor", "continuation-original-native-drift", "continuation-prior-native-drift",
    "continuation-exact-current-native-tuple", "continuation-original-or-unknown-lease", "continuation-first-parent",
    "continuation-third-run", "continuation-third-repository", "continuation-third-actor",
    "continuation-third-reusable", "continuation-third-commit", "continuation-third-parent",
    "continuation-third-complete-inventory", "continuation-third-job-inventory", "continuation-third-checks",
    "continuation-third-terminal-job", "continuation-third-terminal-check", "continuation-third-native-drift",
    "continuation-fourth-run", "continuation-fourth-repository", "continuation-fourth-actor",
    "continuation-fourth-reusable", "continuation-fourth-commit", "continuation-fourth-parent",
    "continuation-fourth-complete-inventory", "continuation-fourth-job-inventory", "continuation-fourth-checks",
    "continuation-fourth-terminal-job", "continuation-fourth-terminal-check", "continuation-fourth-native-drift",
    "acquisition-deadline", "acquisition-api-status", "acquisition-json-limit",
    "acquisition-content-encoding", "acquisition-content-length", "acquisition-framing",
    "acquisition-origin", "acquisition-credential-origin", "acquisition-archive-origin",
    "acquisition-artifact-origin", "acquisition-location", "acquisition-transport",
    "acquisition-redirect-status", "acquisition-download-status", "acquisition-download-size",
    "acquisition-download-digest", "acquisition-archive-limit", "acquisition-repository-mismatch",
    "acquisition-public-controller-only", "acquisition-native-run", "acquisition-native-artifact",
    "intake-current-main", "intake-controller-main", "intake-controller-publication",
    "intake-artifact-inventory", "intake-artifact-unique", "intake-artifact-digest",
    "intake-memory-artifact-size", "intake-auth-budget", "intake-stage-native-drift",
    "intake-snapshot-held", "intake-stage-held", "run-configuration-held",
    "run-config-lookup-unique", "run-config-observer", "run-configuration-lookup-held", "runtime-observer-original-lease",
    "runtime-observer-original-invocation", "runtime-bootstrap-selector", "ledger-busy", "ledger-busy-active-continuation",
    "ledger-busy-heartbeat",
    "ledger-active-continuation-already-active", "host-api-tuple-timer",
    "runtime-native-proof", "runtime-native-proof-expired", "runtime-native-provenance-drift",
    "runtime-native-denied", "runtime-peer-drift", "runtime-derived-invocation", "runtime-renewal-budget",
    "runtime-heartbeat-challenge-expired",
    "runtime-previous-authorization-expired", "refresh-native-worker", "challenge-replay-or-worker",
    "expired-admission", "lease-not-active",
    "engine-start-budget-expired", "engine-other-pilot-lease-active", "fence-kernel-budget-expired",
    "fence-kernel-allow-absent", "fence-authorization-unverified",
    "engine-cidfile", "engine-container-inspect", "engine-container-not-owned",
    "engine-supervisor-exited-before-tracking", "engine-capture-limit-before-tracking", "engine-tracking-timeout",
})


@dataclass(frozen=True)
class _Diagnostic:
    wall: float
    cpu: float
    owner_pid: int
    counts: tuple[tuple[str, int, int], ...] = ()
    stage: str | None = None
    reason: str = "unclassified"
    heartbeat_timings: tuple[tuple[str, int, int], ...] = ()


_DIAGNOSTIC: ContextVar[_Diagnostic | None] = ContextVar("lit_root_runtime_diagnostic", default=None)


def _diagnostic_failed(stage, error):
    """Capture only a fixed code before a wrapper discards the original error.

    No exception formatting, cause traversal or caller data is permitted. State
    is immutable: copied contexts cannot mutate the originating request record.
    This record is observability only, never identity or admission evidence.
    """
    current = _DIAGNOSTIC.get()
    if current is None or current.stage is not None or type(stage) is not str or stage not in _DIAGNOSTIC_STAGES:
        return
    reason = "unclassified"
    if type(error) is Denied:
        args = error.args
        if (len(args) == 1 and type(args[0]) is str
                and (args[0] in _DIAGNOSTIC_REASONS
                     or (stage == "native-assignment" and args[0] in _ASSIGNMENT_HTTP_REASONS.values())
                     or (stage == "operating-outcome" and args[0] in _OPERATING_OUTCOME_REASONS)
                     or (stage == "runtime-selected" and args[0] in {"runtime-reply-size", "runtime-reply-timeout",
                                                                     "runtime-reply-closed"})
                     or (stage in _CONTINUATION_ORIGIN_PHASES
                         and args[0] in _CONTINUATION_ORIGIN_REASONS))):
            reason = args[0]
    elif type(error) is subprocess.TimeoutExpired and stage in _CONTINUATION_ORIGIN_PHASES:
        reason = "subprocess-timeout-expired"
    elif stage == "operating-outcome" and type(error) is BlockingIOError:
        reason = "operating-outcome-busy"
    elif stage == "runtime-selected" and type(error) in {BrokenPipeError, ConnectionResetError}:
        reason = "runtime-connection-lost"
    _DIAGNOSTIC.set(replace(current, stage=stage, reason=reason))


def _diagnostic_count(stage, completed):
    current = _DIAGNOSTIC.get()
    if current is None:
        return
    counts = {name: (started, finished) for name, started, finished in current.counts}
    started, finished = counts.get(stage, (0, 0))
    counts[stage] = (min(1024, started + (not completed)), min(1024, finished + completed))
    _DIAGNOSTIC.set(replace(current, counts=tuple((name, *values) for name, values in sorted(counts.items()))))


def _diagnostic_step(stage):
    if type(stage) is not str or stage not in _DIAGNOSTIC_STAGES:
        raise ValueError("unknown-private-diagnostic-stage")
    def decorate(function):
        @wraps(function)
        def call(*args, **kwargs):
            if _DIAGNOSTIC.get() is None:
                return function(*args, **kwargs)
            _diagnostic_count(stage, False)
            try:
                result = function(*args, **kwargs)
            except Exception as error:
                _diagnostic_failed(stage, error)
                raise
            _diagnostic_count(stage, True)
            return result
        return call
    return decorate


@contextmanager
def _diagnostic_heartbeat_timing(phase):
    """Record only fixed phase names and relative monotonic times."""
    require(phase in {"native-observation", "final-census"}, "runtime-diagnostic-phase")
    if _DIAGNOSTIC.get() is None:
        yield
        return
    start = time.monotonic()
    try:
        yield
    finally:
        current = _DIAGNOSTIC.get()
        offset = min(86400000, max(0, int((start - current.wall) * 1000)))
        duration = min(86400000, max(0, int((time.monotonic() - start) * 1000)))
        rows = {name: (at, elapsed) for name, at, elapsed in current.heartbeat_timings}
        rows[phase] = (offset, duration)
        _DIAGNOSTIC.set(replace(current, heartbeat_timings=tuple(
            (name, at, elapsed) for name, (at, elapsed) in sorted(rows.items()))))


@contextmanager
def _diagnostic_request(*, reuse=False):
    """One Root AUTHPRIV terminal record; no public framing or policy change.

    The existing journal attaches the real PID/UID/unit. Consumers must verify
    that provenance; the JSON is not an authentication or acceptance receipt.
    No durable request data or cross-request cache is introduced.
    """
    if reuse and _DIAGNOSTIC.get() is not None:
        yield
        return
    token = _DIAGNOSTIC.set(_Diagnostic(time.monotonic(), time.process_time(), os.getpid()))
    try:
        yield
    finally:
        current = _DIAGNOSTIC.get()
        _DIAGNOSTIC.reset(token)
        if current is not None and current.stage is not None and current.owner_pid == os.getpid() and os.geteuid() == 0:
            try:
                import syslog
                elapsed = lambda start, now: min(86400000, max(0, int((now - start) * 1000)))
                message = {"schema": 1, "component": "incus-runtime-v2", "stage": current.stage,
                    "reason": current.reason, "wall_ms": elapsed(current.wall, time.monotonic()),
                    "cpu_ms": elapsed(current.cpu, time.process_time()), "counts": current.counts}
                if current.heartbeat_timings:
                    message["heartbeat_timings_ms"] = current.heartbeat_timings
                # One nonblocking datagram to the existing local journal socket.
                # syslog.syslog() may block on a full queue; diagnostics must not
                # extend a request's native deadline or hold its cleanup open.
                priority = syslog.LOG_AUTHPRIV | syslog.LOG_ERR
                payload = ("<" + str(priority) + ">lit-incus-runtime-v2: "
                           + json.dumps(message, separators=(",", ":"))).encode("ascii")
                with socket.socket(socket.AF_UNIX,
                                   socket.SOCK_DGRAM | socket.SOCK_CLOEXEC | socket.SOCK_NONBLOCK) as output:
                    output.sendto(payload, "/dev/log")
            except Exception:
                # Diagnostic transport failure cannot convert a denial to success
                # or replace the original public response/exception.
                pass


def require(value, reason):
    if not value:
        raise Denied(reason)


def integer(value):
    """Explicit JSON integer/canonical ASCII decimal union; never coerce bool."""
    if type(value) is int and value > 0:
        return value
    if type(value) is str and re.fullmatch(r"[1-9][0-9]{0,19}", value):
        return int(value)
    raise Denied("invalid-id")


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate-json-key")
        result[key] = value
    return result


def decode_json(raw):
    def reject_constant(_):
        raise Denied("invalid-json-number")

    def finite_float(value):
        number = float(value)
        require(math.isfinite(number), "invalid-json-number")
        return number

    try:
        result = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject_constant, parse_float=finite_float)
    except Denied:
        raise
    except (UnicodeError, ValueError, TypeError, RecursionError, OverflowError):
        raise Denied("invalid-json") from None
    require(type(result) is dict, "invalid-json-object")
    return result


def unbase(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]+", value), "invalid-base64url")
    try:
        result = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        raise Denied("invalid-base64url") from None
    require(base64.urlsafe_b64encode(result).decode().rstrip("=") == value, "noncanonical-base64url")
    return result


@dataclass(frozen=True)
class Policy:
    repository: str
    repository_id: int
    owner_id: int
    caller_sha: str
    workflow_id: int
    workflow_path: str
    reusable_repository: str
    reusable_path: str
    reusable_sha: str
    runner_id: int
    runner_name: str
    service_uid: int
    actor_ids: frozenset[int]
    subject: str
    visibility: str = "public"
    # Optional for the standalone identity component. The production admission
    # bridge requires an exact Root-selected name from its immutable cell map.
    required_native_job_name: str | None = None

    def validate(self):
        require(REPOSITORY.fullmatch(self.repository) and REPOSITORY.fullmatch(self.reusable_repository),
                "invalid-policy-repository")
        require(WORKFLOW.fullmatch(self.workflow_path) and WORKFLOW.fullmatch(self.reusable_path),
                "invalid-policy-workflow")
        require(SHA.fullmatch(self.caller_sha) and SHA.fullmatch(self.reusable_sha), "invalid-policy-sha")
        for value in (self.repository_id, self.owner_id, self.workflow_id, self.runner_id, self.service_uid):
            require(type(value) is int and value > 0, "invalid-policy-id")
        require(type(self.actor_ids) is frozenset and self.actor_ids
                and all(type(v) is int and v > 0 for v in self.actor_ids), "invalid-policy-actors")
        require(type(self.runner_name) is str and 0 < len(self.runner_name) <= 256, "invalid-policy-runner")
        require(type(self.subject) is str and 0 < len(self.subject) <= 2048, "invalid-policy-subject")
        require(self.visibility in {"public", "private", "internal"}, "invalid-policy-visibility")
        require(self.required_native_job_name is None or (
            type(self.required_native_job_name) is str
            and 0 < len(self.required_native_job_name) <= 1024
            and not any(ord(c) < 32 or ord(c) == 127 for c in self.required_native_job_name)),
            "invalid-policy-native-job-name")


@dataclass(frozen=True, kw_only=True)
class FixedRunner01Policy(Policy):
    fixed_runner01_run_id: int

    def validate(self):
        super().validate()
        require(type(self.fixed_runner01_run_id) is int and 0 < self.fixed_runner01_run_id < 2**63
                and self.repository == "ltn-it/ansible-collection-supplementary"
                and self.repository_id == 1103407173 and self.owner_id == 54334171
                and self.workflow_path == ".github/workflows/g06-runner01.yml"
                and self.reusable_repository == "ltn-it/modulix-validation"
                and self.reusable_path == self.workflow_path and self.runner_id == 78
                and self.actor_ids == frozenset({76040632, 247824904})
                and self.subject == "repo:ltn-it/ansible-collection-supplementary:environment:heavy-isolated-pilot"
                and self.visibility == "public" and self.required_native_job_name is not None,
                "invalid-policy-fixed-runner01")


def validation_main_receiver(policy):
    """Separate closed invocation domain derived only from trusted Root policy.

    No request selector or relaxed legacy predicate. Keep the existing serialized
    policy/digest format: its complete immutable tuple already binds this domain.
    """
    return (policy.repository == "ltn-it/modulix-validation"
            and policy.repository_id == 1269461997 and policy.owner_id == 54334171
            and policy.workflow_path == ".github/workflows/mlx90-collection-candidate-validation.yml"
            and policy.reusable_repository == "ltn-it/modulix-validation"
            and policy.reusable_path == ".github/workflows/collection-quality-profile-isolated.yml"
            and policy.actor_ids == frozenset({307565056})
            and policy.subject == "repo:ltn-it/modulix-validation:environment:heavy-isolated-pilot"
            and policy.visibility == "public" and policy.required_native_job_name is not None)


def policy_digest(policy):
    """Bind the complete Root-selected verification domain, not just Git SHAs."""
    require(type(policy) in (Policy, FixedRunner01Policy), "invalid-policy-type")
    policy.validate()
    value = asdict(policy)
    value["actor_ids"] = sorted(policy.actor_ids)
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    allow_nan=False).encode()).hexdigest()


@dataclass(frozen=True)
class Identity:
    run_id: int
    job_id: int
    check_run_id: int
    runner_id: int
    service_uid: int
    caller_sha: str
    reusable_sha: str
    valid_until: int
    token_id_sha256: str
    audience: str
    # Standalone legacy fixtures may omit scope; production admission cannot.
    policy_sha256: str | None = None


def verify_claims(token, jwks_json, policy, audience, now):
    policy.validate()
    require(type(now) is int and now > 0, "invalid-clock")
    require(type(audience) is str and 0 < len(audience) <= 2048, "invalid-audience-policy")
    require(type(token) is str and len(token) <= 16384, "invalid-token")
    pieces = token.split(".")
    require(len(pieces) == 3, "invalid-token")
    header, claims = (decode_json(unbase(part)) for part in pieces[:2])
    require(set(header) <= {"alg", "kid", "typ", "x5t"} and header.get("alg") == "RS256"
            and header.get("typ", "JWT") == "JWT", "unsupported-jwt-header")
    if "x5t" in header:
        # GitHub documents this optional opaque thumbprint. It is never a
        # key source: only kid in the fixed-origin JWKS selects the RSA key.
        require(type(header["x5t"]) is str and 0 < len(header["x5t"]) <= 128
                and re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", header["x5t"]), "invalid-thumbprint")
    require(type(header.get("kid")) is str and 0 < len(header["kid"]) <= 256, "invalid-key-id")
    require(type(jwks_json) is bytes and len(jwks_json) <= 1048576, "invalid-jwks")
    keys = decode_json(jwks_json).get("keys")
    require(type(keys) is list and len(keys) <= 100 and all(type(k) is dict for k in keys), "invalid-jwks")
    matching = [k for k in keys if k.get("kid") == header["kid"]]
    require(len(matching) == 1, "unknown-or-ambiguous-key")
    key = matching[0]
    require(key.get("kty") == "RSA" and key.get("alg", "RS256") == "RS256"
            and key.get("use", "sig") == "sig"
            and ("key_ops" not in key or key["key_ops"] == ["verify"]), "unsupported-jwk")
    modulus, exponent = unbase(key.get("n")), unbase(key.get("e"))
    require(modulus[0] != 0 and exponent[0] != 0 and 256 <= len(modulus) <= 1024,
            "invalid-rsa-key")
    require(int.from_bytes(exponent, "big") == 65537, "unsupported-rsa-exponent")
    try:
        public = rsa.RSAPublicNumbers(65537, int.from_bytes(modulus, "big")).public_key()
        require(2048 <= public.key_size <= 8192, "invalid-rsa-key")
        public.verify(unbase(pieces[2]), (pieces[0] + "." + pieces[1]).encode("ascii"),
                      padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError):
        raise Denied("invalid-signature") from None
    require(claims.get("iss") == ISSUER and claims.get("aud") == audience, "issuer-or-audience")
    for field in ("exp", "iat", "nbf"):
        require(type(claims.get(field)) is int and claims[field] > 0, "invalid-token-time")
    require(now < claims["exp"] and claims["iat"] <= now and claims["nbf"] <= now
            and 0 < claims["exp"] - claims["iat"] <= 900 and claims["nbf"] < claims["exp"], "token-time")
    require(type(claims.get("jti")) is str
            and re.fullmatch(r"[A-Za-z0-9._:-]{1,256}", claims["jti"]), "missing-token-id")
    for field, wanted in {"repository": policy.repository, "repository_owner": policy.repository.split("/")[0],
                          "repository_visibility": policy.visibility, "sub": policy.subject,
                          "event_name": _event(policy),
                          "ref": "refs/heads/main", "ref_type": "branch",
                          "sha": policy.caller_sha, "workflow_sha": policy.caller_sha,
                          "workflow_ref": policy.repository + "/" + policy.workflow_path + "@refs/heads/main",
                          "job_workflow_ref": policy.reusable_repository + "/" + policy.reusable_path
                          + "@" + policy.reusable_sha,
                          "job_workflow_sha": policy.reusable_sha, "runner_environment": "self-hosted"}.items():
        require(claims.get(field) == wanted, "claim-policy-mismatch")
    protected = claims.get("ref_protected")
    require(protected is True or (type(protected) is str and protected == "true"), "unprotected-ref")
    require(integer(claims.get("repository_id")) == policy.repository_id
            and integer(claims.get("repository_owner_id")) == policy.owner_id
            and integer(claims.get("actor_id")) in policy.actor_ids, "claim-identity")
    require(type(claims.get("actor")) is str and 0 < len(claims["actor"]) <= 256, "claim-actor")
    if validation_main_receiver(policy):
        require(claims["actor"] == "lightning-it-release-automation[bot]", "claim-receiver-actor")
    require(integer(claims.get("run_attempt")) == 1, "unsupported-attempt")
    run_id = integer(claims.get("run_id"))
    if type(policy) is FixedRunner01Policy:
        require(run_id == policy.fixed_runner01_run_id, "claim-fixed-runner01-run")
    integer(claims.get("check_run_id"))
    return claims


def _event(policy):
    return "workflow_dispatch" if (validation_main_receiver(policy) or type(policy) is FixedRunner01Policy) else "push"


def _assigned_job(claims, policy, run, jobs, *, run_status):
    run_id, check_id = integer(claims["run_id"]), integer(claims["check_run_id"])
    require(type(run) is dict and type(jobs) is dict, "invalid-native-snapshot")
    require(run.get("id") == run_id and type(run.get("id")) is int
            and type(run.get("run_attempt")) is int and run["run_attempt"] == 1
            and run.get("event") == _event(policy)
            and run.get("head_branch") == "main"
            and run.get("head_sha") == policy.caller_sha and run.get("status") == run_status
            and run.get("conclusion") is None
            and type(run.get("workflow_id")) is int and run["workflow_id"] == policy.workflow_id
            and run.get("path") == policy.workflow_path,
            "native-run-mismatch")
    repo = run.get("repository", {})
    require(type(repo) is dict and type(repo.get("owner")) is dict, "invalid-native-repository")
    owner = repo["owner"]
    require(repo.get("id") == policy.repository_id and type(repo.get("id")) is int
            and repo.get("full_name") == policy.repository and type(owner.get("id")) is int
            and owner["id"] == policy.owner_id and owner.get("login") == policy.repository.split("/")[0]
            and repo.get("private") is (policy.visibility != "public"), "native-repository-mismatch")
    head_repo = run.get("head_repository")
    if type(policy) is FixedRunner01Policy:
        require(run_id == policy.fixed_runner01_run_id and type(head_repo) is dict
                and head_repo.get("full_name") == policy.repository, "native-fixed-runner01-source")
    if head_repo is not None:
        require(type(head_repo) is dict and type(head_repo.get("id")) is int
                and head_repo["id"] == policy.repository_id, "forked-native-source")
    for field in ("actor", "triggering_actor"):
        actor = run.get(field, {})
        require(type(actor) is dict and type(actor.get("id")) is int and actor["id"] == integer(claims["actor_id"])
                and actor.get("login") == claims.get("actor")
                and actor.get("type") == ("Bot" if validation_main_receiver(policy) else "User"), "native-actor")
    if type(policy) is FixedRunner01Policy:
        require(claims["actor"] == {76040632: "litroc", 247824904: "litdeg"}[integer(claims["actor_id"])],
                "native-fixed-runner01-actor")
    referenced = run.get("referenced_workflows", [])
    if validation_main_receiver(policy):
        require(type(referenced) is list and 1 <= len(referenced) <= 2 and all(
            type(row) is dict and row.get("path") == claims["job_workflow_ref"]
            and row.get("sha") == policy.reusable_sha and row.get("ref") in {None, policy.reusable_sha}
            for row in referenced), "native-reusable-workflow")
    else:
        require(type(referenced) is list and len([r for r in referenced if type(r) is dict
                and r.get("path") == claims["job_workflow_ref"] and r.get("sha") == policy.reusable_sha]) == 1,
                "native-reusable-workflow")
    rows = jobs.get("jobs")
    require(type(rows) is list and type(jobs.get("total_count")) is int and len(rows) <= 1000
            and len(rows) == jobs["total_count"] and type(jobs.get("run_attempt")) is int
            and jobs["run_attempt"] == 1 and all(type(j) is dict for j in rows), "incomplete-job-inventory")
    ids = [j.get("id") for j in rows]
    require(all(type(v) is int and v > 0 for v in ids) and len(set(ids)) == len(ids), "ambiguous-job-inventory")
    url = API + "/repos/" + policy.repository + "/check-runs/" + str(check_id)
    matched = [j for j in rows if j.get("check_run_url") == url]
    require(len(matched) == 1, "native-check-job-join")
    job = matched[0]
    if policy.required_native_job_name is not None:
        require(type(job.get("name")) is str and job["name"] == policy.required_native_job_name,
                "native-job-cell-name")
    require(type(job.get("run_id")) is int and job["run_id"] == run_id
            and job.get("head_sha") == policy.caller_sha and job.get("status") == "in_progress"
            and job.get("conclusion") is None and type(job.get("runner_id")) is int
            and job["runner_id"] == policy.runner_id and job.get("runner_name") == policy.runner_name,
            "native-job-assignment")
    if type(policy) is FixedRunner01Policy:
        require(type(job.get("runner_group_id")) is int and job["runner_group_id"] == 8
                and type(job.get("labels")) is list and "ciwkr01" in job["labels"],
                "native-fixed-runner01-assignment")
    return job


def verify_current_job(token, jwks_json, policy, *, audience, peer_uid, run, jobs, observed_at, now):
    """Pure verifier for root-acquired snapshots, NOT a caller-metadata admission API."""
    claims = verify_claims(token, jwks_json, policy, audience, now)
    require(type(peer_uid) is int and peer_uid == policy.service_uid, "peer-uid")
    require(type(observed_at) is int and 0 <= now - observed_at <= 10, "stale-observation")
    job = _assigned_job(claims, policy, run, jobs, run_status="in_progress")
    return Identity(integer(claims["run_id"]), job["id"], integer(claims["check_run_id"]),
                    policy.runner_id, peer_uid, policy.caller_sha,
                    policy.reusable_sha, claims["exp"], hashlib.sha256(claims["jti"].encode()).hexdigest(), audience,
                    policy_digest(policy))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Denied("https-redirect-denied")


class HTTPSReader:
    """Fixed-origin GETs with verified TLS, bounded bodies, and no redirects."""

    def __init__(self, *, claim_transport_retry=None, classify_transient=False,
                 claim_assignment_http_retry=None):
        self._claim_transport_retry = claim_transport_retry
        self._classify_transient = classify_transient
        self._claim_assignment_http_retry = claim_assignment_http_retry

    @staticmethod
    def _transient_transport(error):
        if isinstance(error, urllib.error.HTTPError):
            return False
        if isinstance(error, urllib.error.URLError):
            error = error.reason
        return (
            isinstance(error, (TimeoutError, ConnectionError, http.client.IncompleteRead))
            or isinstance(error, socket.gaierror) and error.errno == socket.EAI_AGAIN
        )

    def read(self, url, *, bearer=None):
        require(url == JWKS_URL or url.startswith(API + "/repos/"), "https-origin-denied")
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "lit-incus-identity/1",
                   "X-GitHub-Api-Version": "2022-11-28"}
        if bearer is not None:
            require(url.startswith(API + "/repos/") and type(bearer) is str
                    and 0 < len(bearer) <= 16384 and not any(c in bearer for c in "\r\n\x00"),
                    "invalid-api-credential")
            headers["Authorization"] = "Bearer " + bearer
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                                            NoRedirect())
        request = urllib.request.Request(url, headers=headers)
        for attempt in range(2):
            try:
                with opener.open(request, timeout=10) as response:
                    require(response.status == 200, "https-status")
                    raw = response.read(8388609)
                    require(len(raw) <= 8388608, "https-body-limit")
                    return raw
            except (OSError, http.client.IncompleteRead) as error:
                if (isinstance(error, urllib.error.HTTPError)
                        and self._claim_assignment_http_retry is not None):
                    error.close()
                    if (attempt == 0 and error.code in _ASSIGNMENT_RETRYABLE_HTTP
                            and (error.headers is None or "Retry-After" not in error.headers)
                            and self._claim_assignment_http_retry()):
                        continue
                    raise Denied(_ASSIGNMENT_HTTP_REASONS.get(error.code, "https-status")) from None
                if (attempt == 0 and self._claim_transport_retry is not None
                        and self._transient_transport(error) and self._claim_transport_retry()):
                    continue
                if isinstance(error, urllib.error.HTTPError):
                    code = "https-status"
                elif self._classify_transient and self._transient_transport(error):
                    code = "https-transient-read-failed"
                else:
                    code = "https-read-failed"
                raise Denied(code) from None


@contextmanager
def github_history_reader(repository, bearer):
    """Keep independent TLS connections for concurrent fixed-repository history reads."""
    require(type(repository) is str and REPOSITORY.fullmatch(repository), "https-origin-denied")
    require(type(bearer) is str and 0 < len(bearer) <= 16384
            and not any(c in bearer for c in "\r\n\x00"), "invalid-api-credential")
    context = ssl.create_default_context()
    connections = []
    connection_lock = threading.Lock()
    worker = threading.local()
    prefix = "/repos/" + repository
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "lit-incus-identity/1",
               "X-GitHub-Api-Version": "2022-11-28", "Authorization": "Bearer " + bearer}

    def read(path):
        require(type(path) is str and re.fullmatch(
            r"/(?:actions/runs/[1-9][0-9]*(?:/attempts/[1-9][0-9]*/jobs\?per_page=100&page=[1-9][0-9]*)?"
            r"|check-runs/[1-9][0-9]*|git/commits/[0-9a-f]{40})", path), "https-origin-denied")
        connection = getattr(worker, "connection", None)
        if connection is None:
            connection = http.client.HTTPSConnection(
                "api.github.com", timeout=HISTORY_HTTPS_TIMEOUT, context=context)
            worker.connection = connection
            with connection_lock:
                connections.append(connection)
        try:
            connection.request("GET", prefix + path, headers=headers)
            with connection.getresponse() as response:
                require(response.status not in {301, 302, 303, 307, 308}, "https-redirect-denied")
                require(response.status == 200, "https-status")
                raw = response.read(8388609)
                require(len(raw) <= 8388608, "https-body-limit")
            return decode_json(raw)
        except Denied:
            connection.close()
            raise
        except (OSError, http.client.HTTPException) as error:
            connection.close()
            code = "https-transient-read-failed" if HTTPSReader._transient_transport(error) else "https-read-failed"
            raise Denied(code) from None

    try:
        yield read
    finally:
        for connection in connections:
            connection.close()


@_diagnostic_step("native-assignment")
def verify_github_assignment(token, policy, *, audience, peer_uid, access_token, reader=None, clock=time.time):
    """Server-side entry: no caller-provided run, job, runner or JWKS snapshots.

    reader is an internal dependency for offline tests, never a request option.
    The root service supplies policy, audience/challenge and kernel peer UID.
    It must still consume its worker-bound challenge and replay ledger before
    any lease/TLS effect; this function alone never grants such authority.
    """
    assignment, _ = _read_assignment(token, policy, audience, peer_uid, access_token, reader, clock, workflow=False)
    return assignment


@_diagnostic_step("native-assignment")
def verify_github_workflow_assignment(token, policy, *, audience, peer_uid, access_token, reader=None, clock=time.time,
                                      queued_parent_retry_until=None):
    """Return the refreshed assignment and its commit-addressed workflow response."""
    return _read_assignment(token, policy, audience, peer_uid, access_token, reader, clock, workflow=True,
                            queued_parent_retry_until=queued_parent_retry_until)


def _read_assignment(token, policy, audience, peer_uid, access_token, reader, clock, *, workflow,
                     queued_parent_retry_until=None):
    http_retry_until = queued_parent_retry_until if workflow and type(queued_parent_retry_until) is int else None
    http_retried = False

    def require_http_retry_fresh():
        if http_retried:
            require(http_retry_until is not None and clock() < http_retry_until, "stale-observation")

    if reader is None and workflow:
        # A single identical GET may recover a provider-side 5xx within the
        # existing proof window. With no deadline, classify the status only.
        retry_available = threading.BoundedSemaphore()

        def claim_http_retry():
            nonlocal http_retried
            if (http_retry_until is None or clock() + 10 >= http_retry_until
                    or not retry_available.acquire(blocking=False)):
                return False
            http_retried = True
            return True

        reader = HTTPSReader(claim_assignment_http_retry=claim_http_retry)
    else:
        reader = reader or HTTPSReader()
    jwks = reader.read(JWKS_URL)
    require_http_retry_fresh()
    claims = verify_claims(token, jwks, policy, audience, int(clock()))
    if http_retry_until is not None:
        http_retry_until = min(http_retry_until, claims["exp"] - 31)
        require_http_retry_fresh()
    require(type(peer_uid) is int and peer_uid == policy.service_uid, "peer-uid")
    prefix = API + "/repos/" + policy.repository
    run_id = integer(claims["run_id"])
    run_url = prefix + "/actions/runs/" + str(run_id)

    def get(url):
        raw = reader.read(url, bearer=access_token)
        require_http_retry_fresh()
        return decode_json(raw)

    def joined_reads(urls):
        # Read-only independent endpoints, with all results joined before the
        # next validation phase. No response cache or background work survives.
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            tasks = [pool.submit(get, url) for url in urls]
            values, failures = [], []
            for task in tasks:
                try:
                    values.append(task.result())
                except Exception as error:
                    failures.append(error)
            if failures:
                raise failures[0]
        return values

    started = int(clock())
    run, first_page = joined_reads((run_url, run_url + "/attempts/1/jobs?per_page=100&page=1"))
    rows, total = [], None
    for page in range(1, 11):
        payload = first_page if page == 1 else get(run_url + "/attempts/1/jobs?per_page=100&page=" + str(page))
        count, batch = payload.get("total_count"), payload.get("jobs")
        require(type(count) is int and 0 <= count <= 1000 and type(batch) is list
                and len(batch) <= 100 and (total is None or count == total), "incomplete-job-inventory")
        total = count
        rows.extend(batch)
        require(len(rows) <= total, "incomplete-job-inventory")
        if len(rows) == total:
            break
        require(len(batch) == 100, "incomplete-job-inventory")
    require(total is not None and len(rows) == total, "incomplete-job-inventory")
    frame = {"run_attempt": 1, "total_count": total, "jobs": rows}
    retry_deadline = None
    remaining_retries = 2
    if type(queued_parent_retry_until) is int:
        retry_deadline = min(started + 10, claims["exp"] - 31, queued_parent_retry_until)

    def running_parent(parent, inventory, readback=None):
        nonlocal remaining_retries
        # GitHub can briefly show the parent as queued after its exact job has
        # started. The queued snapshot is never usable as an assignment proof.
        while retry_deadline is not None and type(parent) is dict and parent.get("status") == "queued":
            _assigned_job(claims, policy, parent, inventory, run_status="queued")
            require(remaining_retries > 0 and clock() + 1 < retry_deadline, "native-run-queued")
            time.sleep(1)
            require(clock() < retry_deadline, "stale-observation")
            remaining_retries -= 1
            if readback is None:
                parent = get(run_url)
            else:
                parent, inventory = readback()
        if remaining_retries < 2:
            require(clock() < retry_deadline, "stale-observation")
        return parent, inventory

    run, frame = running_parent(run, frame)
    first = verify_current_job(token, jwks, policy, audience=audience, peer_uid=peer_uid, run=run,
                               jobs=frame, observed_at=started, now=int(clock()))
    def current_assignment():
        current_job, current_run = joined_reads((prefix + "/actions/jobs/" + str(first.job_id), run_url))
        require(type(current_job.get("id")) is int and current_job["id"] == first.job_id, "native-job-readback")
        refreshed = [{**j} if j["id"] != first.job_id else current_job for j in rows]
        return current_run, {**frame, "jobs": refreshed}

    def refresh():
        # Re-read the actual joined job and run, not latest-attempt or a name match.
        try:
            current_run, current_frame = current_assignment()
            current_run, current_frame = running_parent(current_run, current_frame, readback=current_assignment)
            # Read the protected tip after the last run/job observation.
            branch = get(prefix + "/branches/main")
            require(branch.get("protected") is True and type(branch.get("commit")) is dict
                    and branch["commit"].get("sha") == policy.caller_sha, "current-protected-main")
            return verify_current_job(token, jwks, policy, audience=audience, peer_uid=peer_uid,
                                      run=current_run, jobs=current_frame,
                                      observed_at=started, now=int(clock()))
        except Denied as error:
            if retry_deadline is not None and str(error) == "native-run-mismatch":
                raise Denied("native-run-readback-mismatch") from None
            raise

    if not workflow:
        return refresh(), None
    # Only the commit-addressed file is immutable. Start its read after the
    # signed assignment is first verified and consume it only after refresh.
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=1) as pool:
        path = policy.workflow_path if type(policy) is FixedRunner01Policy else ".github/workflows/collection-ci.yml"
        pending = pool.submit(get, prefix + "/contents/" + path + "?ref=" + first.caller_sha)
        current = refresh()
        contents = pending.result()
        if remaining_retries < 2:
            require(clock() < retry_deadline, "stale-observation")
        require_http_retry_fresh()
        return current, contents
