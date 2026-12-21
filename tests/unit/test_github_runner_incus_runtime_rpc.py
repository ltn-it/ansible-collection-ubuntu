"""Runtimev2 real Unix framing, RSA/native fixture, Ledger and signed refresh.

Private fixtures model GitHub and unavailable kernel/network observations only;
no operating acceptance, native job, Podman or evidence-export qualification.
"""
from contextlib import ExitStack, nullcontext
import errno
import fcntl
import hashlib
import io
import tarfile
import json
import os
from dataclasses import replace
from pathlib import Path
import socket
import struct
import sys
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from test_github_runner_incus_ledger import validated_fixture_parent

import test_github_runner_incus_refresh as fixtures
import test_github_runner_incus_admission as admission_fixtures

FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))
import incus_runtime_client
from incus_lease_issuer import runtime_rpc, identity, ledger, preparation, engine_executor, engine_policy, root_session
from incus_lease_issuer.identity import Denied


class DerivedPreparationSessionTests(unittest.TestCase):
    def test_only_lock_entry_is_retried(self):
        session = object()
        busy = BlockingIOError(errno.EAGAIN, "preparation lock")
        with mock.patch.object(root_session, "_session", side_effect=[busy, nullcontext(session)]) as enter:
            with self.assertRaises(BlockingIOError):
                with runtime_rpc._derived_preparation_session("path", "digest", int(time.time()) + 60) as selected:
                    self.assertIs(selected, session)
                    raise busy
        self.assertEqual(enter.call_args_list, [mock.call("path", "digest")] * 2)

    def test_expired_challenge_never_waits_for_a_busy_lock(self):
        busy = BlockingIOError(errno.EAGAIN, "preparation lock")
        with mock.patch.object(root_session, "_session", side_effect=busy) as enter:
            with self.assertRaises(BlockingIOError):
                with runtime_rpc._derived_preparation_session("path", "digest", int(time.time()) - 1):
                    self.fail("acquired a busy lock")
        enter.assert_called_once_with("path", "digest")


def frame(value):
    raw = json.dumps(value, separators=(",", ":")).encode()
    return struct.pack("!I", len(raw)) + raw


def receive(connected):
    def exact(count):
        raw = bytearray()
        while len(raw) < count:
            part = connected.recv(count-len(raw))
            if not part:
                raise AssertionError("unexpected response EOF")
            raw.extend(part)
        return bytes(raw)
    return json.loads(exact(struct.unpack("!I", exact(4))[0]))


class RuntimeGuardTests(unittest.TestCase):
    def test_observer_operation_matches_the_selected_cell_before_dispatch(self):
        from incus_lease_issuer import run_factory

        rpc = runtime_rpc.BootstrapRuntimeRPC("/private/bootstrap", "5" * 64)
        cells = {"profile": {"kind": "business"}, "approved": {"kind": "operating"}}
        bootstrap = SimpleNamespace(value={"cells": cells, "operating_continuation": {
            "schema": 57, "closed_operating_result": {"sha256": "f" * 64}}})
        with (mock.patch.object(runtime_rpc.admission, "_socket"),
              mock.patch.object(runtime_rpc, "_read") as read,
              mock.patch.object(runtime_rpc, "_write"),
              mock.patch.object(run_factory, "load_bootstrap", return_value=bootstrap),
              mock.patch.object(rpc, "_observe", return_value={"dispatched": True}) as observe):
            for cell in ("approved", "profile", "unknown"):
                for operation in ("observe-profile", "observe-operating"):
                    for fields in ({}, {"closure_handoff": True}, {"closure_lease_id": "a" * 32}):
                        with self.subTest(cell=cell, operation=operation, fields=fields):
                            read.return_value = {"schema": 2, "cell": cell, "operation": operation, **fields}
                            observe.reset_mock()
                            reply = rpc.handle(object())
                            if ((cell == "profile" and operation == "observe-profile")
                                    or (cell == "approved" and operation == "observe-operating" and fields)):
                                self.assertEqual(reply, {"dispatched": True})
                                observe.assert_called_once()
                            else:
                                self.assertEqual(reply["disposition"], "denied-before-intent")
                                observe.assert_not_called()

    def test_root_no_caller_registry_transport_or_claim_hooks(self):
        with mock.patch.object(os, "geteuid", return_value=2101):
            with self.assertRaisesRegex(Denied, "runtime-root-required"):
                runtime_rpc.RuntimeRPC(None, None)
        for override in ({"worker": {}}, {"registry": {}}, {"reader": object()}, {"qualified": True}):
            with self.assertRaises(TypeError):
                runtime_rpc.RuntimeRPC(None, None, **override)

    def test_strict_selector_duplicates_schema_and_command_fields(self):
        for raw in (b'{"schema":2,"schema":2,"cell":"approved","operation":"status"}',
                    b'{"schema":true,"cell":"approved","operation":"status"}',
                    b'{"schema":2,"cell":"approved","operation":"status","command":"sh"}',
                    b'{"schema":2,"cell":"../approved","operation":"run"}'):
            with self.subTest(raw=raw), admission_fixtures._pair() as (server, client):
                client.sendall(struct.pack("!I", len(raw)) + raw)
                with self.assertRaises(Denied):
                    runtime_rpc._selector(server)

    def test_auth_operation_nonce_and_trailing_bytes_are_exact(self):
        body = {"schema": 2, "operation": "status", "nonce": "a"*64,
                "token": "synthetic-oidc", "api_token": "synthetic-api", "lease_id": "b"*32}
        for change, tail in (({"operation": "cancel"}, b""), ({"nonce": "c"*64}, b""), ({}, b"x")):
            with admission_fixtures._pair() as (server, client):
                client.sendall(frame({**body, **change}) + tail)
                client.shutdown(socket.SHUT_WR)
                with self.assertRaises(Denied):
                    runtime_rpc._authentication(server, "status", "a"*64, 1)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.RootRefreshTests.setUpClass()

    def setUp(self):
        self.fixture = fixtures.RootRefreshTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.store, self.lease = self.fixture.store, self.fixture.lease
        self.config = self.fixture.io.root / "runtime-v2.json"
        descriptor = identity.decode_json(self.fixture.io.prepared.engine_descriptor_bytes)
        self.value = {"schema": 2, "registry_path": self.fixture.registry.path,
            "registry_sha256": self.fixture.registry.sha256,
            "preparation_config_path": str(self.fixture.io.config), "preparation_config_sha256": self.fixture.io.sha,
            "authentication_timeout_seconds": 5, "initial_transition_timeout_seconds": 60,
            "heartbeat_lead_seconds": 30, "cleanup_timeout_seconds": 60,
            "capture": {**descriptor["capture"], "max_total_evidence_bytes": 1048576,
                        "max_members": 100, "max_member_bytes": 1048576}}
        self.sequence = 0
        self.seal()

    def seal(self):
        raw = engine_policy._canonical(self.value)
        self.config.write_bytes(raw)
        self.config.chmod(0o600)
        self.sha = hashlib.sha256(raw).hexdigest()
        self.rpc = runtime_rpc.RuntimeRPC(str(self.config), self.sha)

    def test_profile_observer_waits_for_watchdog_ledger_close(self):
        from incus_lease_issuer import operating_custody, run_factory, signed_context

        read = self.store.read
        open_ledger = ledger.Ledger
        challenge_wrapped = run_factory.challenge_bootstrap
        record = read(self.lease)
        original = record["identity"]
        origin = {key: original[key] for key in ("run_id", "job_id", "check_run_id")}
        origin.update(source_sha=original["caller_sha"], reusable_sha=original["reusable_sha"])
        who = SimpleNamespace(run_id=origin["run_id"], job_id=origin["job_id"] + 1,
                              check_run_id=origin["check_run_id"] + 1, caller_sha=origin["source_sha"],
                              reusable_sha=origin["reusable_sha"])
        bootstrap = SimpleNamespace(value={"runtime": {"authentication_timeout_seconds": 5},
                                           "cells": {"approved": {"kind": "operating"}},
                                           "operating_continuation": {"schema": 57}})
        proof = SimpleNamespace(policy=object())
        config = SimpleNamespace(runtime_config_path=str(self.config), runtime_config_sha256=self.sha)
        selected = SimpleNamespace(ledger_path=str(self.store.path), cell_sha256=record["cell_sha256"])
        key = SimpleNamespace(signing_key_path="key", signing_public_key=b"key")
        runtime = SimpleNamespace(_registry=SimpleNamespace(select=lambda _: selected), _check=lambda: key)
        owner = os.open(self.store.path / "lock", os.O_RDONLY)
        self.addCleanup(os.close, owner)
        closed = False
        waits = []

        def lock_for_watchdog(*_):
            fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def release_after_collision(seconds):
            nonlocal closed
            self.assertGreater(seconds, 0)
            waits.append(seconds)
            fcntl.flock(owner, fcntl.LOCK_UN)
            closed = True

        def read_during_close(lease_id):
            current = read(lease_id)
            return {**current, "state": "closed"} if closed else current

        signer = mock.Mock()
        auth = {"nonce": "4" * 64, "token": "token", "api_token": "api-token"}
        with (
            mock.patch.object(run_factory, "challenge_bootstrap", return_value={"nonce": auth["nonce"]}),
            mock.patch.object(runtime_rpc, "_authentication", side_effect=lambda *args: auth.copy()),
            mock.patch.object(runtime_rpc, "_write"),
            mock.patch.object(run_factory, "verify_bootstrap_native", return_value=proof),
            mock.patch.object(run_factory, "find_existing_configuration", return_value=config) as locate,
            mock.patch.object(run_factory, "read_configuration_origin", return_value=origin),
            mock.patch.object(run_factory, "require_bootstrap_observer_reader", return_value=(None, who, 60)) as reader,
            mock.patch.object(run_factory, "require_bootstrap_native", return_value=(None, who, 30)) as final_native,
            mock.patch.object(runtime_rpc, "RuntimeRPC", return_value=runtime),
            mock.patch.object(ledger, "Ledger", return_value=nullcontext(self.store)),
            mock.patch.object(self.store, "read", side_effect=read_during_close) as read_store,
            mock.patch.object(operating_custody, "observe_native_terminal", return_value=object()) as observe_terminal,
            mock.patch.object(self.store, "bind_native_terminal", side_effect=lock_for_watchdog) as bind_terminal,
            mock.patch.object(signed_context, "RootSigner", return_value=signer),
            mock.patch.object(runtime_rpc.time, "sleep", side_effect=release_after_collision),
        ):
            outcome = runtime_rpc.BootstrapRuntimeRPC("/private/bootstrap", "5" * 64)._observe(
                object(), bootstrap, "approved", "observe-profile")
            self.assertEqual(len(waits), 1)
            self.assertEqual(outcome["type"], "final-receipt")
            final_native.assert_called_once()
            signer.issue_final_receipt.assert_called_once_with(runtime._registry, "approved", self.store, self.lease)

            for check in (reader, final_native, signer.issue_final_receipt):
                check.reset_mock()
            read_store.side_effect = lambda _: {**record, "native_terminal": {"conclusion": "success"},
                "upload_verification": {"state": "verified"}, "upload_transport": {"state": "verified"}}
            handoff = runtime_rpc.BootstrapRuntimeRPC("/private/bootstrap", "5" * 64)._observe(
                object(), bootstrap, "approved", "observe-profile", allow_closure_handoff=True)
            self.assertEqual(reader.call_count, 2)
            final_native.assert_not_called()
            signer.issue_final_receipt.assert_not_called()
            read_store.side_effect = lambda _: {**record, "state": "closed",
                "native_terminal": {"conclusion": "success"}, "upload_verification": {"state": "verified"},
                "upload_transport": {"state": "verified"}}
            with mock.patch.object(self.store, "bind_native_terminal") as bind:
                rpc = runtime_rpc.BootstrapRuntimeRPC("/private/bootstrap", "5" * 64)
                with self.assertRaisesRegex(identity.Denied, "runtime-observer-original-lease"):
                    rpc._observe(object(), bootstrap, "approved", "observe-profile", closure_lease_id="a" * 32)
                final_native.assert_not_called()
                signer.issue_final_receipt.assert_not_called()
                final_native.side_effect = identity.Denied("bootstrap-native-proof")
                with self.assertRaisesRegex(identity.Denied, "bootstrap-native-proof"):
                    rpc._observe(object(), bootstrap, "approved", "observe-profile", closure_lease_id=self.lease)
                signer.issue_final_receipt.assert_not_called()
                final_native.side_effect = None
                finished = rpc._observe(object(), bootstrap, "approved", "observe-profile", closure_lease_id=self.lease)
                self.assertEqual(finished["type"], "final-receipt")
                locate.assert_called_with(bootstrap, "approved", proof, closure_read_only=True)
                bind.assert_not_called()
            signer.issue_final_receipt.assert_called_once()

            # A successful operating execution has no quality upload. Two
            # independent origin scans in one token exceeded its lifetime.
            done = {**record, "state": "closed", "native_terminal": {"conclusion": "success"}}
            read_store.side_effect = lambda _: done
            final_native.reset_mock()
            with ExitStack() as operating:
                bind = operating.enter_context(mock.patch.object(self.store, "bind_native_terminal"))
                policy = operating.enter_context(mock.patch.object(
                    self.store, "read_policy", return_value={"retention_seconds": 0}))
                receipt = operating.enter_context(mock.patch.object(
                    runtime_rpc, "_operating_closed_receipt", return_value={"state": "closed", "lease_id": self.lease}))
                pending = rpc._observe(object(), bootstrap, "approved", "observe-operating",
                                       allow_closure_handoff=True)
                self.assertEqual(pending, {"schema": 2, "type": "observer-pending",
                    "operation": "observe-operating", "cell": "approved", "lease_id": self.lease})
                locate.assert_called_with(bootstrap, "approved", proof, closure_read_only=False)
                final_native.assert_not_called()
                receipt.assert_not_called()
                # The watchdog can bind the original success and remove the fence
                # during the first catalogue lookup. Only the second connection
                # may return evidence, after a fresh full check on the closed cell.
                next_bootstrap = SimpleNamespace(value=bootstrap.value | {
                    "operating_continuation": {"schema": 57, "closed_operating_result": {"sha256": "f" * 64}}})
                unsplit = {"schema": 2, "cell": "approved", "operation": "observe-operating"}
                with (mock.patch.object(runtime_rpc.admission, "_socket"),
                      mock.patch.object(runtime_rpc, "_read", return_value=unsplit),
                      mock.patch.object(run_factory, "load_bootstrap", return_value=next_bootstrap),
                      mock.patch.object(run_factory, "challenge_bootstrap") as challenge):
                    denied = rpc.handle(object())
                    challenge.assert_not_called()
                    self.assertEqual(denied["disposition"], "denied-before-intent")
                    bind.assert_not_called()
                    receipt.assert_not_called()

                def locate_during_removal(*args, closure_read_only):
                    if not closure_read_only:
                        raise identity.Denied("continuation-twelfth-host-fence-read-drift")
                    return config

                with mock.patch.object(run_factory, "find_existing_configuration",
                                       side_effect=locate_during_removal):
                    pending_record = {**record, "state": "prepared"}
                    pending_record.pop("native_terminal", None)
                    observed = {**done, "state": "retained"}
                    read_store.side_effect = [pending_record, pending_record, observed, observed, observed]
                    observe_terminal.reset_mock()
                    with (mock.patch.object(runtime_rpc.admission, "_socket"),
                          mock.patch.object(runtime_rpc, "_read", return_value=unsplit | {"closure_handoff": True}),
                          mock.patch.object(run_factory, "load_bootstrap", return_value=next_bootstrap)):
                        result = rpc.handle(object())
                    self.assertEqual(result, pending)
                    observe_terminal.assert_not_called()
                    bind.assert_not_called()
                    final_native.assert_not_called()
                    receipt.assert_not_called()
                    read_store.side_effect = lambda _: observed | {"effects": {"effect": {"state": "unknown"}}}
                    with self.assertRaisesRegex(identity.Denied, "runtime-observer-cleanup-unknown"):
                        rpc._observe(object(), next_bootstrap, "approved", "observe-operating",
                                     allow_closure_handoff=True)
                    read_store.side_effect = lambda _: pending_record
                    with (mock.patch.object(runtime_rpc.time, "monotonic", return_value=0) as clock,
                          mock.patch.object(runtime_rpc.time, "sleep", side_effect=lambda _: setattr(clock, "return_value", 61))):
                        with self.assertRaisesRegex(identity.Denied, "runtime-observer-wait-held"):
                            rpc._observe(object(), next_bootstrap, "approved", "observe-operating",
                                         allow_closure_handoff=True)
                    for terminal in ({"conclusion": "failure"}, {}):
                        read_store.side_effect = lambda _: observed | {"native_terminal": terminal}
                        with self.assertRaisesRegex(identity.Denied, "runtime-observer-closure-binding"):
                            rpc._observe(object(), next_bootstrap, "approved", "observe-operating",
                                         allow_closure_handoff=True)
                    read_store.side_effect = lambda _: observed
                    policy.return_value = {"retention_seconds": 14400}
                    with self.assertRaisesRegex(identity.Denied, "runtime-observer-closure-binding"):
                        rpc._observe(object(), next_bootstrap, "approved", "observe-operating",
                                     allow_closure_handoff=True)
                    policy.return_value = {"retention_seconds": 0}
                    read_store.side_effect = lambda _: done
                    final_native.side_effect = identity.Denied("bootstrap-native-expired")
                    with self.assertRaisesRegex(identity.Denied, "bootstrap-native-expired"):
                        rpc._observe(object(), next_bootstrap, "approved", "observe-operating",
                                     closure_lease_id=self.lease)
                    final_native.assert_called_once()
                    final_native.reset_mock()
                    final_native.side_effect = None
                    with (mock.patch.object(runtime_rpc.admission, "_socket"),
                          mock.patch.object(runtime_rpc, "_read", return_value=unsplit | {"closure_lease_id": self.lease}),
                          mock.patch.object(run_factory, "load_bootstrap", return_value=next_bootstrap)):
                        finished = rpc.handle(object())
                    self.assertEqual(finished["type"], "operating-receipt")
                    final_native.assert_called_once()
                    final_native.reset_mock()
                    receipt.reset_mock()
                    bind.assert_not_called()
                old = SimpleNamespace(value=bootstrap.value | {"operating_continuation": {"schema": 56}})
                for source, seconds in ((old, 0), (bootstrap, 14400)):
                    policy.return_value = {"retention_seconds": seconds}
                    with self.assertRaisesRegex(identity.Denied, "runtime-observer-closure-binding"):
                        rpc._observe(object(), source, "approved", "observe-operating", closure_lease_id=self.lease)
                policy.return_value = {"retention_seconds": 0}
                for change in ({"native_terminal": {"conclusion": "failure"}}, {"native_terminal": {}}):
                    read_store.side_effect = lambda _: done | change
                    with self.assertRaises(identity.Denied):
                        rpc._observe(object(), bootstrap, "approved", "observe-operating", closure_lease_id=self.lease)
                read_store.side_effect = lambda _: done
                with self.assertRaises(identity.Denied):
                    rpc._observe(object(), bootstrap, "approved", "observe-operating", closure_lease_id="a" * 32)
                receipt.assert_not_called()
                final_native.side_effect = identity.Denied("bootstrap-native-expired")
                with self.assertRaises(identity.Denied):
                    rpc._observe(object(), bootstrap, "approved", "observe-operating", closure_lease_id=self.lease)
                final_native.side_effect = None
                message = {"schema": 2, "cell": "approved", "operation": "observe-operating",
                           "closure_lease_id": self.lease}
                operating.enter_context(mock.patch.object(runtime_rpc.admission, "_socket"))
                operating.enter_context(mock.patch.object(runtime_rpc, "_read", return_value=message))
                load = operating.enter_context(mock.patch.object(
                    run_factory, "load_bootstrap", side_effect=[identity.Denied("ledger-busy"), bootstrap]))
                finished = rpc.handle(object())
                self.assertEqual(load.call_count, 2)
                self.assertEqual(finished["type"], "operating-receipt")
                self.assertEqual(final_native.call_count, 2)
                locate.assert_called_with(bootstrap, "approved", proof, closure_read_only=True)
                bind.assert_not_called()
            read_store.side_effect = lambda _: {**done, "upload_verification": {"state": "verified"},
                                                "upload_transport": {"state": "verified"}}

            def read_closed(store, lease_id):
                return {**read_backend(store, lease_id), "state": "closed",
                        "native_terminal": {"conclusion": "success"}, "upload_verification": {"state": "verified"},
                        "upload_transport": {"state": "verified"}}

            read_backend = open_ledger.read
            waits.clear()
            with (mock.patch.object(ledger, "Ledger", side_effect=open_ledger) as open_store,
                  mock.patch.object(open_ledger, "read", autospec=True, side_effect=read_closed),
                  mock.patch.object(open_ledger, "bind_native_terminal") as bind):
                lock_for_watchdog()
                result = rpc._observe(object(), bootstrap, "approved", "observe-profile", closure_lease_id=self.lease)
                self.assertEqual(result["type"], "final-receipt")
                self.assertEqual((len(waits), open_store.call_count), (1, 2))
                bind.assert_not_called()

            waits.clear()
            lease_ids = self.store.lease_ids

            def concurrent_selection():
                if not waits:
                    lock_for_watchdog()
                return lease_ids()

            with (mock.patch.object(self.store, "lease_ids", side_effect=concurrent_selection),
                  mock.patch.object(self.store, "bind_native_terminal") as bind):
                result = rpc._observe(object(), bootstrap, "approved", "observe-profile", closure_lease_id=self.lease)
                self.assertEqual(result["type"], "final-receipt")
                self.assertEqual(len(waits), 1)
                bind.assert_not_called()
            # A competing watchdog can acquire the exclusive lock between
            # the original-terminal check, its native read, and the bind.
            waits.clear()
            read_store.side_effect = read_during_close
            bind_terminal.reset_mock()
            observe_terminal.reset_mock()

            def native_after_contention(*_args, **_kwargs):
                if not waits:
                    lock_for_watchdog()
                read(self.lease)
                return object()

            def bind_after_contention(*_args):
                if len(waits) == 1:
                    lock_for_watchdog()
                    return bind_backend(self.lease, object())

            bind_backend = open_ledger.bind_native_terminal.__get__(self.store)
            observe_terminal.side_effect = native_after_contention
            bind_terminal.side_effect = bind_after_contention
            result = rpc._observe(object(), bootstrap, "approved", "observe-profile")
            self.assertEqual(result["type"], "final-receipt")
            self.assertEqual(len(waits), 2)
            self.assertEqual((observe_terminal.call_count, bind_terminal.call_count), (3, 2))

            waits.clear()
            def read_closed_for_handoff(_):
                return {**record, "state": "closed", "native_terminal": {"conclusion": "success"},
                        "upload_verification": {"state": "verified"}, "upload_transport": {"state": "verified"}}

            read_store.side_effect = read_closed_for_handoff
            before_nonces = len(self.store._load()["challenges"])
            # Recover the unwrapped factory via a scoped patch, using its
            # real boot challenge, Ledger and separately held filesystem lock.
            bootstrap.value.update(ledger_path=str(self.store.path), cells={"approved": {}})
            with ExitStack() as challenge_stack:
                challenge_stack.enter_context(mock.patch.object(ledger, "Ledger", side_effect=open_ledger))
                challenge_stack.enter_context(mock.patch.object(open_ledger, "read", autospec=True,
                    side_effect=lambda _store, identifier: read_closed_for_handoff(identifier)))
                challenge_stack.enter_context(mock.patch.object(run_factory, "_controls"))
                challenge_stack.enter_context(mock.patch.object(run_factory, "_worker", return_value=self.fixture.worker))
                challenge_stack.enter_context(mock.patch.object(run_factory, "challenge_bootstrap", new=challenge_wrapped))
                frames = challenge_stack.enter_context(mock.patch.object(runtime_rpc, "_write"))
                lock_for_watchdog()
                result = rpc._observe(object(), bootstrap, "approved", "observe-profile", closure_lease_id=self.lease)
                self.assertEqual(result["type"], "final-receipt")
                self.assertEqual((len(waits), len(self.store._load()["challenges"]) - before_nonces), (1, 1))

                waits.clear()
                lock_for_watchdog()
                nonce = frames.call_args_list[0].args[1]["nonce"]
                proof = run_factory._challenge(SimpleNamespace(purpose="observer", ledger_path=str(self.store.path)),
                                               nonce, self.fixture.worker)
                self.assertEqual(proof["nonce"], nonce)
                self.assertEqual((len(waits), len(self.store._load()["challenges"]) - before_nonces), (1, 1))
            waits.clear()
            signer.issue_final_receipt.reset_mock()

            def read_before_signing(*_args):
                if not waits:
                    lock_for_watchdog()
                return read(self.lease)

            signer.issue_final_receipt.side_effect = read_before_signing
            result = rpc._observe(object(), bootstrap, "approved", "observe-profile", closure_lease_id=self.lease)
            self.assertEqual(result["type"], "final-receipt")
            self.assertEqual((len(waits), signer.issue_final_receipt.call_count), (1, 2))
        self.assertEqual(handoff, {"schema": 2, "type": "observer-pending", "operation": "observe-profile",
                                   "cell": "approved", "lease_id": self.lease})

    def invoke(self, operation, *, wrong_nonce=False, wrong_operation=False, selector="approved", token_changes=None):
        replies, errors = [], []
        self.sequence += 1
        def client_job(client):
            try:
                client.settimeout(5)
                client.sendall(frame({"schema": 2, "cell": selector, "operation": operation}))
                challenge = receive(client)
                replies.append(challenge)
                if challenge["type"] != "challenge":
                    return
                now = int(time.time())
                self.fixture.native.claims.update(aud=challenge["audience"], jti="runtime-rpc-"+str(self.sequence),
                                                 iat=now, nbf=now, exp=now+400)
                if token_changes:
                    self.fixture.native.claims.update(token_changes)
                body = {"schema": 2, "operation": "recover" if wrong_operation else operation,
                        "nonce": "0"*64 if wrong_nonce else challenge["nonce"],
                        "token": self.fixture.native.token(), "api_token": "synthetic-job-github-token"}
                if operation in {"heartbeat", "status", "cancel"}:
                    body["lease_id"] = self.lease
                client.sendall(frame(body))
                client.shutdown(socket.SHUT_WR)
                replies.append(receive(client))
            except BaseException as error:
                errors.append(type(error).__name__)
        with admission_fixtures._pair() as (server, client):
            thread = threading.Thread(target=client_job, args=(client,))
            thread.start()
            try:
                result = self.rpc.handle(server)
            finally:
                thread.join(7)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(replies[-1], result)
        return result, replies

    def test_actual_nonrenewing_status_keeps_authorization_effects_and_context(self):
        before = self.store.read(self.lease)
        old = self.fixture.context.joinpath("binding.json").read_bytes()
        result, replies = self.invoke("status")
        self.assertEqual(result["type"], "result")
        self.assertEqual(result["operation"], "status")
        self.assertEqual(len(replies), 2)
        after = self.store.read(self.lease)
        self.assertEqual(after, before)  # Nonce/JTI consumed globally, lease unchanged.
        self.assertEqual(self.fixture.context.joinpath("binding.json").read_bytes(), old)

    def test_actual_recover_returns_original_lease_without_auth_append_or_exit_guess(self):
        before = self.store.read(self.lease)
        result, _ = self.invoke("recover")
        self.assertEqual(result["type"], "terminal")
        self.assertEqual(result["operation"], "recover")
        self.assertEqual(result["lease_id"], self.lease)
        self.assertEqual(result["exit"], {"kind": "unknown", "code": None, "signal": None})
        self.assertEqual(result["capture"], {"state": "unknown", "receipt_sha256": None})
        self.assertEqual(self.store.read(self.lease), before)

    def test_heartbeat_actual_native_proof_publishes_then_renews_once(self):
        self.value["authentication_timeout_seconds"] = 20
        self.seal()
        before = self.store.read(self.lease)
        worker_reads = []
        tick = time.monotonic()

        def collect(*_):
            worker_reads.append(self.fixture.worker)
            return self.fixture.worker

        def monotonic():
            # Standalone RPC has the initial challenge read plus three reads
            # in the heartbeat verification. Model the last one taking >5s.
            return tick + (6 if len(worker_reads) >= 4 else 0)

        fake_time = mock.Mock(wraps=time)
        fake_time.monotonic.side_effect = monotonic
        with self.fixture.kernel(), mock.patch.object(runtime_rpc.admission, "time", fake_time), \
             mock.patch.object(runtime_rpc.admission, "_worker", side_effect=collect):
            result, _ = self.invoke("heartbeat")
        self.assertGreaterEqual(len(worker_reads), 4)
        self.assertEqual(result["type"], "result")
        self.assertEqual(result["operation"], "heartbeat")
        after = self.store.read(self.lease)
        self.assertEqual(len(after["authorizations"]), len(before["authorizations"])+1)
        self.assertEqual(after["expires_at"], before["expires_at"])
        self.assertEqual(len(self.fixture.nft_calls), 1)
        renewals = [row for row in after["effects"].values() if row["operation"] == "fence-renew"]
        self.assertEqual(len(renewals), 1)
        self.assertEqual(renewals[0]["state"], "verified")
        self.assertIn("fence_authorization", renewals[0])
        self.assertEqual(renewals[0]["host_api_authorization"]["authorization_sha256"],
                         ledger.digest(after["authorizations"][-1]))
        self.assertEqual(len(self.fixture.host_sends), 2)  # Maintenance baseline + paired actual grant.

    def _invoke_with_busy_ledger(self, operation, *, held, blocked, release):
        lock_path = self.store.path / "lock"
        lock_identity = lock_path.stat()
        flock = fcntl.flock
        attempts = []

        with lock_path.open("rb") as owner:
            acquire = runtime_rpc._open_runtime_challenge

            def start_contention(*args, **kwargs):
                flock(owner, held | fcntl.LOCK_NB)
                return acquire(*args, **kwargs)

            def observe(fd, flags):
                try:
                    return flock(fd, flags)
                except BlockingIOError:
                    if os.path.samestat(lock_identity, os.fstat(fd)):
                        self.assertEqual(flags, blocked | fcntl.LOCK_NB)
                        attempts.append(flags)
                        if release:
                            flock(owner, fcntl.LOCK_UN)
                    raise

            with self.fixture.kernel(), mock.patch.object(fcntl, "flock", side_effect=observe), \
                 mock.patch.object(runtime_rpc, "_open_runtime_challenge", side_effect=start_contention):
                result, replies = self.invoke(operation)
        return result, replies, attempts

    def test_native_heartbeat_waits_for_preparation_lock_after_observation(self):
        self.value["authentication_timeout_seconds"] = 20
        self.seal()
        before = self.store.read(self.lease)
        lock_path = Path(self.fixture.fence.config.lock_path)
        lock_identity = lock_path.stat()
        flock = fcntl.flock
        authenticate = runtime_rpc.admission._observe_runtime_heartbeat
        observation = None
        release_at = None
        conflicts = []

        with lock_path.open("rb") as owner:
            def hold_after_native_observation(*args, **kwargs):
                nonlocal observation, release_at
                observation = authenticate(*args, **kwargs)
                flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
                release_at = time.monotonic() + 2.5
                return observation

            def observe_lock(fd, flags):
                if release_at is None or not os.path.samestat(lock_identity, os.fstat(fd)):
                    return flock(fd, flags)
                if time.monotonic() >= release_at:
                    flock(owner, fcntl.LOCK_UN)
                try:
                    return flock(fd, flags)
                except BlockingIOError:
                    conflicts.append(flags)
                    raise

            with (
                self.fixture.kernel(),
                mock.patch.object(fcntl, "flock", side_effect=observe_lock),
                mock.patch.object(runtime_rpc.admission, "_observe_runtime_heartbeat",
                                  side_effect=hold_after_native_observation) as authenticate_once,
            ):
                result, replies = self.invoke("heartbeat")

        self.assertIsNotNone(observation)
        authenticate_once.assert_called_once()
        self.assertTrue(conflicts, "the heartbeat must encounter the actual held preparation lock")
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "result"])
        self.assertEqual(result["operation"], "heartbeat")
        after = self.store.read(self.lease)
        self.assertEqual(after["expires_at"], before["expires_at"])
        self.assertEqual(after["authorizations"][:-1], before["authorizations"])
        self.assertEqual(len(after["authorizations"]), len(before["authorizations"]) + 1)
        self.assertCountEqual(
            [(effect["operation"], effect["state"]) for key, effect in after["effects"].items()
             if key not in before["effects"]],
            [("context-refresh", "verified"), ("fence-renew", "verified")],
        )

    def _assert_heartbeat_recovers_from_busy_acquisition(self, held, blocked):
        self.value["authentication_timeout_seconds"] = 20
        self.seal()
        before = self.store.read(self.lease)
        with self.store._transaction(read_only=True) as state:
            previous_nonces = set(state["challenges"])
        result, replies, attempts = self._invoke_with_busy_ledger(
            "heartbeat", held=held, blocked=blocked, release=True)
        self.assertEqual(attempts, [blocked | fcntl.LOCK_NB])
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "result"])
        self.assertEqual(result["operation"], "heartbeat")
        with self.store._transaction(read_only=True) as state:
            self.assertEqual(set(state["challenges"]) - previous_nonces, {ledger.digest(replies[0]["nonce"])})
        after = self.store.read(self.lease)
        self.assertEqual(len(after["authorizations"]), len(before["authorizations"]) + 1)
        self.assertEqual(after["expires_at"], before["expires_at"])

    def test_heartbeat_retries_busy_ledger_open_before_renewing_once(self):
        self._assert_heartbeat_recovers_from_busy_acquisition(fcntl.LOCK_EX, fcntl.LOCK_SH)

    def test_heartbeat_retries_busy_challenge_before_renewing_once(self):
        self._assert_heartbeat_recovers_from_busy_acquisition(fcntl.LOCK_SH, fcntl.LOCK_EX)

    def test_heartbeat_denies_persistent_busy_ledger_before_issuing_challenge(self):
        original = (self.store.path / "state.json").read_bytes()
        result, replies, attempts = self._invoke_with_busy_ledger(
            "heartbeat", held=fcntl.LOCK_SH, blocked=fcntl.LOCK_EX, release=False)
        self.assertGreater(len(attempts), 1)
        self.assertEqual([reply["type"] for reply in replies], ["failure"])
        self.assertEqual(result["disposition"], "denied-before-intent")
        self.assertEqual((self.store.path / "state.json").read_bytes(), original)
        self.assertEqual(self.fixture.nft_calls, [])

    def test_running_engine_read_waits_for_the_actual_heartbeat_challenge_writer(self):
        self.value["authentication_timeout_seconds"] = 20
        self.seal()
        before = self.store.read(self.lease)
        lock_identity = (self.store.path / "lock").stat()
        flock = fcntl.flock
        blocked = threading.Event()
        records, errors = [], []

        def read_lease():
            try:
                records.append(engine_executor._read_original_lease(self.store, self.lease))
            except BaseException as error:
                errors.append(error)

        reader = threading.Thread(target=read_lease)
        authenticate = runtime_rpc._authentication

        def observe(fd, flags):
            same = os.path.samestat(lock_identity, os.fstat(fd))
            try:
                acquired = flock(fd, flags)
            except BlockingIOError:
                if same and threading.current_thread() is reader:
                    blocked.set()
                raise
            if same and flags == fcntl.LOCK_EX | fcntl.LOCK_NB and reader.ident is None:
                reader.start()
                self.assertTrue(blocked.wait(1))
            return acquired

        def authenticate_after_contended_read(*args):
            # Keep the induced collision at the challenge write. The next
            # phase separately authenticates the unchanged original request.
            reader.join(1)
            self.assertFalse(reader.is_alive())
            return authenticate(*args)

        try:
            with self.fixture.kernel(), mock.patch.object(fcntl, "flock", side_effect=observe), \
                 mock.patch.object(runtime_rpc, "_authentication", side_effect=authenticate_after_contended_read):
                result, replies = self.invoke("heartbeat")
        finally:
            if reader.ident is not None:
                reader.join(2)
        self.assertFalse(reader.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["expires_at"], before["expires_at"])
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "result"])
        self.assertEqual(result["operation"], "heartbeat")
        self.assertEqual(len(self.store.read(self.lease)["authorizations"]), len(before["authorizations"]) + 1)

    def test_status_does_not_retry_busy_challenge(self):
        original = (self.store.path / "state.json").read_bytes()
        result, replies, attempts = self._invoke_with_busy_ledger(
            "status", held=fcntl.LOCK_SH, blocked=fcntl.LOCK_EX, release=True)
        self.assertEqual(attempts, [fcntl.LOCK_EX | fcntl.LOCK_NB])
        self.assertEqual([reply["type"] for reply in replies], ["failure"])
        self.assertEqual(result["disposition"], "denied-before-intent")
        self.assertEqual((self.store.path / "state.json").read_bytes(), original)

    def _heartbeat_with_pre_consume_lock(self, *, release, expire=False):
        self.value["authentication_timeout_seconds"] = 20
        self.seal()
        before = self.store.read(self.lease)
        lock_path = self.store.path / "lock"
        lock_identity = lock_path.stat()
        flock = fcntl.flock
        finish = runtime_rpc.admission._finish_runtime_heartbeat
        proofs, conflicts = [], []
        mock_time = mock.Mock(wraps=time)
        mock_time.monotonic.side_effect = (
            lambda: proofs[0].until if expire and conflicts else time.monotonic()
        )

        with lock_path.open("rb") as owner:
            def hold_after_finish(*args):
                proof = finish(*args)
                proofs.append(proof)
                flock(owner, fcntl.LOCK_SH | fcntl.LOCK_NB)
                return proof

            def observe(fd, flags):
                try:
                    return flock(fd, flags)
                except BlockingIOError:
                    if proofs and flags == fcntl.LOCK_EX | fcntl.LOCK_NB and os.path.samestat(
                        lock_identity, os.fstat(fd)
                    ):
                        conflicts.append(flags)
                        if release:
                            flock(owner, fcntl.LOCK_UN)
                    raise

            with (
                self.fixture.kernel(),
                mock.patch.object(fcntl, "flock", side_effect=observe),
                mock.patch.object(runtime_rpc.admission, "time", mock_time),
                mock.patch.object(runtime_rpc.admission, "_finish_runtime_heartbeat", side_effect=hold_after_finish),
                mock.patch.object(runtime_rpc.admission, "_consume_runtime_heartbeat",
                                  wraps=runtime_rpc.admission._consume_runtime_heartbeat) as consume,
            ):
                result, replies = self.invoke("heartbeat")

        self.assertEqual(len(proofs), 1)
        self.assertTrue(conflicts, "the native heartbeat must hit the real exclusive Ledger lock")
        after = self.store.read(self.lease)
        self.assertEqual(after["expires_at"], before["expires_at"])
        return result, replies, before, after, consume.call_count

    def test_heartbeat_recovers_from_short_pre_consume_ledger_lock(self):
        result, replies, before, after, consumed = self._heartbeat_with_pre_consume_lock(release=True)
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "result"])
        self.assertEqual(result["operation"], "heartbeat")
        self.assertEqual(consumed, 1)
        self.assertEqual(after["authorizations"][:-1], before["authorizations"])
        self.assertEqual(len(after["authorizations"]), len(before["authorizations"]) + 1)
        new_effects = [effect for key, effect in after["effects"].items() if key not in before["effects"]]
        self.assertCountEqual(
            [(effect["operation"], effect["state"]) for effect in new_effects],
            [("context-refresh", "verified"), ("fence-renew", "verified")],
        )
        self.assertEqual(len(self.fixture.nft_calls), 1)

    def test_heartbeat_denies_persistent_pre_consume_ledger_lock(self):
        result, replies, before, after, consumed = self._heartbeat_with_pre_consume_lock(release=False)
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "failure"])
        self.assertEqual((result["type"], result["disposition"]), ("failure", "denied-before-intent"))
        self.assertEqual(consumed, 0)
        self.assertEqual(after, before)
        self.assertEqual((self.fixture.context / "binding.json").read_bytes(), self.fixture.old_raw)
        self.assertEqual(self.fixture.nft_calls, [])

    def test_heartbeat_rechecks_proof_expired_during_pre_consume_ledger_lock(self):
        result, replies, before, after, consumed = self._heartbeat_with_pre_consume_lock(release=True, expire=True)
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "failure"])
        self.assertEqual(result["type"], "failure")
        self.assertEqual(consumed, 1, "an expired proof must be checked under the newly acquired lock")
        self.assertEqual(after, before)
        self.assertEqual((self.fixture.context / "binding.json").read_bytes(), self.fixture.old_raw)
        self.assertEqual(self.fixture.nft_calls, [])

    def _invoke_with_post_authorization_lock(self, held, blocked, *, release=True, expire=False):
        self.value["authentication_timeout_seconds"] = 20
        self.seal()
        before = self.store.read(self.lease)
        lock_path = self.store.path / "lock"
        lock_identity = lock_path.stat()
        flock = fcntl.flock
        commit = ledger.Ledger._commit_runtime_heartbeat
        now = ledger.Ledger._now
        blocked_flags = {mode | fcntl.LOCK_NB for mode in blocked}
        conflicts = []
        committed = []

        with lock_path.open("rb") as owner:
            def hold_after_native_commit(store, *args):
                result = commit(store, *args)
                committed.append(store.read(self.lease))
                flock(owner, held | fcntl.LOCK_NB)
                return result

            def observe(fd, flags):
                try:
                    return flock(fd, flags)
                except BlockingIOError:
                    if committed and flags in blocked_flags \
                            and os.path.samestat(lock_identity, os.fstat(fd)):
                        conflicts.append(flags)
                        if release:
                            flock(owner, fcntl.LOCK_UN)
                    raise

            def current_time(store):
                if expire and conflicts:
                    return committed[0]["authorizations"][-1]["valid_until"] - self.value["heartbeat_lead_seconds"]
                return now(store)

            with self.fixture.kernel(), mock.patch.object(fcntl, "flock", side_effect=observe), \
                 mock.patch.object(ledger.Ledger, "_now", current_time), \
                 mock.patch.object(ledger.Ledger, "_commit_runtime_heartbeat", hold_after_native_commit):
                result, replies = self.invoke("heartbeat")

        self.assertTrue(conflicts, "the real Linux ledger lock must collide after commit")
        self.assertEqual(len(committed), 1)
        self.assertEqual(len(committed[0]["authorizations"]), len(before["authorizations"]) + 1)
        self.assertEqual(committed[0]["effects"], before["effects"])
        after = self.store.read(self.lease)
        self.assertEqual(after["authorizations"], committed[0]["authorizations"])
        self.assertEqual(after["expires_at"], before["expires_at"])
        return result, replies, before, after

    def _assert_heartbeat_finishes_after_post_authorization_lock(self, held, blocked):
        result, replies, before, after = self._invoke_with_post_authorization_lock(held, blocked)
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "result"])
        self.assertEqual(result["operation"], "heartbeat")
        new_effects = {key: value for key, value in after["effects"].items() if key not in before["effects"]}
        self.assertEqual({e["operation"]: e["state"] for e in new_effects.values()},
                         {"context-refresh": "verified", "fence-renew": "verified"})
        self.assertEqual(len(new_effects), 2)
        self.assertEqual(len(self.fixture.nft_calls), 1)
        self.assertEqual(len(self.fixture.host_sends), 2)

    def test_heartbeat_finishes_after_busy_post_authorization_read(self):
        self._assert_heartbeat_finishes_after_post_authorization_lock(fcntl.LOCK_EX, (fcntl.LOCK_SH, fcntl.LOCK_EX))

    def test_heartbeat_finishes_after_busy_context_intent_lock(self):
        self._assert_heartbeat_finishes_after_post_authorization_lock(fcntl.LOCK_SH, (fcntl.LOCK_EX,))

    def test_persistent_post_authorization_lock_keeps_original_context_and_fence(self):
        result, replies, before, after = self._invoke_with_post_authorization_lock(
            fcntl.LOCK_SH, (fcntl.LOCK_EX,), release=False)
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "failure"])
        self.assertEqual((result["type"], result["disposition"]), ("failure", "unknown-hold"))
        self.assertEqual(after["effects"], before["effects"])
        self.assertEqual((self.fixture.context / "binding.json").read_bytes(), self.fixture.old_raw)
        self.assertEqual(self.fixture.nft_calls, [])
        self.assertEqual(len(self.fixture.host_sends), 1)

    def test_heartbeat_rechecks_remaining_authority_after_the_context_intent_lock_wait(self):
        result, replies, before, after = self._invoke_with_post_authorization_lock(
            fcntl.LOCK_SH, (fcntl.LOCK_EX,), expire=True)
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "failure"])
        self.assertEqual(result["type"], "failure")
        self.assertEqual(after["effects"], before["effects"])
        self.assertEqual((self.fixture.context / "binding.json").read_bytes(), self.fixture.old_raw)
        self.assertEqual(self.fixture.nft_calls, [])
        self.assertEqual(len(self.fixture.host_sends), 1)

    def test_heartbeat_proof_expiring_after_ledger_lock_entry_cannot_renew(self):
        self.value["authentication_timeout_seconds"] = 20
        self.seal()
        before = self.store.read(self.lease)
        tick = time.monotonic()
        fake_time = mock.Mock(wraps=time)
        fake_time.monotonic.return_value = tick
        commit = ledger.Ledger._commit_runtime_heartbeat

        def delay_commit(store, *args):
            load = store._load

            def delayed_load():
                state = load()
                fake_time.monotonic.return_value = tick + runtime_rpc.admission.FRAME_TIMEOUT_SECONDS
                return state

            with mock.patch.object(store, "_load", side_effect=delayed_load):
                return commit(store, *args)

        with self.fixture.kernel(), mock.patch.object(runtime_rpc.admission, "time", fake_time), \
             mock.patch.object(ledger.Ledger, "_commit_runtime_heartbeat", delay_commit):
            result, _ = self.invoke("heartbeat")
        self.assertEqual(result["type"], "failure")
        self.assertEqual(self.store.read(self.lease), before)
        self.assertEqual(self.fixture.nft_calls, [])

    def test_run_rejects_before_lease_when_first_heartbeat_can_overlap_preparation(self):
        before = self.store.read(self.lease)
        with mock.patch.object(ledger.Ledger, "runtime_prepare", autospec=True) as prepare:
            result, replies = self.invoke("run", token_changes={"exp": int(time.time()) + 60})
        prepare.assert_not_called()
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "failure"])
        self.assertEqual(result["disposition"], "denied-before-intent")
        self.assertEqual(self.store.read(self.lease), before)
        with (mock.patch.object(incus_runtime_client, "_authenticate", return_value=(object(),)),
              mock.patch.object(incus_runtime_client, "_authenticated_reply", return_value=result),
              mock.patch.object(incus_runtime_client, "_close"),
              mock.patch.object(incus_runtime_client, "operation") as renew):
            with self.assertRaises(incus_runtime_client._BeforeIntent):
                incus_runtime_client.run_cell("approved")
        renew.assert_not_called()

    def test_run_cannot_reprepare_or_repeat_existing_native_invocation(self):
        before = self.store.read(self.lease)
        with mock.patch.object(preparation, "_prepare_locked", side_effect=AssertionError("no replay prepare")):
            result, _ = self.invoke("run")
        self.assertEqual(result["type"], "failure")
        self.assertEqual(self.store.read(self.lease), before)

    def test_wrong_nonce_operation_or_claim_does_not_consume_lease_authority(self):
        before = self.store.read(self.lease)
        for kwargs in ({"wrong_nonce": True}, {"wrong_operation": True}, {"token_changes": {"aud": "borrowed"}}):
            result, _ = self.invoke("status", **kwargs)
            self.assertEqual(result["type"], "failure")
            self.assertEqual(self.store.read(self.lease), before)
            self.assertNotIn("synthetic", json.dumps(result))

    def test_cancel_uses_fixed_ledger_reason_without_renewing_job_authority(self):
        from incus_lease_issuer import network_fence
        before = self.store.read(self.lease)
        # Existing fixture has no engine and a deny-first fence. Native fence
        # transport alone is modeled; no ordinary credential or engine granted.
        with mock.patch.object(network_fence, "disable"):
            result, _ = self.invoke("cancel")
        self.assertEqual(result["type"], "result")
        self.assertEqual(result["state"], "cleanup-hold")
        after = self.store.read(self.lease)
        self.assertEqual(after["state"], "cancelled")
        self.assertEqual(after["cancel_reason"], "cancelled")
        self.assertEqual(after["authorizations"], before["authorizations"])
        self.assertEqual(after["expires_at"], before["expires_at"])
        self.assertFalse(any(e["operation"] == "engine-start" for e in after["effects"].values()))

    def test_recover_after_raw_release_intent_reads_spool_only_without_effect_retry(self):
        from incus_lease_issuer import evidence_export, finalization
        effect = self.store.begin(self.lease, "engine-release", "engine:"+self.lease)
        before = self.store.read(self.lease)
        self.assertEqual(before["effects"][effect]["state"], "intent")
        with mock.patch.object(evidence_export, "read_existing", side_effect=Denied("sealed-spool-unavailable")) as reader, \
             mock.patch.object(evidence_export, "export_existing", side_effect=AssertionError("no raw fallback")), \
             mock.patch.object(finalization.RootFinalizer, "finalize", side_effect=AssertionError("no cleanup retry")):
            result, _ = self.invoke("recover")
        self.assertEqual(result["type"], "terminal")
        self.assertEqual(result["capture"], {"state": "unknown", "receipt_sha256": None})
        self.assertEqual(result["cleanup"], {"state": "hold"})
        reader.assert_called_once()
        self.assertEqual(self.store.read(self.lease), before)

    def test_root_config_drift_denies_before_native_challenge(self):
        self.config.write_bytes(b"{}")
        self.config.chmod(0o600)
        with mock.patch.object(ledger.Ledger, "runtime_challenge", side_effect=AssertionError("no native challenge")):
            result, _ = self.invoke("status")
        self.assertEqual(result["type"], "failure")

    def test_derived_acquisition_rejects_worker_change_before_challenge(self):
        worker = self.fixture.worker
        acquisition = object()
        with admission_fixtures._pair() as (server, client), \
                mock.patch.object(runtime_rpc.collector, "finish_worker_acquisition",
                                  return_value=replace(worker, start_ticks=worker.start_ticks + 1)) as finish, \
                mock.patch.object(ledger.Ledger, "runtime_challenge") as challenge:
            result = self.rpc._handle_selected(server, ("approved", "status"),
                                               worker_acquisition=(worker, acquisition))
            self.assertEqual(receive(client), result)
        self.assertEqual(result["disposition"], "denied-before-intent")
        finish.assert_called_once_with(acquisition, server, self.fixture.registry.select("approved").collector)
        challenge.assert_not_called()

    def test_locked_cores_reject_forged_or_closed_sessions_before_effects(self):
        for core, args in ((preparation._prepare_locked, (self.fixture.registry, "approved", self.store, self.lease)),
                           (fixtures.refresh._refresh_locked, (None, self.fixture.registry, "approved", self.store, self.lease))):
            with self.assertRaises(Denied):
                core(object(), *args)
            with root_session._session(str(self.fixture.io.config), self.fixture.io.sha) as session:
                pass
            with self.assertRaises(Denied):
                core(session, *args)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootPublicCaptureStreamTests(unittest.TestCase):
    def setUp(self):
        import test_github_runner_incus_evidence_export as export_fixtures
        self.fixture = export_fixtures.RootExportTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.exported = self.fixture.invoke()

    def test_actual_normalized_archive_stream_matches_sealed_receipt_and_closed_frames(self):
        import base64
        received, errors = [], []
        with admission_fixtures._pair() as (server, client):
            def consume():
                try:
                    client.settimeout(5)
                    for _ in range(1 + self.exported.chunk_count):
                        received.append(receive(client))
                except BaseException as error:
                    errors.append(type(error).__name__)
            thread = threading.Thread(target=consume)
            thread.start()
            try:
                runtime_rpc._stream(server, self.fixture.lease, self.exported)
            finally:
                thread.join(7)
        self.assertEqual(errors, [])
        self.assertFalse(thread.is_alive())
        manifest = received[0]
        self.assertEqual(manifest["sequence"], 2)
        self.assertEqual(manifest["type"], "capture-manifest")
        self.assertEqual(manifest["sha256"], self.exported.sha256)
        raw = bytearray()
        for index, row in enumerate(received[1:]):
            self.assertEqual(set(row), {"schema", "type", "lease_id", "sequence", "offset", "data"})
            self.assertEqual(row["sequence"], index+3)
            self.assertEqual(row["offset"], len(raw))
            self.assertNotIn("=", row["data"])
            chunk = base64.urlsafe_b64decode(row["data"] + "="*((-len(row["data"])) % 4))
            self.assertLessEqual(len(chunk), 4096)
            raw.extend(chunk)
        self.assertEqual(len(raw), self.exported.size)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), self.exported.sha256)
        self.assertTrue(self.exported.evidence_policy_complete)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            names = archive.getnames()
            self.assertIn("runtime/evidence-policy.json", names)
            self.assertTrue(any(name.startswith("evidence/") for name in names))
            policy = json.load(archive.extractfile("runtime/evidence-policy.json"))
            self.assertIs(policy["evidence_policy_complete"], True)
            self.assertEqual(policy["scope"], "full-sanitized-cell-transfer")

    def test_archive_drift_never_transfers_any_chunk(self):
        Path(self.exported.path).write_bytes(b"substituted")
        Path(self.exported.path).chmod(0o600)
        attempted = []
        with mock.patch.object(runtime_rpc, "_write", side_effect=lambda _, row, **_kwargs: attempted.append(row)):
            with self.assertRaises(Denied):
                runtime_rpc._stream(None, self.fixture.lease, self.exported)
        self.assertEqual([row["type"] for row in attempted], ["capture-manifest"])

    def test_slow_frames_stop_at_one_shared_capture_deadline(self):
        from incus_lease_issuer import evidence_export

        chunk = b"z" * 4096
        exported = evidence_export.ExportReceipt(self.exported.path, hashlib.sha256(chunk * 2).hexdigest(),
            len(chunk) * 2, 2, self.exported.receipt_sha256, True)
        elapsed = 0.0

        def wait_until_writable(_readers, writers, _errors, timeout):
            nonlocal elapsed
            wait = min(timeout, 0.75)
            elapsed += wait
            return [], writers if wait == 0.75 else [], []

        with admission_fixtures._pair() as (server, client):
            with mock.patch.object(runtime_rpc.time, "monotonic", side_effect=lambda: elapsed), \
                    mock.patch.object(runtime_rpc.select, "select", side_effect=wait_until_writable), \
                    mock.patch.object(evidence_export, "read_chunks", return_value=iter((chunk, chunk))), \
                    mock.patch.object(runtime_rpc, "CAPTURE_FLOW_CONTROL_SECONDS", 2):
                with self.assertRaisesRegex(Denied, "runtime-capture-backpressure"):
                    runtime_rpc._stream(server, self.fixture.lease, exported)
            self.assertEqual(2, elapsed)
            server.shutdown(socket.SHUT_WR)
            client.settimeout(1)
            self.assertEqual("capture-manifest", receive(client)["type"])
            self.assertEqual("capture-chunk", receive(client)["type"])
            self.assertEqual(b"", client.recv(1))

    def test_sealed_capture_survives_a_synchronous_heartbeat_pause(self):
        import base64
        from incus_lease_issuer import evidence_export

        chunk = b"z" * 4096
        chunks = [chunk] * 16
        data = b"".join(chunks)
        exported = evidence_export.ExportReceipt(self.exported.path, hashlib.sha256(data).hexdigest(),
            len(data), len(chunks), self.exported.receipt_sha256, True)
        received, errors = [], []
        with admission_fixtures._pair() as (server, client):
            server.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)

            def consume():
                try:
                    # Longer than the ordinary frame time in this probe.
                    time.sleep(0.2)
                    client.settimeout(4)
                    for _ in range(1 + len(chunks)):
                        received.append(receive(client))
                except BaseException as error:
                    errors.append(type(error).__name__)

            thread = threading.Thread(target=consume)
            thread.start()
            try:
                with mock.patch.object(runtime_rpc, "IO_SECONDS", 0.05), \
                        mock.patch.object(evidence_export, "read_chunks", return_value=iter(chunks)):
                    runtime_rpc._stream(server, self.fixture.lease, exported)
            finally:
                thread.join(5)
        self.assertEqual(errors, [])
        self.assertFalse(thread.is_alive())
        self.assertEqual(received[0]["sha256"], exported.sha256)
        self.assertEqual(b"".join(base64.urlsafe_b64decode(row["data"] + "=" * (-len(row["data"]) % 4))
                                  for row in received[1:]), data)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootReceiptCellReaderTests(unittest.TestCase):
    """Actual Root file/hash/size checks; binding remains an untrusted locator."""
    def setUp(self):
        import base64
        import tempfile
        from types import SimpleNamespace
        self.temp = tempfile.TemporaryDirectory(dir=validated_fixture_parent(Path("/run/proof"), private=True))
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        context = self.root / "context"
        context.mkdir(mode=0o700)
        self.lease = "1" * 32
        lease_context = context / self.lease
        lease_context.mkdir(mode=0o700)
        claims = base64.urlsafe_b64encode(ledger.canonical({"engine_policy_sha256": "a" * 64})).decode().rstrip("=")
        binding = lease_context / "binding.json"
        binding.write_bytes(ledger.canonical({"admission": "e30." + claims + ".untrusted-locator"}))
        binding.chmod(0o600)
        self.binding_sha = hashlib.sha256(binding.read_bytes()).hexdigest()
        self.cell = self.root / "cell.json"
        self.raw = ledger.canonical({"engine": {"paths": {"context": str(context)}}}) + b" " * 70000
        self.selected = SimpleNamespace(cell_config_path=str(self.cell), cell_sha256=None)
        self.registry = SimpleNamespace(select=lambda selector: self.selected)
        self.store = SimpleNamespace(read=lambda lease: {"expires_at": 123456})
        self.seal(self.raw)

    def seal(self, raw):
        self.cell.write_bytes(raw)
        self.cell.chmod(0o600)
        self.selected.cell_sha256 = hashlib.sha256(raw).hexdigest()

    def test_receipt_reader_accepts_sealed_cell_above_legacy_64k(self):
        self.assertGreater(len(self.raw), 65536)
        receipt = runtime_rpc._receipt(self.registry, "fixture", self.store, self.lease)
        self.assertEqual(receipt.cell_sha256, self.selected.cell_sha256)
        self.assertEqual(receipt.engine_policy_sha256, "a" * 64)
        self.assertEqual(receipt.binding_sha256, self.binding_sha)

    def test_large_cell_hash_drift_still_denies_before_binding(self):
        self.cell.write_bytes(self.raw + b" ")
        with self.assertRaisesRegex(Denied, "cell-bytes-drift"):
            runtime_rpc._receipt(self.registry, "fixture", self.store, self.lease)

    def test_cell_contract_maximum_is_not_relaxed(self):
        from incus_lease_issuer import cell_contract
        self.seal(self.raw + b" " * (cell_contract.MAX_CELL + 1 - len(self.raw)))
        with self.assertRaisesRegex(Denied, "installation-file-limit"):
            runtime_rpc._receipt(self.registry, "fixture", self.store, self.lease)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootEvidenceAcquisitionBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_github_runner_incus_cell_contract as cell_fixtures
        cell_fixtures.RootCleanupSemanticTests.setUpClass()

    def test_real_runtime_preparation_loader_and_signed_receipt_boundary(self):
        import test_github_runner_incus_cell_contract as cell_fixtures
        from incus_lease_issuer import evidence_export, engine_executor, signed_context
        fixture = cell_fixtures.RootCleanupSemanticTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        engine_fixture = fixture.engine_fixture
        io = engine_fixture.fixture
        runtime = io.root / "boundary-runtime.json"
        capture = identity.decode_json(engine_fixture.manifest.canonical_bytes)["capture"]
        value = {"schema": 2, "registry_path": fixture.registry.path, "registry_sha256": fixture.registry.sha256,
            "preparation_config_path": str(io.config), "preparation_config_sha256": io.sha,
            "authentication_timeout_seconds": 5, "initial_transition_timeout_seconds": 60,
            "heartbeat_lead_seconds": 30, "cleanup_timeout_seconds": 60,
            "capture": {**capture, "max_total_evidence_bytes": 1048576, "max_members": 100, "max_member_bytes": 1048576}}
        runtime.write_bytes(ledger.canonical(value))
        runtime.chmod(0o600)
        sha = hashlib.sha256(runtime.read_bytes()).hexdigest()
        context = identity.decode_json(engine_fixture.prepared.engine_descriptor_bytes)["context_path"]
        raw, binding_proof = signed_context._sealed(context+"/binding.json", 32768)
        original_binding = identity.decode_json(raw)
        original_claims = identity.decode_json(identity.unbase(original_binding["admission"].split(".")[1]))
        effect_id, effect = engine_fixture.engine_effect()
        observations = []
        def retained(config, registry, selector, store, lease_id, receipt):
            # Native-Podman manifest acquisition alone is modeled. ALL Root
            # config/cell/binding locators are actually loaded by _acquire.
            self.assertIs(type(config), preparation.RootConfiguration)
            self.assertEqual(config.path, str(io.config))
            self.assertEqual(config.sha256, io.sha)
            self.assertEqual(receipt.binding_sha256, binding_proof.sha256)
            self.assertEqual(receipt.engine_policy_sha256, original_claims["engine_policy_sha256"])
            self.assertEqual(receipt.lease_id, fixture.lease)
            self.assertIs(registry, fixture.registry)
            self.assertIs(store, fixture.store)
            observations.append(receipt)
            return engine_fixture.manifest, effect_id, effect
        with mock.patch.object(engine_executor, "_retained", side_effect=retained):
            acquired = evidence_export._acquire(str(runtime), sha, fixture.registry, "approved", fixture.store, fixture.lease)
        self.assertEqual(len(observations), 1)
        self.assertEqual(acquired[2], effect_id)
        self.assertEqual(acquired[3], effect["engine_exit"])
        self.assertEqual(acquired[4]["runtime"]["name"], "lit-lease-"+fixture.lease)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootFailureOwnerBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_github_runner_incus_engine_executor as engine_fixtures
        engine_fixtures.RootExecutorTests.setUpClass()

    def test_accepted_exception_boundary_stops_real_original_owner_without_waiting_for_expiry(self):
        import signal
        import test_github_runner_incus_engine_executor as engine_fixtures
        from incus_lease_issuer import engine_executor
        fixture = engine_fixtures.RootExecutorTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        path, sha, registry, selector, store, lease_id, receipt = fixture.arguments()
        runtime = fixture.fixture.root / "failure-boundary-runtime.json"
        capture = identity.decode_json(fixture.manifest.canonical_bytes)["capture"]
        value = {"schema": 2, "registry_path": registry.path, "registry_sha256": registry.sha256,
            "preparation_config_path": path, "preparation_config_sha256": sha,
            "authentication_timeout_seconds": 5, "initial_transition_timeout_seconds": 60,
            "heartbeat_lead_seconds": 30, "cleanup_timeout_seconds": 60,
            "capture": {**capture, "max_total_evidence_bytes": 1048576, "max_members": 100, "max_member_bytes": 1048576}}
        runtime.write_bytes(ledger.canonical(value));runtime.chmod(0o600)
        dispatcher = runtime_rpc.RuntimeRPC(str(runtime), hashlib.sha256(runtime.read_bytes()).hexdigest())
        fixture.spawn()  # Real fixed ELF, private PIPEs/CID and durable Root process binding.
        effect_id, effect = fixture.engine_effect()
        original = engine_executor._PROCESSES[effect["engine_process"]["pid"]]
        self.assertIsNone(original.returncode)
        before = time.monotonic()
        with mock.patch.object(engine_executor, "_retained", return_value=(fixture.manifest, effect_id, effect)), \
             mock.patch.object(engine_executor, "_command", side_effect=fixture.command), \
             mock.patch.object(engine_executor, "_withdraw"), mock.patch.object(engine_executor, "_drained"):
            dispatcher._retain_after_failure(store, lease_id, selector, receipt)
            self.assertTrue(original.closed)
            retained = store.read(lease_id)
            # The exact original waiter is already drained/released. A later
            # failure boundary cannot replace it or repeat its local stop.
            dispatcher._retain_after_failure(store, lease_id, selector, receipt)
            self.assertEqual(store.read(lease_id), retained)
        self.assertLess(time.monotonic()-before, 5)
        self.assertTrue(original.closed)
        self.assertEqual(original.returncode, -signal.SIGTERM)
        after = store.read(lease_id)
        self.assertEqual(len([row for row in after["effects"].values() if row["operation"] == "engine-stop"]), 1)
        self.assertEqual(after["effects"][effect_id]["engine_exit"]["signal"], signal.SIGTERM)
        self.assertNotEqual(after["state"], "closed")  # Local stop is not remote VM/full cleanup.


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootAbortRemoteBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_github_runner_incus_emergency_stop as stop_fixtures
        stop_fixtures.RootEmergencyStopTests.setUpClass()

    def setUp(self):
        import test_github_runner_incus_emergency_stop as stop_fixtures
        self.fixture = stop_fixtures.RootEmergencyStopTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.store, self.lease = self.fixture.store, self.fixture.lease
        self.rpc = runtime_rpc.RuntimeRPC(str(self.fixture.base.runtime), self.fixture.base.sha)

    def kernel(self):
        from contextlib import ExitStack
        from incus_lease_issuer import engine_executor, network_fence
        stack = ExitStack()
        start_id = self.fixture.owner.creators["engine-start"]["id"]
        start = self.store.read(self.lease)["effects"][start_id]
        stack.enter_context(mock.patch.object(engine_policy, "ENGINE", self.fixture.base.engine.original))
        stack.enter_context(mock.patch.object(engine_executor, "_retained",
            return_value=(self.fixture.base.engine.manifest, start_id, start)))
        stack.enter_context(mock.patch.object(engine_executor, "_drained"))
        stack.enter_context(mock.patch.object(network_fence, "verify_disabled"))
        return stack

    def test_abort_dispatcher_revokes_scope_and_stops_exact_vm_before_evidence_without_cleanup_claim(self):
        from incus_lease_issuer import evidence_export
        # Actual completed local ELF/exit + verified local stop/paired fence
        # journal, Root semantic owner, crypto and Unix HTTP; kernel only modeled.
        before = self.store.read(self.lease)
        with self.kernel(), mock.patch.object(evidence_export, "export_existing", side_effect=AssertionError("no evidence gate")):
            receipt = self.rpc._stop_remote_after_abort(self.store, self.lease, "approved")
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt.disposition, "stopped_observed")
        self.assertEqual(self.fixture.puts(), [("PUT", self.fixture.state_url,
            {"action": "stop", "timeout": 30, "force": False, "stateful": False})])
        after = self.store.read(self.lease)
        stops = [row for row in after["effects"].values() if row["operation"] == "instance-stop"]
        self.assertEqual(len(stops), 1)
        self.assertEqual(stops[0]["state"], "verified")
        self.assertEqual(after["authorizations"], before["authorizations"])
        self.assertEqual(after["expires_at"], before["expires_at"])
        self.assertNotEqual(after["state"], "closed")
        self.assertFalse(any(row["operation"] in {"project-delete", "network-delete", "context-delete"}
                             for row in after["effects"].values()))

    def test_actual_missing_drain_holds_before_remote_write_and_no_synthetic_local_stop(self):
        from incus_lease_issuer import engine_executor
        before = self.store.read(self.lease)
        with self.kernel(), mock.patch.object(engine_executor, "_drained", side_effect=Denied("not-drained")):
            receipt = self.rpc._stop_remote_after_abort(self.store, self.lease, "approved")
        self.assertIsNone(receipt)
        self.assertEqual(self.fixture.puts(), [])
        self.assertEqual(self.store.read(self.lease), before)

    def test_root_abort_classification_uses_current_auth_not_natural_exit_zero(self):
        record = self.store.read(self.lease)
        end = min(record["expires_at"], record["authorizations"][-1]["valid_until"])
        with mock.patch.object(runtime_rpc.time, "time", return_value=end-1):
            self.assertFalse(self.rpc._abort_observed(record))
        with mock.patch.object(runtime_rpc.time, "time", return_value=end):
            self.assertTrue(self.rpc._abort_observed(record))
        cancelled = {**record, "state": "cancelled"}
        with mock.patch.object(runtime_rpc.time, "time", return_value=end-1):
            self.assertTrue(self.rpc._abort_observed(cancelled))


if __name__ == "__main__":
    unittest.main()
