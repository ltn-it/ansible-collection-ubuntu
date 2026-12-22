"""Actual local socket/CLI contract; modeled server is not native Root admission."""
from contextlib import redirect_stdout
import json
import os
import sys
import io
import socket
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_github_runner_incus_runtime_client as fixture

client = fixture.client


class InitialChallengeTests(unittest.TestCase):
    def exchange(self, operation, delay, *, derived=False, renewal_lead=None, selector="registered-cell"):
        connected, server = socket.socketpair()
        self.addCleanup(connected.close)
        self.addCleanup(server.close)
        frames, failures = [], []
        def serve():
            try:
                request = fixture.receive(server)
                time.sleep(delay)
                server.sendall(fixture.frame({"schema": 2, "type": "challenge", "operation": operation,
                    "nonce": fixture.NONCE, "audience": "urn:test:" + fixture.NONCE,
                    "expires_at": int(time.time()) + 60}))
                frames.append(fixture.receive(server))
            except Exception as error:
                failures.append(type(error).__name__)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        authentication = SimpleNamespace(AUDIENCE="urn:test:", _secret=lambda value: value,
                                          _oidc=lambda audience: fixture.TOKEN)
        connection = (connected, (None, None, None, False), None, None, None)
        configurations = {selector: "a" * 64} if derived else {}
        renewals = {selector: renewal_lead} if renewal_lead else {}
        original_select = client.select.select
        observed, expected_idle = {
            ("record-upload", None): (117.0, 180),
            ("heartbeat", 150): (92.119, 120),
            ("heartbeat", 200): (125.323, 150),
        }.get((operation, renewal_lead), (62.514, 90))

        if operation == "cancel" and selector == client.operating_selector("broker-cancel"):
            observed, expected_idle = 155.818, 180

        def wait_for_challenge(readable, writable, exceptional, timeout):
            # Model C23's observed 62.514-second pre-challenge work without
            # waiting a full minute on every test run.
            if derived and 5 < timeout < observed:
                return [], [], []
            return original_select(readable, writable, exceptional, timeout)

        with patch.object(client, "_authentication", return_value=authentication), \
                patch.object(client, "_connect", return_value=connection), \
                patch.object(client, "_stable"), patch.object(client, "_close"), \
                patch.object(client.select, "select", side_effect=wait_for_challenge), \
                patch.object(client, "_authenticated_reply", wraps=client._authenticated_reply) as wait, \
                patch.dict(client.os.environ, {"GITHUB_TOKEN": fixture.API}), \
                patch.dict(client._CONFIGURATIONS, configurations, clear=True), \
                patch.dict(client._RENEWAL_LEADS, renewals, clear=True):
            artifact = {"id": 101, "digest_sha256": "d" * 64, "size_in_bytes": 4096} if operation == "record-upload" else None
            result = client._authenticate(selector, operation, fixture.LEASE if operation in {"heartbeat", "cancel", "status"} else None,
                                          artifact=artifact)
        thread.join(timeout=2)
        self.assertIs(result, connection)
        self.assertFalse(failures)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["nonce"], fixture.NONCE)
        self.assertEqual(wait.call_args.kwargs, {"idle_seconds": expected_idle} if derived else {})

    def test_execution_and_observer_wait_for_real_challenge_after_five_second_frame_budget(self):
        for operation in ("run", "observe-profile"):
            with self.subTest(operation=operation):
                self.exchange(operation, client.FRAME_SECONDS + 0.2)

    def test_derived_locator_survives_observed_pre_challenge_delay(self):
        self.exchange("run", 0.01, derived=True)

    def test_early_renewal_allows_observed_heartbeat_delay_only_for_heartbeat(self):
        for lead in (150, 200):
            with self.subTest(lead=lead):
                self.exchange("heartbeat", 0.01, derived=True, renewal_lead=lead)
                self.exchange("run", 0.01, derived=True, renewal_lead=lead)

    def test_broker_cancel_waits_for_its_challenge_only_on_its_own_locator(self):
        for operation, selector in (("cancel", "operating-broker-cancel"),
                                    ("cancel", "operating-failure"),
                                    ("status", "operating-broker-cancel")):
            with self.subTest(operation=operation, selector=selector):
                self.exchange(operation, 0.01, derived=True, selector=selector)

    def test_record_upload_waits_for_the_locator_origin_check_before_minting_oidc(self):
        self.exchange("record-upload", 0.01, derived=True)

    def test_auth_wait_timeout_denies_without_reading_a_frame_or_sending_auth(self):
        connected, server = socket.socketpair()
        self.addCleanup(connected.close)
        self.addCleanup(server.close)
        with patch.object(client.select, "select", return_value=([], [], [])) as wait, \
                patch.object(client, "_receive", side_effect=AssertionError("no frame without readiness")):
            with self.assertRaises(client.ClientDenied):
                client._authenticated_reply(connected)
        self.assertEqual(wait.call_args.args[-1], 60)
        self.assertEqual(client.FRAME_SECONDS, 5)

    def test_completed_intake_does_not_promote_second_connection_denial_or_hide_unknown(self):
        now = int(time.time())
        first_challenge = {"schema": 2, "type": "challenge", "operation": "record-upload", "phase": "intake",
                           "nonce": "a" * 64, "audience": "urn:test:" + "a" * 64,
                           "expires_at": now + 120}
        second_challenge = {"schema": 2, "type": "challenge", "operation": "record-upload",
                            "nonce": "b" * 64, "audience": "urn:test:" + "b" * 64,
                            "expires_at": now + 120}
        ready = {"schema": 2, "type": "intake-ready", "operation": "record-upload",
                 "cell": "registered-cell", "configuration": "c" * 64,
                 "deadline": now + 60, "lease_created": False}
        artifact = {"id": 15964783159, "digest_sha256": "d" * 64, "size_in_bytes": 123074}

        class Connected:
            def __init__(self, fail_auth=False):
                self.frames = []
                self.fail_auth = fail_auth

            def sendall(self, value):
                self.frames.append(value)
                if self.fail_auth and len(self.frames) == 2:
                    raise BrokenPipeError("fixture-auth-send")

            @staticmethod
            def shutdown(_how):
                return None

            @staticmethod
            def recv(_size):
                return b""

        authentication = SimpleNamespace(AUDIENCE="urn:test:", _secret=lambda value: value,
                                         _oidc=lambda _audience: fixture.TOKEN)
        for disposition, expected in (("denied", client.ClientDenied), ("unknown", client.ClientUnknown)):
            with self.subTest(disposition=disposition):
                first, second = Connected(), Connected(fail_auth=disposition == "unknown")
                connections = [(first, (None, None, None, False), None, None, None),
                               (second, (None, None, None, False), None, None, None)]
                replies = [first_challenge,
                           client.ClientDenied("fixture-before-second-auth")
                           if disposition == "denied" else second_challenge]

                def reply(_connected, **_kwargs):
                    value = replies.pop(0)
                    if isinstance(value, Exception):
                        raise value
                    return value

                with patch.object(client.sys, "platform", "linux"), \
                     patch.object(client, "_authentication", return_value=authentication), \
                     patch.object(client, "_connect", side_effect=connections), \
                     patch.object(client, "_authenticated_reply", side_effect=reply), \
                     patch.object(client.select, "select", return_value=([first], [], [])), \
                     patch.object(client, "_receive", return_value=ready), \
                     patch.object(client, "_stable"), patch.object(client, "_close"), \
                     patch.dict(client.os.environ, {"GITHUB_TOKEN": fixture.API}), \
                     patch.dict(client._CONFIGURATIONS, {}, clear=True):
                    with self.assertRaises(expected):
                        client._authenticate("registered-cell", "record-upload", artifact=artifact)
                self.assertEqual(len(first.frames), 2)
                self.assertEqual(len(second.frames), 1 if disposition == "denied" else 2)

    def test_record_upload_waits_for_root_verification_without_changing_other_preauth_waits(self):
        artifact_id = 101
        digest = "sha256:" + "d" * 64
        url = "https://api.github.com/repos/ltn-it/ansible-collection-supplementary/actions/artifacts/101"
        raw = json.dumps({"id": artifact_id, "digest": digest, "expired": False,
                          "size_in_bytes": 4096}).encode()

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def geturl(self):
                return url

            def read(self, _):
                return raw

        connected = SimpleNamespace(recv=lambda _: b"")
        connection = (connected,)
        now = int(time.time())
        result = {"schema": 2, "type": "result", "operation": "record-upload", "lease_id": fixture.LEASE,
                  "state": "awaiting-native-end", "expires_at": now + 300,
                  "authorization_expires_at": now + 120, "receipt_sha256": "e" * 64}
        authentication = SimpleNamespace(_secret=lambda value: value, _NoRedirect=lambda: object())
        opener = SimpleNamespace(open=lambda *_args, **_kwargs: Response())
        with patch.object(client, "_authentication", return_value=authentication), \
             patch.object(client.urllib.request, "build_opener", return_value=opener), \
             patch.object(client, "_authenticate", return_value=connection), \
             patch.object(client, "_authenticated_reply", return_value=result) as reply, \
             patch.object(client, "_stable"), patch.object(client, "_close"), \
             patch.dict(client.os.environ, {"GITHUB_REPOSITORY": "ltn-it/ansible-collection-supplementary",
                                             "GITHUB_TOKEN": fixture.API}):
            self.assertEqual(client.record_upload("registered-cell", artifact_id, digest), result)
        reply.assert_called_once_with(connected, idle_seconds=900)
        self.assertEqual(client.RECORD_UPLOAD_RESULT_SECONDS, 900)
        self.assertEqual(client.DERIVED_PRE_CHALLENGE_SECONDS, 90)

        marker = {"type": "result"}
        for observed, accepted in ((125, True), (790, True), (900.001, False)):
            with self.subTest(observed=observed), \
                 patch.object(client.select, "select",
                              return_value=([connected], [], []) if observed <= 900 else ([], [], [])) as wait, \
                 patch.object(client, "_receive", return_value=marker) as receive:
                if accepted:
                    self.assertIs(client._authenticated_reply(
                        connected, idle_seconds=client.RECORD_UPLOAD_RESULT_SECONDS), marker)
                    receive.assert_called_once_with(connected)
                else:
                    with self.assertRaises(client.ClientDenied):
                        client._authenticated_reply(connected, idle_seconds=client.RECORD_UPLOAD_RESULT_SECONDS)
                    receive.assert_not_called()
            self.assertEqual(wait.call_args.args[-1], 900)

    def test_record_upload_result_phase_preserves_known_denial_and_holds_unknown_transport(self):
        artifact_id = 101
        digest = "sha256:" + "d" * 64
        url = "https://api.github.com/repos/ltn-it/ansible-collection-supplementary/actions/artifacts/101"
        raw = json.dumps({"id": artifact_id, "digest": digest, "expired": False,
                          "size_in_bytes": 4096}).encode()

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def geturl(self):
                return url

            def read(self, _):
                return raw

        connected = SimpleNamespace(recv=lambda _: b"")
        connection = (connected,)
        authentication = SimpleNamespace(_secret=lambda value: value, _NoRedirect=lambda: object())
        opener = SimpleNamespace(open=lambda *_args, **_kwargs: Response())
        common = {"GITHUB_REPOSITORY": "ltn-it/ansible-collection-supplementary",
                  "GITHUB_TOKEN": fixture.API}

        with patch.object(client, "_authentication", return_value=authentication), \
             patch.object(client.urllib.request, "build_opener", return_value=opener), \
             patch.object(client, "_authenticate", side_effect=client.ClientDenied("before-second-auth")), \
             patch.object(client, "_close"), patch.dict(client.os.environ, common):
            with self.assertRaises(client.ClientDenied):
                client.record_upload("registered-cell", artifact_id, digest)

        with patch.object(client, "_authentication", return_value=authentication), \
             patch.object(client.urllib.request, "build_opener", return_value=opener), \
             patch.object(client, "_authenticate", return_value=connection), \
             patch.object(client, "_authenticated_reply", side_effect=client.ClientDenied("lost-final-reply")), \
             patch.object(client, "_close"), patch.dict(client.os.environ, common):
            with self.assertRaises(client.ClientUnknown):
                client.record_upload("registered-cell", artifact_id, digest)

        unknown = client.ClientUnknown("incus-runtime-outcome-unknown")
        with patch.object(client, "_authentication", return_value=authentication), \
             patch.object(client.urllib.request, "build_opener", return_value=opener), \
             patch.object(client, "_authenticate", return_value=connection), \
             patch.object(client, "_authenticated_reply", side_effect=unknown), \
             patch.object(client, "_close"), patch.dict(client.os.environ, common):
            with self.assertRaises(client.ClientUnknown) as caught:
                client.record_upload("registered-cell", artifact_id, digest)
        self.assertIs(caught.exception, unknown)

        for disposition, expected in (("denied-before-intent", client._BeforeIntent),
                                      ("unknown-hold", client.ClientUnknown)):
            failure = {"schema": 2, "type": "failure", "operation": "record-upload",
                       "disposition": disposition}
            with self.subTest(disposition=disposition), \
                 patch.object(client, "_authentication", return_value=authentication), \
                 patch.object(client.urllib.request, "build_opener", return_value=opener), \
                 patch.object(client, "_authenticate", return_value=connection), \
                 patch.object(client, "_authenticated_reply", return_value=failure), \
                 patch.object(client, "_close"), patch.dict(client.os.environ, common):
                with self.assertRaises(expected):
                    client.record_upload("registered-cell", artifact_id, digest)


    def test_final_observers_await_the_original_root_result_with_bounded_idle(self):
        connection, peer = socket.socketpair()
        self.addCleanup(connection.close)
        self.addCleanup(peer.close)

        def measured_readiness(readable, writable, exceptional, timeout):
            # Native result verification can outlast the separate 240 s suite wait.
            return (readable, writable, exceptional) if timeout > 240 else ([], [], [])

        for observe, arguments in ((client.observe_profile, ("heavy", "keycloak-heavy", "ubuntu-24.04")),
                                   (client.observe_operating, ("failure",))):
            with self.subTest(operation=observe.__name__), \
                    patch.object(client, "_authenticate", return_value=(connection,)) as authenticate, \
                    patch.object(client, "_close"), \
                    patch.object(client.select, "select", side_effect=measured_readiness) as wait, \
                    patch.object(client, "_receive", return_value={"type": "unrecognized"}) as read_frame:
                with self.assertRaises(client.ClientDenied):
                    observe(*arguments)
            self.assertEqual(authenticate.call_count, 1)
            self.assertEqual(wait.call_args.args[-1], 300)
            read_frame.assert_called_once_with(connection)
            self.assertEqual(client.FRAME_SECONDS, 5)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root proper EE only")
class CapabilityTests(unittest.TestCase):
    setUp = fixture.RootRuntimeClientTests.setUp
    accept = fixture.RootRuntimeClientTests.accept
    serve = fixture.RootRuntimeClientTests.serve
    finish = fixture.RootRuntimeClientTests.finish

    def test_closed_required_capability_canonical_record_is_local_only(self):
        output = io.StringIO()
        with redirect_stdout(output):
            result = client.main(["check", "--require-capability", "initial-auth-idle-v1"])
        self.assertEqual(result, 0)
        self.assertEqual(output.getvalue(), '{"authentication_idle_seconds":60,"capabilities":'
            '["initial-auth-idle-v1"],"frame_seconds":5,"operation":"check","schema":2,'
            '"state":"local-prerequisites-only"}\n')
        self.auth._oidc.assert_not_called()
        self.assertEqual(self.requests, [])

    def test_unknown_or_duplicate_capability_denies_before_any_root_connection(self):
        for argv in (["check", "--require-capability", "arbitrary"],
                     ["check", "--require-capability", "initial-auth-idle-v1",
                      "--require-capability", "initial-auth-idle-v1"]):
            with self.subTest(argv=argv), patch.object(client, "_connect") as connected, \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(client.main(argv), 2)
                connected.assert_not_called()
        self.assertEqual(self.requests, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)


class InitialBudgetTests(unittest.TestCase):
    """Synthetic times exercise the production reduction-only timer calculation."""
    def config(self, minimum=180):
        from incus_lease_issuer import runtime_rpc
        from types import MappingProxyType
        return runtime_rpc._Configuration("/fixed/config", "a" * 64, "/fixed/registry", "b" * 64,
            "/fixed/preparation", "c" * 64, 60, 300, 30, 600, MappingProxyType({}),
            initial_transition_minimum_seconds=minimum)

    def test_signed_three_hundred_second_claim_is_reduced_not_extended(self):
        from incus_lease_issuer import runtime_rpc
        config = self.config()
        self.assertEqual(runtime_rpc._initial_transition_budget(config, 1300, 1000), (268, 1269))
        self.assertEqual(runtime_rpc._initial_transition_budget(config, 1300, 1000.25), (267, 1269))
        self.assertEqual(runtime_rpc._initial_transition_budget(config, 1600, 1000), (300, 1569))
        self.assertEqual(config.initial_transition_timeout_seconds, 300)

    def test_floor_boundary_and_legacy_absence_require_budget_before_any_lease(self):
        from incus_lease_issuer import runtime_rpc
        from incus_lease_issuer.identity import Denied
        self.assertEqual(runtime_rpc._initial_transition_budget(self.config(), 1212, 1000), (180, 1181))
        for config, expiry in ((self.config(), 1211), (self.config(None), 1300)):
            with self.subTest(expiry=expiry, minimum=config.initial_transition_minimum_seconds):
                with self.assertRaisesRegex(Denied, "runtime-initial-authorization-budget"):
                    runtime_rpc._initial_transition_budget(config, expiry, 1000)
        self.assertEqual(runtime_rpc._initial_transition_budget(self.config(None), 1600, 1000), (300, 1569))

    def test_derived_initial_budget_keeps_the_full_catalogue_renewal_window(self):
        from incus_lease_issuer import runtime_rpc
        from incus_lease_issuer.identity import Denied
        config = self.config()
        with patch.object(client.time, "time", return_value=1000), \
             patch.dict(client._CONFIGURATIONS, {"test-cell": "a" * 64}, clear=True):
            self.assertEqual(client._heartbeat_at("test-cell", 1286), 1196)
            self.assertEqual(client._heartbeat_at("fixed-cell", 1286), 1256)
            self.assertEqual(client._heartbeat_at("test-cell", 1060), 1030)
        self.assertEqual(runtime_rpc._initial_transition_budget(config, 1286, 1000, derived=True), (194, 1195))
        self.assertEqual(runtime_rpc._initial_transition_budget(config, 1272, 1000, derived=True), (180, 1181))
        with self.assertRaisesRegex(Denied, "runtime-initial-authorization-budget"):
            runtime_rpc._initial_transition_budget(config, 1271, 1000, derived=True)

    def test_floor_cannot_raise_maximum_or_accept_malformed_clock_claim(self):
        from incus_lease_issuer import runtime_rpc
        from incus_lease_issuer.identity import Denied
        for minimum in (True, 0, 301, "180"):
            with self.subTest(minimum=minimum), self.assertRaises(Denied):
                runtime_rpc._initial_transition_budget(self.config(minimum), 1600, 1000)
        for expiry, now in ((True, 1000), (1600, float("nan")), (1600, float("inf")), (1600, True)):
            with self.subTest(expiry=expiry, now=now), self.assertRaises(Denied):
                runtime_rpc._initial_transition_budget(self.config(), expiry, now)

    def test_early_renewal_reserves_time_before_the_original_authorization_expires(self):
        from dataclasses import replace
        from incus_lease_issuer import runtime_rpc
        from incus_lease_issuer.identity import Denied
        config = replace(self.config(120), renewal_lead_seconds=150)
        # C24's original native authorization had 286 s left at lease creation.
        self.assertEqual(runtime_rpc._initial_transition_budget(config, 1286, 1000, derived=True), (134, 1135))
        with patch.object(client.time, "time", return_value=1000), \
             patch.dict(client._CONFIGURATIONS, {"test-cell": "a" * 64}, clear=True), \
             patch.dict(client._RENEWAL_LEADS, {"test-cell": 150}, clear=True):
            renewal = client._heartbeat_at("test-cell", 1286)
            self.assertEqual(renewal, 1143)
            self.assertLess(renewal + client.EARLY_RENEWAL_PRE_CHALLENGE_SECONDS, 1286)
            self.assertGreater(1286 - (renewal + 92.119), 50)
        with self.assertRaisesRegex(Denied, "runtime-initial-authorization-budget"):
            runtime_rpc._initial_transition_budget(config, 1271, 1000, derived=True)
        for policy in ({"renewal_lead_seconds": 149, "initial_transition_minimum_seconds": 120},
                       {"renewal_lead_seconds": 150, "initial_transition_minimum_seconds": 180},
                       {"renewal_lead_seconds": 150}):
            with self.subTest(policy=policy), self.assertRaisesRegex(Denied, "runtime-early-renewal-policy"):
                runtime_rpc._validate_early_renewal(policy)
        runtime_rpc._validate_early_renewal({"renewal_lead_seconds": 150, "initial_transition_minimum_seconds": 120})

    def test_continuous_fence_uses_the_full_lead_for_the_observed_native_renewal(self):
        from incus_lease_issuer import runtime_rpc
        from incus_lease_issuer.identity import Denied
        from dataclasses import replace

        # Relative timestamps from the Runner01 lease in run 48701130280.
        accepted = 0
        authorization_expires = 286
        original_fence_expires = 279.598
        failed_incus_exec = 281.685
        verified_renewal_duration = 151
        config = replace(self.config(80), renewal_lead_seconds=200)
        runtime_rpc._validate_early_renewal({"renewal_lead_seconds": 200, "initial_transition_minimum_seconds": 80})
        for lead, minimum in ((200, 120), (150, 80), (199, 80)):
            with self.subTest(lead=lead, minimum=minimum), self.assertRaisesRegex(Denied, "runtime-early-renewal-policy"):
                runtime_rpc._validate_early_renewal({"renewal_lead_seconds": lead, "initial_transition_minimum_seconds": minimum})

        with patch.object(client.time, "time", return_value=accepted), \
             patch.dict(client._CONFIGURATIONS, {"test-cell": "a" * 64}, clear=True), \
             patch.dict(client._RENEWAL_LEADS, {"test-cell": 150}, clear=True):
            original_renewal = client._heartbeat_at("test-cell", authorization_expires)
            self.assertLess(original_fence_expires, failed_incus_exec)
            self.assertLess(failed_incus_exec, original_renewal + verified_renewal_duration)
            with patch.dict(client._RENEWAL_LEADS, {"test-cell": 200}, clear=True):
                renewal = client._heartbeat_at("test-cell", authorization_expires)

        wait, preparation_deadline = runtime_rpc._initial_transition_budget(
            config, authorization_expires, accepted, derived=True)
        self.assertEqual((wait, preparation_deadline, renewal), (84, 85, 86))
        self.assertGreater(original_fence_expires - (renewal + client.CONTINUOUS_FENCE_PRE_CHALLENGE_SECONDS + 34), 9)
        with self.assertRaisesRegex(Denied, "runtime-initial-authorization-budget"):
            runtime_rpc._initial_transition_budget(config, 281, accepted, derived=True)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootInitialBudgetTests(unittest.TestCase):
    """Real sealed configuration, Unix RPC and Ledger; native provider is modeled."""
    from test_github_runner_incus_runtime_rpc import RootRuntimeTests as _fixture
    setUpClass = classmethod(lambda cls: cls._fixture.setUpClass())
    setUp = _fixture.setUp
    seal = _fixture.seal
    invoke = _fixture.invoke

    def test_root_sealed_floor_is_checked_before_runtime_prepare(self):
        from incus_lease_issuer import ledger
        self.value.update(initial_transition_timeout_seconds=300, initial_transition_minimum_seconds=180)
        self.seal()
        self.assertEqual(self.rpc._config.initial_transition_minimum_seconds, 180)
        before = self.store.read(self.lease)
        with patch.object(ledger.Ledger, "runtime_prepare", autospec=True) as prepare:
            result, replies = self.invoke("run", token_changes={"exp": int(time.time()) + 200})
        prepare.assert_not_called()
        self.assertEqual(result["disposition"], "denied-before-intent")
        self.assertEqual([reply["type"] for reply in replies], ["challenge", "failure"])
        self.assertEqual(self.store.read(self.lease), before)

    def test_invalid_sealed_floor_rejected_and_absent_field_retains_legacy(self):
        from incus_lease_issuer.identity import Denied
        for floor in (True, 0, 301, "180"):
            self.value.update(initial_transition_timeout_seconds=300, initial_transition_minimum_seconds=floor)
            with self.subTest(floor=floor), self.assertRaises(Denied):
                self.seal()
        self.value.pop("initial_transition_minimum_seconds")
        self.seal()
        self.assertIsNone(self.rpc._config.initial_transition_minimum_seconds)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootBootstrapInitialBudgetTests(unittest.TestCase):
    from test_github_runner_incus_run_factory import RootBootstrapTests as _fixture
    setUpClass = classmethod(lambda cls: cls._fixture.setUpClass())
    setUp = _fixture.setUp
    seal = _fixture.seal

    def test_bootstrap_accepts_only_root_sealed_bounded_floor(self):
        from incus_lease_issuer.identity import Denied
        self.assertNotIn("initial_transition_minimum_seconds", self.bootstrap.value["runtime"])
        self.value["runtime"].update(initial_transition_timeout_seconds=300,
                                     initial_transition_minimum_seconds=180)
        self.seal()
        self.assertEqual(self.bootstrap.value["runtime"]["initial_transition_minimum_seconds"], 180)
        for minimum in (True, 0, 301, "180"):
            self.value["runtime"]["initial_transition_minimum_seconds"] = minimum
            with self.subTest(minimum=minimum), self.assertRaises(Denied):
                self.seal()
