"""Bounded private diagnostics; synthetic requests never qualify native admission."""
from contextlib import nullcontext
import contextvars
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import syslog
from types import SimpleNamespace
import unittest
from unittest import mock

FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))
from incus_lease_issuer import identity, run_factory, runtime_entry, runtime_rpc


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.uid = mock.patch.object(os, "geteuid", return_value=0)
        self.uid.start()
        self.addCleanup(self.uid.stop)
        self.sink = mock.patch.object(socket, "socket")
        self.socket = self.sink.start()
        self.log = self.socket.return_value.__enter__.return_value.sendto
        self.addCleanup(self.sink.stop)

    def record(self, index=-1):
        raw, destination = self.log.call_args_list[index].args
        self.assertEqual(destination, "/dev/log")
        prefix = "<" + str(syslog.LOG_AUTHPRIV | syslog.LOG_ERR) + ">lit-incus-runtime-v2: "
        self.assertTrue(raw.startswith(prefix.encode()))
        self.assertLess(len(raw), 4096)
        self.socket.assert_called_with(socket.AF_UNIX,
                                       socket.SOCK_DGRAM | socket.SOCK_CLOEXEC | socket.SOCK_NONBLOCK)
        value = json.loads(raw[len(prefix):])
        self.assertEqual(set(value), {"schema", "component", "stage", "reason", "wall_ms", "cpu_ms", "counts"})
        self.assertEqual(value["schema"], 1)
        self.assertEqual(value["component"], "incus-runtime-v2")
        for key in ("wall_ms", "cpu_ms"):
            self.assertIs(type(value[key]), int)
            self.assertGreaterEqual(value[key], 0)
            self.assertLessEqual(value[key], 86400000)
        return value

    def test_exhausted_namespace_census_reports_fixed_reason_and_preserves_hold(self):
        from incus_lease_issuer import network_fence

        with mock.patch.object(network_fence, "_namespace_refs_drained_once",
                               side_effect=ProcessLookupError("private process detail")) as scan:
            with self.assertRaises(network_fence.KernelHold):
                with identity._diagnostic_request():
                    network_fence._namespace_refs_drained(-1, None, 0)
        self.assertEqual(scan.call_count, network_fence._PROC_CENSUS_ACQUIRE_LIMIT)
        record = self.record()
        self.assertEqual((record["stage"], record["reason"]),
                         ("namespace-census", "fence-proc-acquire-unstable"))
        self.assertEqual(record["counts"], [["namespace-census", 1, 0]])

    def test_namespace_census_reports_typed_errors_without_private_details(self):
        from incus_lease_issuer import network_fence

        cases = (("fence-proc-bounds", "fence-proc-bounds"), ("fence-pidfd-getfd", "fence-pidfd-getfd"),
                 ("fence-namespace-socket-live", "fence-namespace-socket-live"),
                 ("fence-pidfd-getfd synthetic-private-detail", "unclassified"))
        for reason, expected in cases:
            with self.subTest(reason=reason), mock.patch.object(network_fence, "_namespace_refs_drained_once",
                                                                side_effect=identity.Denied(reason)):
                with self.assertRaises(identity.Denied), identity._diagnostic_request():
                    network_fence._namespace_refs_drained(-1, None, 0)
            report = self.record()
            self.assertEqual((report["stage"], report["reason"]), ("namespace-census", expected))
        self.assertNotIn(b"synthetic-private-detail", self.log.call_args.args[0])

    def test_success_and_inactive_helpers_do_not_log(self):
        @identity._diagnostic_step("collector")
        def success():
            return "same-result"
        self.assertEqual(success(), "same-result")
        with identity._diagnostic_request():
            self.assertEqual(success(), "same-result")
        self.assertIsNone(identity._DIAGNOSTIC.get())
        self.log.assert_not_called()

    def test_exact_allowlist_never_formats_or_reflects_exceptions(self):
        class EvilString(str):
            def __hash__(self):
                raise AssertionError("diagnostics hashed an untrusted string subclass")
            def __eq__(self, other):
                raise AssertionError("diagnostics compared an untrusted string subclass")
            def __str__(self):
                raise AssertionError("diagnostics formatted an untrusted string subclass")
        class EvilException(Exception):
            def __getattribute__(self, name):
                raise AssertionError("diagnostics inspected a foreign exception")
            def __str__(self):
                raise AssertionError("diagnostics formatted a foreign exception")
            def __repr__(self):
                raise AssertionError("diagnostics represented a foreign exception")
        class ForeignDenied(identity.Denied):
            def __getattribute__(self, name):
                raise AssertionError("diagnostics inspected a foreign Denied subclass")
        cases = [identity.Denied(), identity.Denied("synthetic-secret-api"),
                 identity.Denied("stale-observation", "synthetic-secret-oidc"),
                 identity.Denied(["stale-observation"]), identity.Denied({"token": "synthetic-secret-api"}),
                 identity.Denied("stale-observation\nsynthetic-secret-api"),
                 identity.Denied("stale-observation\x00"), identity.Denied("x" * 100000),
                 identity.Denied(EvilString("stale-observation")), EvilException(), ForeignDenied()]
        for error in cases:
            with identity._diagnostic_request():
                identity._diagnostic_failed("native-assignment", error)
            self.assertEqual(self.record()["reason"], "unclassified")
        with identity._diagnostic_request():
            identity._diagnostic_failed("native-assignment", identity.Denied("stale-observation"))
        self.assertEqual(self.record()["reason"], "stale-observation")
        self.assertNotIn("synthetic-secret", str(self.log.call_args_list))

    def test_fixed_third_history_reason_is_allowed_without_reflecting_neighbors(self):
        for reason, expected in (("continuation-third-native-drift", "continuation-third-native-drift"),
                                 ("continuation-first-parent", "continuation-first-parent"),
                                 ("continuation-third-native-drift synthetic-secret", "unclassified")):
            with self.subTest(reason=reason), identity._diagnostic_request():
                identity._diagnostic_failed("native-histories", identity.Denied(reason))
            self.assertEqual(self.record()["reason"], expected)
        self.assertNotIn(b"synthetic-secret", self.log.call_args.args[0])

    def test_fixed_fourth_reason_is_allowed_without_reflecting_neighbors(self):
        for reason, expected in (("continuation-fourth-native-drift", "continuation-fourth-native-drift"),
                                 ("continuation-fourth-native-drift synthetic-secret", "unclassified")):
            with self.subTest(reason=reason), identity._diagnostic_request():
                identity._diagnostic_failed("native-histories", identity.Denied(reason))
            self.assertEqual(self.record()["reason"], expected)
        self.assertNotIn(b"synthetic-secret", self.log.call_args.args[0])

    def test_operating_stop_diagnostics_are_scoped_and_never_include_private_details(self):
        cases = (
            ("operating-outcome", identity.Denied("mutation-instance-drift"), "mutation-instance-drift"),
            ("operating-outcome", identity.Denied("mutation-instance-drift synthetic-private"), "unclassified"),
            ("operating-outcome", BlockingIOError("synthetic-private"), "operating-outcome-busy"),
            ("runtime-selected", identity.Denied("mutation-instance-drift"), "unclassified"),
            ("runtime-selected", BrokenPipeError("synthetic-private"), "runtime-connection-lost"),
            ("runtime-selected", identity.Denied("runtime-reply-timeout"), "runtime-reply-timeout"),
        )
        for stage, error, expected in cases:
            with self.subTest(stage=stage, reason=expected), identity._diagnostic_request():
                identity._diagnostic_failed(stage, error)
            self.assertEqual((self.record()["stage"], self.record()["reason"]), (stage, expected))
        self.assertNotIn("synthetic-private", str(self.log.call_args_list))

    def test_continuation_origin_phases_allow_only_fixed_read_reasons(self):
        cases = (
            ("continuation-origin-c12", "cleanup-storage-budget", "cleanup-storage-budget"),
            ("continuation-origin-c11", "cleanup-consumers-acquire-unstable",
             "cleanup-consumers-acquire-unstable"),
            ("continuation-origin-c10", "cleanup-storage-budget synthetic-private", "unclassified"),
            ("continuation-origin-c9", "continuation-ninth-retired-partial-drift", "unclassified"),
        )
        for stage, reason, expected in cases:
            with self.subTest(stage=stage, reason=reason), identity._diagnostic_request():
                identity._diagnostic_failed(stage, identity.Denied(reason))
            self.assertEqual((self.record()["stage"], self.record()["reason"]), (stage, expected))
        with identity._diagnostic_request():
            identity._diagnostic_failed("collector", identity.Denied("cleanup-storage-budget"))
        self.assertEqual(self.record()["reason"], "unclassified")
        self.assertNotIn(b"synthetic-private", self.log.call_args.args[0])

    def test_continuation_timeout_type_is_fixed_and_original_error_is_re_raised(self):
        class ForeignTimeout(subprocess.TimeoutExpired):
            pass

        @identity._diagnostic_step("continuation-origin-c12")
        def exact(error):
            raise error

        timeout = subprocess.TimeoutExpired(["synthetic-private-command"], 5,
                                            output=b"synthetic-private-output")
        with self.assertRaises(subprocess.TimeoutExpired) as raised:
            with identity._diagnostic_request():
                exact(timeout)
        self.assertIs(raised.exception, timeout)
        self.assertEqual((self.record()["stage"], self.record()["reason"]),
                         ("continuation-origin-c12", "subprocess-timeout-expired"))
        self.assertNotIn(b"synthetic-private", self.log.call_args.args[0])

        with self.assertRaises(ForeignTimeout):
            with identity._diagnostic_request():
                exact(ForeignTimeout("synthetic-private-subclass", 5))
        self.assertEqual((self.record()["stage"], self.record()["reason"]),
                         ("continuation-origin-c12", "unclassified"))
        self.assertNotIn(b"synthetic-private", self.log.call_args.args[0])

        with identity._diagnostic_request():
            identity._diagnostic_failed(
                "continuation-origin-c12", identity.Denied("subprocess-timeout-expired"))
        self.assertEqual(self.record()["reason"], "unclassified")
        with identity._diagnostic_request():
            identity._diagnostic_failed("engine-spawn", subprocess.TimeoutExpired("private", 5))
        self.assertEqual(self.record()["reason"], "unclassified")

    def test_authentic_c45_origin_abort_is_refined_without_retry_or_reclassification(self):
        # Sanitized from the independently qualified terminal run. Bind every
        # native locator used by this regression; no private stream is stored.
        fixture_path = Path(__file__).parent / "fixtures/g06-c45-origin-terminal-diagnostic.json"
        raw = fixture_path.read_bytes()
        observed = json.loads(raw)
        self.assertEqual(raw, json.dumps(observed, sort_keys=True, separators=(",", ":")).encode() + b"\n")
        self.assertEqual(observed, {
            "check_run_id": 145603020855,
            "job_id": 145603020855,
            "reason": "unclassified",
            "run_attempt": 1,
            "run_id": 47496623673,
            "stage": "continuation-origin",
            "terminal_graph_sha256":
                "bc852cd4b6a96ffdf0879d023c8a8288c4ef61841bb05e06a9baec256224d7dd",
            "timeout_proven": False,
        })

        receipt = {
            "retirement": {"catalogues": {"native_intake_catalogue": {}}},
            "previous_qualification": {"schema": 11},
        }
        failure = identity.Denied("synthetic-private-unclassified-origin")
        with mock.patch.object(run_factory, "_revalidate_twelfth_retirement",
                               side_effect=failure) as revalidate:
            with self.assertRaises(identity.Denied) as raised:
                with identity._diagnostic_request():
                    run_factory._continuation_origin_c12(
                        receipt, "/synthetic-private-ledger", {"run_id": observed["run_id"]})
        self.assertIs(raised.exception, failure)
        revalidate.assert_called_once_with(receipt["retirement"], receipt["previous_qualification"],
                                           "/synthetic-private-ledger", {"run_id": observed["run_id"]})
        self.assertEqual((self.record()["stage"], self.record()["reason"]),
                         ("continuation-origin-c12", "unclassified"))
        self.assertNotIn(b"synthetic-private", self.log.call_args.args[0])

    def test_continuation_origin_phase_helpers_do_not_repeat_failures(self):
        receipt = {
            "retirement": {"catalogues": {}, "original_bootstrap": {}},
            "previous_qualification": {},
            "previous_bank": {},
        }
        cases = (
            ("continuation-origin-c12", "_continuation_origin_c12",
             "_revalidate_twelfth_retirement", (receipt, "/ledger", {})),
            ("continuation-origin-c11", "_continuation_origin_c11",
             "_revalidate_eleventh_retirement", (receipt, "/ledger")),
            ("continuation-origin-c10", "_continuation_origin_c10",
             "_check_empty_previous_bank", (receipt, "/ledger")),
            ("continuation-origin-c9", "_continuation_origin_c9",
             "_ninth_retired_partial_projection", (receipt, "/ledger", {})),
        )
        for stage, helper_name, target_name, args in cases:
            failure = identity.Denied("cleanup-storage-budget")
            extra = (mock.patch.object(run_factory.ledger, "_observe_historical_bank")
                     if stage == "continuation-origin-c9" else nullcontext())
            with (self.subTest(stage=stage), extra,
                  mock.patch.object(run_factory, target_name, side_effect=failure) as target):
                with self.assertRaises(identity.Denied) as raised:
                    with identity._diagnostic_request():
                        getattr(run_factory, helper_name)(*args)
                self.assertIs(raised.exception, failure)
                target.assert_called_once()
                self.assertEqual((self.record()["stage"], self.record()["reason"]),
                                 (stage, "cleanup-storage-budget"))

    def test_engine_spawn_records_only_fixed_startup_failures(self):
        for reason, expected in (
            ("engine-cidfile", "engine-cidfile"),
            ("engine-supervisor-exited-before-tracking", "engine-supervisor-exited-before-tracking"),
            ("engine-cidfile synthetic-secret", "unclassified"),
        ):
            with self.subTest(reason=reason), identity._diagnostic_request():
                identity._diagnostic_failed("engine-spawn", identity.Denied(reason))
            self.assertEqual(self.record()["stage"], "engine-spawn")
            self.assertEqual(self.record()["reason"], expected)
        self.assertNotIn(b"synthetic-secret", self.log.call_args.args[0])

    def test_first_inner_error_survives_wrapping_with_one_terminal_record(self):
        @identity._diagnostic_step("collector")
        def inner():
            raise identity.Denied("collector-maps-changed")
        @identity._diagnostic_step("native-current")
        def outer():
            try:
                inner()
            except identity.Denied:
                raise identity.Denied("bootstrap-native-denied") from None
        with self.assertRaisesRegex(identity.Denied, "bootstrap-native-denied"):
            with identity._diagnostic_request():
                outer()
        self.log.assert_called_once()
        value = self.record()
        self.assertEqual((value["stage"], value["reason"]), ("collector", "collector-maps-changed"))
        self.assertEqual(value["counts"], [["collector", 1, 0], ["native-current", 1, 0]])
        self.assertIsNone(identity._DIAGNOSTIC.get())

    def test_nested_and_copied_contexts_do_not_mutate_parent_state(self):
        with identity._diagnostic_request():
            contextvars.copy_context().run(identity._diagnostic_failed, "collector",
                                          identity.Denied("collector-maps-changed"))
            self.assertIsNone(identity._DIAGNOSTIC.get().stage)
            identity._diagnostic_failed("native-current", identity.Denied("stale-observation"))
            before = identity._DIAGNOSTIC.get()
            with identity._diagnostic_request():
                identity._diagnostic_failed("observer-lookup", identity.Denied("run-config-lookup-unique"))
            self.assertIs(identity._DIAGNOSTIC.get(), before)
        self.assertEqual(self.log.call_count, 2)
        self.assertEqual(self.record(0)["stage"], "observer-lookup")
        self.assertEqual(self.record(1)["stage"], "native-current")
        self.assertIsNone(identity._DIAGNOSTIC.get())

    def entry(self):
        connected = mock.Mock()
        self.enterContext(mock.patch.object(runtime_entry, "_single_thread"))
        self.enterContext(mock.patch.object(runtime_entry.socket_entry, "_connected_stdin", return_value=connected))
        self.enterContext(mock.patch.object(runtime_entry, "_anchor", return_value=(
            {"schema": 2, "bootstrap_path": "/fixed-private-bootstrap", "bootstrap_sha256": "a" * 64},
            object(), object())))
        writes = self.enterContext(mock.patch.object(runtime_rpc, "_write"))
        return connected, writes

    def test_entry_bootstrap_load_failure_is_recorded_before_public_denial(self):
        connected, writes = self.entry()
        self.enterContext(mock.patch.object(runtime_rpc.admission, "_socket"))
        self.enterContext(mock.patch.object(runtime_rpc, "_read", return_value={
            "schema": 2, "cell": "approved-heavy", "operation": "run"}))
        self.enterContext(mock.patch.object(run_factory, "load_bootstrap",
            side_effect=identity.Denied("bootstrap-policy-changed")))
        self.assertEqual(runtime_entry.serve_inherited(), 1)
        writes.assert_called_once_with(connected, {"schema": 2, "type": "failure", "operation": "run",
                                                  "disposition": "denied-before-intent"})
        connected.close.assert_called_once()
        self.log.assert_called_once()
        self.assertEqual((self.record()["stage"], self.record()["reason"]),
                         ("bootstrap", "bootstrap-policy-changed"))
        self.assertIsNone(identity._DIAGNOSTIC.get())

    def test_entry_and_dispatch_share_one_terminal_scope_and_first_error(self):
        connected, writes = self.entry()
        obj, _ = self.bootstrap()
        self.enterContext(mock.patch.object(run_factory, "challenge_bootstrap",
            side_effect=identity.Denied("collector-maps-changed")))
        self.enterContext(mock.patch.object(runtime_rpc, "BootstrapRuntimeRPC", return_value=obj))
        self.assertEqual(runtime_entry.serve_inherited(), 1)
        self.log.assert_called_once()
        self.assertEqual(self.record()["reason"], "collector-maps-changed")
        connected.close.assert_called_once()
        self.assertIsNone(identity._DIAGNOSTIC.get())

    def test_counts_saturate_and_unknown_stage_is_not_reflected(self):
        @identity._diagnostic_step("installation")
        def read():
            return 17
        with identity._diagnostic_request():
            for _ in range(1100):
                self.assertEqual(read(), 17)
            identity._diagnostic_failed("synthetic-secret-selector", identity.Denied("stale-observation"))
            self.assertIsNone(identity._DIAGNOSTIC.get().stage)
            identity._diagnostic_failed("collector", identity.Denied("collector-maps-changed"))
        self.assertEqual(self.record()["counts"], [["installation", 1024, 1024]])
        with self.assertRaisesRegex(ValueError, "unknown-private-diagnostic-stage"):
            identity._diagnostic_step("synthetic-secret-selector")

    def test_sink_failure_preserves_original_exception_and_no_output(self):
        error = identity.Denied("stale-observation")
        self.log.side_effect = BlockingIOError("synthetic-secret-syslog-error")
        with self.assertRaises(identity.Denied) as raised:
            with identity._diagnostic_request():
                identity._diagnostic_failed("native-assignment", error)
                raise error
        self.assertIs(raised.exception, error)
        self.log.assert_called_once()
        self.assertIsNone(identity._DIAGNOSTIC.get())

    def bootstrap(self):
        obj = runtime_rpc.BootstrapRuntimeRPC("/fixed-private-bootstrap", "a" * 64)
        bootstrap = SimpleNamespace(collector=object(), value={
            "runtime": {"authentication_timeout_seconds": 60},
            "source_identity": {"runner_id": 78, "service_uid": 2101},
        })
        self.enterContext(mock.patch.object(runtime_rpc.admission, "_socket"))
        self.enterContext(mock.patch.object(run_factory, "load_bootstrap", return_value=bootstrap))
        self.enterContext(mock.patch.object(runtime_rpc, "_read", return_value={
            "schema": 2, "cell": "approved-heavy", "operation": "run"}))
        writes = self.enterContext(mock.patch.object(runtime_rpc, "_write"))
        return obj, writes

    def test_before_intent_frame_and_denial_survive_logging_failure(self):
        obj, writes = self.bootstrap()
        self.enterContext(mock.patch.object(run_factory, "challenge_bootstrap",
                                           side_effect=identity.Denied("collector-maps-changed")))
        create = self.enterContext(mock.patch.object(run_factory, "create_run_configuration"))
        self.log.side_effect = RuntimeError("synthetic-secret-log-error")
        expected = {"schema": 2, "type": "failure", "operation": "run", "disposition": "denied-before-intent"}
        self.assertEqual(obj.handle(object()), expected)
        self.assertEqual(writes.call_args.args[1], expected)
        self.assertEqual(writes.call_count, 1)
        create.assert_not_called()
        self.log.assert_called_once()

    def test_staged_failure_keeps_unknown_hold_and_no_secret_in_log(self):
        obj, writes = self.bootstrap()
        self.enterContext(mock.patch.object(run_factory, "challenge_bootstrap", return_value={
            "nonce": "c" * 64, "audience": "synthetic-secret-audience", "expires_at": 1234}))
        self.enterContext(mock.patch.object(runtime_rpc, "_authentication", return_value={
            "nonce": "c" * 64, "token": "synthetic-secret-oidc", "api_token": "synthetic-secret-api"}))
        self.enterContext(mock.patch.object(run_factory, "verify_bootstrap_native", return_value=object()))
        @identity._diagnostic_step("intake-discovery")
        def fail(*args):
            raise identity.Denied("intake-artifact-digest")
        self.enterContext(mock.patch.object(run_factory, "create_run_configuration", side_effect=fail))
        expected = {"schema": 2, "type": "failure", "operation": "run", "disposition": "unknown-hold"}
        self.assertEqual(obj.handle(object()), expected)
        self.assertEqual(writes.call_count, 2)  # Original challenge and sole original failure.
        self.assertEqual(writes.call_args.args[1], expected)
        self.log.assert_called_once()
        self.assertEqual(self.record()["stage"], "intake-discovery")
        self.assertNotIn(b"synthetic-secret", self.log.call_args.args[0])
        self.assertNotIn(b"c" * 64, self.log.call_args.args[0])

    def test_successful_intake_preserves_original_reply_without_diagnostics(self):
        obj, writes = self.bootstrap()
        clock = SimpleNamespace(time=lambda: 1000, monotonic=lambda: 10)
        self.enterContext(mock.patch.object(runtime_rpc, "time", clock))
        self.enterContext(mock.patch.object(run_factory, "challenge_bootstrap", return_value={
            "nonce": "c" * 64, "audience": "synthetic-secret-audience", "expires_at": 1234}))
        self.enterContext(mock.patch.object(runtime_rpc, "_authentication", side_effect=lambda *_: {
            "nonce": "c" * 64, "token": "synthetic-secret-oidc", "api_token": "synthetic-secret-api"}))
        self.enterContext(mock.patch.object(run_factory, "verify_bootstrap_native",
            return_value=SimpleNamespace(policy=object(), expires_monotonic=60,
                                         identity=SimpleNamespace(valid_until=1234))))
        self.enterContext(mock.patch.object(run_factory, "create_run_configuration", return_value=SimpleNamespace(
            manifest_sha256="d" * 64, deadline=4321)))
        repeated = self.enterContext(mock.patch.object(run_factory, "require_bootstrap_native"))
        binding = self.enterContext(mock.patch.object(obj, "_binding"))
        expected = {"schema": 2, "type": "intake-ready", "operation": "run", "cell": "approved-heavy",
                    "configuration": "d" * 64, "deadline": 4321, "lease_created": False}
        self.assertEqual(obj.handle(object()), expected)
        self.assertEqual(writes.call_count, 2)
        self.assertEqual(writes.call_args.args[1], expected)
        self.socket.assert_not_called()
        repeated.assert_not_called()

        clock.monotonic = lambda: 60
        binding.reset_mock()
        self.assertEqual(obj.handle(object()), {
            "schema": 2, "type": "failure", "operation": "run", "disposition": "unknown-hold"})
        binding.assert_not_called()
        self.assertEqual(self.record()["reason"], "bootstrap-native-expired")

    def test_unavailable_journal_socket_never_replaces_original_denial(self):
        self.socket.side_effect = PermissionError("synthetic-secret-socket-error")
        error = identity.Denied("stale-observation")
        with self.assertRaises(identity.Denied) as raised:
            with identity._diagnostic_request():
                identity._diagnostic_failed("native-assignment", error)
                raise error
        self.assertIs(raised.exception, error)
        self.socket.assert_called_once()
        self.log.assert_not_called()
        self.assertIsNone(identity._DIAGNOSTIC.get())

    def test_handed_off_inner_failure_gets_no_second_reply(self):
        obj, writes = self.bootstrap()
        message = {"schema": 2, "cell": "approved-heavy", "operation": "run", "configuration": "b" * 64}
        self.enterContext(mock.patch.object(runtime_rpc, "_read", return_value=message))
        worker = runtime_rpc.ledger.Worker(2101, 78, 23456, 777, "12345678-1234-4234-8234-123456789abc")
        acquisition = object()
        begin = self.enterContext(mock.patch.object(runtime_rpc.collector, "begin_worker_acquisition",
                                                   return_value=(worker, acquisition)))
        discard = self.enterContext(mock.patch.object(runtime_rpc.collector, "discard_worker_acquisition"))
        resolve = self.enterContext(mock.patch.object(run_factory, "resolve_configuration", return_value=SimpleNamespace(
            runtime_config_path="/fixed-private-runtime", runtime_config_sha256="d" * 64)))
        def fail(connected, selected, *, worker_acquisition, pre_challenge_reads=None):
            self.assertEqual(worker_acquisition, (worker, acquisition))
            self.assertIsNone(pre_challenge_reads)
            identity._diagnostic_failed("runtime-selected", identity.Denied("stale-observation"))
            runtime_rpc._write(connected, {"schema": 2, "type": "failure", "operation": "run",
                                          "disposition": "unknown-hold"})
            raise identity.Denied("runtime-delivery-unknown")
        inner = self.enterContext(mock.patch.object(runtime_rpc, "RuntimeRPC"))
        inner.return_value._handle_selected.side_effect = fail
        connected = object()
        self.assertEqual(obj.handle(connected), {"type": "failure"})
        self.assertIs(begin.call_args.args[0], connected)
        self.assertEqual(resolve.call_args.args[1:], ("approved-heavy", "b" * 64))
        self.assertEqual(resolve.call_args.kwargs, {
            "initial_run": True,
            "post_read_origin_only": False,
        })
        discard.assert_called_once_with(acquisition)
        self.assertEqual(writes.call_count, 1)
        self.log.assert_called_once()
        self.assertEqual(self.record()["stage"], "runtime-selected")


if __name__ == "__main__":
    unittest.main()
