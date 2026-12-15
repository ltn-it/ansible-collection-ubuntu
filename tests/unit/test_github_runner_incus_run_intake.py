"""Inert memory acquisition/real Root FD tests; no native job authority.

Only HTTPS IO is modeled. The existing acquisition fixture's credential file is
removed before calls, demonstrating that the new memory path needs no file.
The separate intake-ticket/native dispatcher integration is not modeled as PASS.
"""
from dataclasses import asdict, replace
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

import test_github_runner_incus_generation_acquisition as transport
import test_github_runner_incus_generation_publisher as archives
import test_github_runner_incus_collector as collector_fixtures

FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))
from incus_lease_issuer import (collector, generation_acquisition as acquisition, identity, installation, kernel,
                                ledger, run_factory, run_intake as intake, service)
from incus_lease_issuer.identity import Denied


class MemoryBoundaryTests(unittest.TestCase):
    def test_nonroot_denies_before_io_or_metadata(self):
        with mock.patch.object(intake.os, "geteuid", return_value=501):
            for call in (lambda: intake._acquire_memory(None, "not-a-secret", artifact_fd=-1,
                                                       source_fd=-1, controller_fd=-1),
                         lambda: intake._validate_archives(None, artifact_fd=-1,
                                                           source_fd=-1, controller_fd=-1)):
                with self.assertRaisesRegex(Denied, "intake-root-required"):
                    call()

    def test_request_has_no_credential_path_url_or_reader(self):
        self.assertNotIn("credential_path", intake.MemoryRequest.__dataclass_fields__)
        self.assertNotIn("credential_sha256", intake.MemoryRequest.__dataclass_fields__)
        with self.assertRaises(TypeError):
            intake.MemoryRequest(reader=object())
        with self.assertRaises(TypeError):
            intake._acquire_memory(None, "not-a-secret", artifact_fd=-1, source_fd=-1,
                                   controller_fd=-1, url="https://foreign/")


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootMemoryTests(unittest.TestCase):
    def setUp(self):
        # Reuse the actual bounded HTTPS response fixture, not its test methods.
        self.fx = transport.RootGenerationAcquisitionTests(methodName="runTest")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.credential.unlink()
        old = self.fx.request
        self.request = intake.MemoryRequest(old.source, old.controller, old.artifact,
            old.max_archive_bytes, old.max_tree_entries, old.max_file_bytes, old.total_timeout_seconds)
        self.token = self.fx.token.decode().strip()
        # Native repo reads established V is public; the explicit anonymous
        # controller policy must validate this field, never infer visibility.
        self.fx.json("/repos/" + acquisition.VALIDATION,
                     {"id": self.request.controller.repository_id, "full_name": acquisition.VALIDATION, "private": False})

    def acquire(self, request=None, **fd_changes):
        fds = dict(zip(("artifact_fd", "source_fd", "controller_fd"), self.fx.fds))
        fds.update(fd_changes)
        with mock.patch.object(acquisition.http.client, "HTTPSConnection", side_effect=self.fx.factory):
            return intake._acquire_memory(self.request if request is None else request, self.token, **fds)

    def test_same_memory_token_authenticated_native_download_and_no_tokenfile(self):
        result = self.acquire()
        self.assertEqual(result.artifact_sha256, hashlib.sha256(self.fx.artifact).hexdigest())
        self.assertEqual(result.source.commit_sha, self.request.source.commit_sha)
        self.assertFalse(self.fx.credential.exists())
        self.assertEqual({p.name for p in self.fx.root.iterdir()},
                         {"artifact.zip", "source.tar.gz", "controller.tar.gz"})
        for host, method, path, headers in self.fx.calls:
            self.assertEqual(method, "GET")
            authenticated_source = host == acquisition.API and path.startswith("/repos/" + acquisition.SUPPLEMENTARY)
            self.assertEqual(headers.get("Authorization"), "Bearer " + self.token if authenticated_source else None)
        self.assertNotIn(self.token, repr(result))

    def test_anonymous_controller_reader_requires_actual_public_identity_no_auth_fallback(self):
        self.fx.json("/repos/" + acquisition.VALIDATION,
                     {"id": self.request.controller.repository_id, "full_name": acquisition.VALIDATION, "private": True})
        with self.assertRaises(Denied):
            self.acquire()
        self.assertTrue(all("Authorization" not in headers for host, _, path, headers in self.fx.calls
                            if host == acquisition.API and path.startswith("/repos/" + acquisition.VALIDATION)))
        self.assertFalse(any("/actions/artifacts/" in path for _, _, path, _ in self.fx.calls))
        self.assertTrue(all(os.fstat(fd).st_size == 0 for fd in self.fx.fds))

    def test_wrong_source_workflow_attempt_and_modern_domain_deny_before_io(self):
        for item in (replace(self.request.artifact, run_attempt=2),
                     replace(self.request.artifact, workflow_id=214182491),
                     replace(self.request.artifact, head_sha="9" * 40),
                     acquisition.MainArtifactRequest(**asdict(self.request.artifact), request_id="9" * 64)):
            with self.subTest(item=type(item).__name__), self.assertRaises(Denied):
                self.acquire(replace(self.request, artifact=item))
        self.assertEqual(self.fx.calls, [])

    def test_fd_alias_and_nonempty_never_issue_http(self):
        with self.assertRaises(Denied):
            self.acquire(source_fd=self.fx.fds[0])
        os.write(self.fx.fds[0], b"prior unknown partial")
        with self.assertRaises(Denied):
            self.acquire()
        self.assertEqual(self.fx.calls, [])

    def test_artifact_digest_drift_retains_partial_without_retry(self):
        request = replace(self.request, artifact=replace(self.request.artifact, digest_sha256="0" * 64))
        self.fx.artifact_metadata["digest"] = "sha256:" + "0" * 64
        self.fx.json(self.fx.artifact_path, self.fx.artifact_metadata)
        with self.assertRaisesRegex(Denied, "^intake-acquisition-held$"):
            self.acquire(request)
        self.assertGreater(os.fstat(self.fx.fds[0]).st_size, 0)
        downloads = [p for h, _, p, _ in self.fx.calls if h == "productionresultssa1.blob.core.windows.net"]
        self.assertEqual(len(downloads), 1)
        with self.assertRaises(Denied):
            self.acquire(request)
        self.assertEqual(len([p for h, _, p, _ in self.fx.calls
                              if h == "productionresultssa1.blob.core.windows.net"]), 1)

    def test_real_download_digest_failure_keeps_fixed_diagnostic_and_public_denial(self):
        import test_github_runner_incus_runtime_diagnostics as diagnostics
        diag = diagnostics.DiagnosticsTests(methodName="runTest")
        diag.setUp(); self.addCleanup(diag.doCleanups)
        request = replace(self.request, artifact=replace(self.request.artifact, digest_sha256="0" * 64))
        self.fx.artifact_metadata["digest"] = "sha256:" + "0" * 64
        self.fx.json(self.fx.artifact_path, self.fx.artifact_metadata)
        with self.assertRaisesRegex(Denied, "^intake-acquisition-held$"):
            with identity._diagnostic_request():
                self.acquire(request)
        diag.log.assert_called_once()
        record = diag.record()
        self.assertEqual((record["stage"], record["reason"]),
                         ("snapshot-acquisition", "acquisition-download-digest"))
        self.assertNotIn(self.token.encode(), diag.log.call_args.args[0])
        self.assertGreater(os.fstat(self.fx.fds[0]).st_size, 0)
        self.assertEqual(len([path for host, _, path, _ in self.fx.calls
                             if host == "productionresultssa1.blob.core.windows.net"]), 1)

    def test_native_drift_after_download_denies_and_redacts_transport_error(self):
        count = 0
        def drift(host, method, path):
            nonlocal count
            if host == acquisition.API and path == self.fx.run_path:
                count += 1
                if count == 2:
                    raise RuntimeError(self.token + " signed-query-and-private-body")
        self.fx.callback = drift
        with self.assertRaisesRegex(Denied, "^intake-acquisition-held$") as caught:
            self.acquire()
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn(self.token, str(caught.exception))
        self.assertTrue(all(os.fstat(fd).st_size > 0 for fd in self.fx.fds))

    def valid_archives(self):
        source = {"galaxy.yml": b"version: 1.2.3\n", "README.md": b"inert source"}
        controller = {".github/actions/run-quality-profile/" + name: (name + " inert").encode()
                      for name in intake.publisher.engine.CONTROLLER_FILES}
        source_raw, source_proof = archives.git_input(acquisition.SUPPLEMENTARY, 1103407173, "a" * 40, source)
        controller_raw, controller_proof = archives.git_input(acquisition.VALIDATION, 1269461997, "b" * 40, controller)
        candidate, _ = archives.candidate_zip({"README.md": source["README.md"]})
        for fd, raw in zip(self.fx.fds, (candidate, source_raw, controller_raw)):
            os.write(fd, raw)
            os.fsync(fd)
        artifact = replace(self.request.artifact, digest_sha256=archives.digest(candidate), size_in_bytes=len(candidate))
        proof = acquisition.Acquisition(source_proof, controller_proof, artifact,
            archives.digest(candidate), len(candidate), "c" * 64)
        return proof

    def validate(self, proof):
        return intake._validate_archives(proof, **dict(zip(("artifact_fd", "source_fd", "controller_fd"), self.fx.fds)))

    def test_real_archives_git_blobs_inner_checks_and_controller_inventory(self):
        proof = self.valid_archives()
        offsets = [os.lseek(fd, 0, os.SEEK_CUR) for fd in self.fx.fds]
        result = self.validate(proof)
        self.assertIs(type(result), intake.RootRunSnapshot)
        self.assertEqual(result.acquisition, proof)
        self.assertEqual(set(dict(result.controller_files)), intake.publisher.engine.CONTROLLER_FILES)
        self.assertEqual(len(result.snapshot_sha256), 64)
        self.assertEqual([os.lseek(fd, 0, os.SEEK_CUR) for fd in self.fx.fds], offsets)
        self.assertEqual(self.validate(proof), result)
        self.assertFalse(hasattr(result, "qualified"))

    def test_corruption_mode_and_forged_git_oid_denied(self):
        proof = self.valid_archives()
        bad_entry = replace(proof.source.files[0], oid="0" * 40)
        with self.assertRaises(Denied):
            self.validate(replace(proof, source=replace(proof.source, files=(bad_entry,) + proof.source.files[1:])))
        os.fchmod(self.fx.fds[1], 0o644)
        with self.assertRaises(Denied):
            self.validate(proof)
        os.fchmod(self.fx.fds[1], 0o600)
        os.pwrite(self.fx.fds[0], b"X", 0)
        with self.assertRaises(Denied):
            self.validate(proof)

    def test_parsing_time_file_change_denied_even_when_bytes_restored(self):
        proof = self.valid_archives()
        original = intake.publisher._candidate
        def change(raw, workspace):
            answer = original(raw, workspace)
            os.fchmod(self.fx.fds[1], 0o640)
            os.fchmod(self.fx.fds[1], 0o600)
            return answer
        with mock.patch.object(intake.publisher, "_candidate", side_effect=change):
            with self.assertRaisesRegex(Denied, "^intake-archives-held$"):
                self.validate(proof)

    def native_policy(self):
        native = SimpleNamespace(repository=acquisition.SUPPLEMENTARY, repository_id=1103407173,
            workflow_id=214182490, workflow_path=".github/workflows/collection-ci.yml",
            caller_sha=self.request.source.commit_sha, reusable_repository=acquisition.VALIDATION,
            reusable_path=".github/workflows/collection-quality-profile-isolated.yml",
            reusable_sha=self.request.controller.commit_sha)
        who = SimpleNamespace(run_id=501, caller_sha=native.caller_sha, reusable_sha=native.reusable_sha)
        self.fx.json("/repos/" + native.repository + "/branches/main",
                     {"name": "main", "protected": True, "commit": {"sha": native.caller_sha}})
        self.fx.json("/repos/" + native.reusable_repository + "/branches/main",
                     {"name": "main", "protected": True, "commit": {"sha": native.reusable_sha}})
        self.fx.json("/repos/" + native.reusable_repository + "/compare/" + native.reusable_sha + "..." + native.reusable_sha,
                     {"status": "identical", "base_commit": {"sha": native.reusable_sha},
                      "merge_base_commit": {"sha": native.reusable_sha}})
        self.inventory_path = "/repos/" + native.repository + "/actions/runs/501/artifacts?per_page=100&page=1"
        self.fx.json(self.inventory_path, {"total_count": 1, "artifacts": [self.fx.artifact_metadata]})
        return SimpleNamespace(identity=native), who

    def derive(self, selected, who):
        with mock.patch.object(acquisition.http.client, "HTTPSConnection", side_effect=self.fx.factory):
            return intake._native_request(selected, who, self.token, intake.time.monotonic() + 30, 29)

    def test_actual_native_inventory_derives_request_no_job_artifact_arguments(self):
        selected, who = self.native_policy()
        result = self.derive(selected, who)
        self.assertEqual(result.source, self.request.source)
        self.assertEqual(result.controller, self.request.controller)
        self.assertEqual(result.artifact, self.request.artifact)
        self.assertEqual(result.total_timeout_seconds, 29)
        self.assertFalse(self.fx.credential.exists())

    def test_main_advance_unpublished_controller_duplicate_or_incomplete_inventory_deny(self):
        selected, who = self.native_policy()
        self.fx.json("/repos/" + acquisition.SUPPLEMENTARY + "/branches/main",
                     {"name": "main", "protected": True, "commit": {"sha": "8" * 40}})
        with self.assertRaises(Denied):
            self.derive(selected, who)
        selected, who = self.native_policy()
        prefix = "/repos/" + acquisition.VALIDATION + "/compare/" + selected.identity.reusable_sha
        self.fx.json(prefix + "..." + selected.identity.reusable_sha, {"status": "diverged"})
        with self.assertRaises(Denied):
            self.derive(selected, who)
        for inventory in ({"total_count": 2, "artifacts": [self.fx.artifact_metadata]},
                          {"total_count": 2, "artifacts": [self.fx.artifact_metadata] * 2},
                          {"total_count": 1, "artifacts": [{**self.fx.artifact_metadata, "expired": True}]}):
            selected, who = self.native_policy()
            self.fx.json(self.inventory_path, inventory)
            with self.subTest(inventory=inventory["total_count"]), self.assertRaises(Denied):
                self.derive(selected, who)
        self.assertFalse(any(path.endswith("/zip") for _, _, path, _ in self.fx.calls))

    def test_public_entry_rejects_opaque_ticket_before_discovery_or_fd_effect(self):
        # Models only the approved fixed native-validator rejection. It never
        # mints a successful ticket or calls a native server/assignment reader.
        with mock.patch.object(intake.admission, "require_intake_native", create=True,
                               side_effect=Denied("native ticket rejected")) as guard:
            with self.assertRaisesRegex(Denied, "^intake-snapshot-held$"):
                intake.acquire_run_snapshot(object(), object(), object(), "fake-oidc", self.token,
                    **dict(zip(("artifact_fd", "source_fd", "controller_fd"), self.fx.fds)))
        self.assertEqual(guard.call_count, 1)
        self.assertEqual(self.fx.calls, [])
        self.assertTrue(all(os.fstat(fd).st_size == 0 for fd in self.fx.fds))

    def test_auth_expiry_after_download_never_reaches_archive_seal(self):
        # Ticket/metadata/download are modeled to isolate this lifecycle guard;
        # actual native proof issuance belongs to the owner's admission tests.
        selected, who = self.native_policy()
        answers = [(object(), who, 60)]
        answers.append(answers[0])
        answers.append(Denied("original JWT expired"))
        with mock.patch.object(intake.admission, "require_intake_native", create=True, side_effect=answers), \
             mock.patch.object(intake, "_native_request", return_value=self.request), \
             mock.patch.object(intake, "_acquire_memory", return_value=object()) as download, \
             mock.patch.object(intake, "_validate_archives") as seal:
            with self.assertRaisesRegex(Denied, "^intake-snapshot-held$"):
                intake.acquire_run_snapshot(object(), object(), selected, "fake-oidc", self.token,
                    **dict(zip(("artifact_fd", "source_fd", "controller_fd"), self.fx.fds)))
        self.assertEqual(download.call_count, 1)
        self.assertIsNotNone(download.call_args.kwargs["_absolute_deadline"])
        seal.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootStageTests(unittest.TestCase):
    """Real durable files/archive checks; only HTTPS/native ticket modeled."""

    def setUp(self):
        self.helper = RootMemoryTests(methodName="runTest")
        self.helper.setUp()
        self.addCleanup(self.helper.doCleanups)
        self.fx = self.helper.fx
        candidate, _ = archives.candidate_zip(self.fx.source_files)
        self.fx.artifact = candidate
        self.fx.artifact_metadata.update(digest="sha256:" + archives.digest(candidate), size_in_bytes=len(candidate))
        self.fx.json(self.fx.artifact_path, self.fx.artifact_metadata)
        self.fx.routes[("productionresultssa1.blob.core.windows.net", "/actions-results/fixture?sig=fake-SAS-secret")] = (
            200, candidate, {})
        self.selected, _ = self.helper.native_policy()
        native = self.selected.identity
        self.selected.identity = identity.Policy(native.repository, native.repository_id, 762301,
            native.caller_sha, native.workflow_id, native.workflow_path, native.reusable_repository,
            native.reusable_path, native.reusable_sha, 78, "incus-runner-01", 996,
            frozenset({76040632, 247824904}),
            "repo:ltn-it/ansible-collection-supplementary:environment:heavy-isolated-pilot",
            required_native_job_name="Heavy exact fixture")
        self.selected.custody_policy_sha256 = "d" * 64
        self.worker = ledger.Worker(996, 78, 451, 986, "11111111-2222-3333-4444-555555555555")
        self.who = identity.Identity(501, 551, 651, 78, 996, native.caller_sha, native.reusable_sha,
            int(intake.time.time()) + 300, "e" * 64, ledger.AUDIENCE + "f" * 64,
            identity.policy_digest(self.selected.identity))
        self.root = self.fx.root / "sealed-runs"
        self.root.mkdir(mode=0o700)
        self.patch = mock.patch.object(intake, "ROOT", str(self.root))
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.native_calls = 0

    def ticket(self, *args):
        self.native_calls += 1
        return self.worker, self.who, 240

    def collector_post_download(self, closures):
        fixture = collector_fixtures.CollectorCompositionTests(methodName="runTest")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)

        class Socket:
            def fileno(self):
                return 123

        def verify(*_):
            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(collector.os, "geteuid", return_value=0))
                stack.enter_context(mock.patch.object(collector, "_controls", return_value={}))
                stack.enter_context(mock.patch.object(service, "read_service", return_value=fixture.service))
                stack.enter_context(mock.patch.object(installation, "verify_installation", return_value=fixture.proof))
                stack.enter_context(mock.patch.object(kernel, "read_peer", return_value=fixture.peer))
                stack.enter_context(mock.patch.object(kernel, "read_boot_id",
                                                      return_value=collector_fixtures.lineage_fixtures.BOOT))
                stack.enter_context(mock.patch.object(kernel, "read_chain", return_value=fixture.fixture.snapshots))
                stack.enter_context(mock.patch.object(collector.time, "monotonic", return_value=10))
                observed = stack.enter_context(mock.patch.object(
                    collector, "_joined_closures", side_effect=closures))
                sock = Socket()
                first, token = collector.begin_worker_acquisition(
                    sock, fixture.policy, finish_maps_retry_until=12)
                self.assertEqual(collector.finish_worker_acquisition(token, sock, fixture.policy), first)
                self.assertEqual(observed.call_count, len(closures))
            return self.ticket()

        return verify

    def stage(self, ticket=None, *, expected_receipt_sha256=None):
        with mock.patch.object(intake.admission, "require_intake_native", create=True,
                               side_effect=self.ticket if ticket is None else ticket), \
             mock.patch.object(acquisition.http.client, "HTTPSConnection", side_effect=self.fx.factory):
            return intake.stage_run_snapshot(object(), object(), self.selected, "fake-oidc", self.helper.token,
                expected_receipt_sha256=expected_receipt_sha256)

    def downloads(self):
        return len([path for host, _, path, _ in self.fx.calls
                    if host == "productionresultssa1.blob.core.windows.net"])

    def stamps(self, directory):
        return {path.name: intake.installation._stamp(path.stat()) for path in Path(directory).iterdir()}

    def created_offer_readback(self, result, **boundary):
        stage = installation._open_directory(result.directory)
        fds = []
        try:
            intent, intent_sha, _ = intake._read_at(stage, "intent.json")
            sealed, _, _ = intake._read_at(stage, "sealed.json")
            binding = intent["binding"]
            request = intake.MemoryRequest(
                acquisition.CommitRequest(**binding["source"]),
                acquisition.CommitRequest(**binding["controller"]),
                acquisition.ArtifactRequest(**binding["artifact"]),
                acquisition.MAX_ARCHIVE, 20000, 512 * 1024 * 1024, 240)
            for name in intake.ARCHIVES:
                fds.append(os.open(name, installation.FILE_FLAGS, dir_fd=stage))
            return intake._read_created_offer(
                stage, binding, request, result.snapshot, intent_sha,
                sealed["archive_stamps"], tuple(fds), intake.time.monotonic() + 30,
                created=boundary.get("created", True),
                offer_snapshot=boundary.get("offer_snapshot", True),
                expected_receipt_sha256=boundary.get("expected_receipt_sha256"))
        finally:
            for descriptor in fds:
                os.close(descriptor)
            os.close(stage)

    def test_exclusive_stage_full_readback_and_readonly_same_run_reuse(self):
        result = self.stage()
        self.assertEqual(set(path.name for path in Path(result.directory).iterdir()), intake.INVENTORY)
        self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 for path in Path(result.directory).iterdir()))
        before = self.stamps(result.directory)
        self.assertEqual(self.downloads(), 1)
        reused = self.stage()
        self.assertEqual(reused, result)
        self.assertEqual(self.downloads(), 1)
        self.assertEqual(self.stamps(result.directory), before)
        self.assertGreater(self.native_calls, 6)
        self.assertFalse(self.fx.credential.exists())

    def test_created_offer_readback_is_narrow_and_returns_the_exact_snapshot(self):
        result = self.stage()
        readback, receipt = self.created_offer_readback(result)
        self.assertEqual((readback, receipt), (result.snapshot, result.receipt_sha256))
        for boundary in ({"created": False}, {"offer_snapshot": False},
                         {"expected_receipt_sha256": result.receipt_sha256}):
            with self.subTest(boundary=boundary), self.assertRaisesRegex(
                    Denied, "^intake-created-offer-boundary$"):
                self.created_offer_readback(result, **boundary)

    def test_created_offer_readback_rejects_a_byte_equal_replacement_inode(self):
        result = self.stage()
        target = Path(result.directory, "source.tar.gz")
        raw = target.read_bytes()
        saved = self.root / "created-offer-original-source"
        target.rename(saved)
        target.write_bytes(raw)
        target.chmod(0o600)
        with self.assertRaisesRegex(Denied, "^intake-sealed-inodes$"):
            self.created_offer_readback(result)
        self.assertEqual(target.read_bytes(), raw)
        self.assertTrue(saved.is_file())

    def test_created_offer_rejects_in_place_archive_change_during_preseal_native_check(self):
        observed = {}

        class OfferProof:
            policy = SimpleNamespace(purpose="execution")
            snapshot_receipt_sha256 = None

        def mutate_archive(*_):
            [stage] = list(self.root.iterdir())
            target = stage / "source.tar.gz"
            before = target.stat()
            with target.open("r+b", buffering=0) as stream:
                original = stream.read(1)
                self.assertEqual(len(original), 1)
                stream.seek(0)
                stream.write(bytes([original[0] ^ 0xff]))
                os.fsync(stream.fileno())
            after = target.stat()
            observed.update(before=before, after=after)
            return self.ticket()

        with mock.patch.object(run_factory, "BootstrapNativeProof", OfferProof), \
             mock.patch.object(run_factory, "require_bootstrap_snapshot_discovery", side_effect=self.ticket), \
             mock.patch.object(intake.admission, "require_intake_native", side_effect=self.ticket), \
             mock.patch.object(intake.admission, "require_intake_post_download_reader",
                               side_effect=self.ticket), \
             mock.patch.object(intake.admission, "require_intake_seal_native",
                               side_effect=mutate_archive), \
             mock.patch.object(acquisition.http.client, "HTTPSConnection", side_effect=self.fx.factory):
            with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
                intake.stage_run_snapshot(
                    OfferProof(), object(), self.selected, "fake-oidc", self.helper.token,
                    offer_snapshot=True)
        self.assertEqual(
            (observed["before"].st_dev, observed["before"].st_ino, observed["before"].st_size),
            (observed["after"].st_dev, observed["after"].st_ino, observed["after"].st_size))
        [stage] = list(self.root.iterdir())
        self.assertFalse((stage / "sealed.json").exists())

    def test_created_offer_rejects_archive_change_after_validation_before_preseal(self):
        observed = {}
        validate_archives = intake._validate_archives

        class OfferProof:
            policy = SimpleNamespace(purpose="execution")
            snapshot_receipt_sha256 = None

        def validate_then_mutate(proven, **descriptors):
            snapshot = validate_archives(proven, **descriptors)
            descriptor = descriptors["source_fd"]
            before = os.fstat(descriptor)
            original = os.pread(descriptor, 1, 0)
            self.assertEqual(len(original), 1)
            os.pwrite(descriptor, bytes([original[0] ^ 0xff]), 0)
            os.fsync(descriptor)
            after = os.fstat(descriptor)
            observed.update(before=before, after=after)
            return snapshot

        with mock.patch.object(run_factory, "BootstrapNativeProof", OfferProof), \
             mock.patch.object(run_factory, "require_bootstrap_snapshot_discovery", side_effect=self.ticket), \
             mock.patch.object(intake.admission, "require_intake_native", side_effect=self.ticket), \
             mock.patch.object(intake.admission, "require_intake_post_download_reader",
                               side_effect=self.ticket), \
             mock.patch.object(intake.admission, "require_intake_seal_native",
                               side_effect=self.ticket), \
             mock.patch.object(intake, "_validate_archives", side_effect=validate_then_mutate), \
             mock.patch.object(acquisition.http.client, "HTTPSConnection", side_effect=self.fx.factory):
            with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
                intake.stage_run_snapshot(
                    OfferProof(), object(), self.selected, "fake-oidc", self.helper.token,
                    offer_snapshot=True)
        self.assertEqual(
            (observed["before"].st_dev, observed["before"].st_ino, observed["before"].st_size),
            (observed["after"].st_dev, observed["after"].st_ino, observed["after"].st_size))
        [stage] = list(self.root.iterdir())
        self.assertFalse((stage / "sealed.json").exists())

    def test_different_current_matrix_job_reuses_bytes_preserves_original_job(self):
        first = self.stage()
        original = Path(first.directory, "intent.json").read_bytes()
        self.selected.identity = replace(self.selected.identity, required_native_job_name="Acceptance exact fixture")
        self.worker = replace(self.worker, pid=453, start_ticks=990)
        self.who = replace(self.who, job_id=552, check_run_id=652,
                           policy_sha256=identity.policy_digest(self.selected.identity))
        self.assertEqual(self.stage(), first)
        self.assertEqual(Path(first.directory, "intent.json").read_bytes(), original)
        self.assertEqual(json.loads(original)["original_job"]["job_id"], 551)
        self.assertEqual(self.downloads(), 1)

    def test_configuration_intake_requires_the_exact_complete_snapshot_without_creating_any_stage(self):
        with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
            self.stage(expected_receipt_sha256="0" * 64)
        self.assertEqual(list(self.root.iterdir()), [])
        snapshot = self.stage()
        before = self.stamps(snapshot.directory)
        with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
            self.stage(expected_receipt_sha256="0" * 64)
        self.assertEqual(self.stage(expected_receipt_sha256=snapshot.receipt_sha256), snapshot)
        self.assertEqual(self.downloads(), 1)
        self.assertEqual(self.stamps(snapshot.directory), before)

    def test_reader_cannot_create_intake_when_full_host_gate_denies(self):
        with mock.patch.object(intake.admission, "require_intake_reader", side_effect=self.ticket):
            with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
                self.stage(ticket=Denied("historical resource state changed"))
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.downloads(), 0)

    def test_full_gate_is_required_after_sealed_archive_readback(self):
        current = (self.worker, self.who, 240)
        with mock.patch.object(intake.admission, "require_intake_reader", side_effect=self.ticket), \
             mock.patch.object(intake.admission, "require_intake_post_download_reader", side_effect=self.ticket):
            with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
                self.stage(ticket=[current, current, Denied("final historical resource state changed")])
        directory, = self.root.iterdir()
        self.assertEqual(set(self.stamps(directory)), intake.INVENTORY)
        self.assertEqual(self.downloads(), 1)

    def test_post_download_collector_stabilizes_before_sealing_real_archives(self):
        closures = [("begin",), ("begin",), ("first-final",), ("stable-final",), ("stable-final",)]
        with mock.patch.object(intake.admission, "require_intake_post_download_reader",
                               side_effect=self.collector_post_download(closures)):
            result = self.stage()
        self.assertEqual(set(self.stamps(result.directory)), intake.INVENTORY)
        self.assertEqual(self.downloads(), 1)

    def test_post_download_collector_continuing_drift_remains_unsealed(self):
        closures = [("begin",), ("begin",), ("first-final",), ("changed",), ("still-changing",)]
        with mock.patch.object(intake.admission, "require_intake_post_download_reader",
                               side_effect=self.collector_post_download(closures)):
            with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
                self.stage()
        directory, = self.root.iterdir()
        self.assertEqual(set(self.stamps(directory)), intake.INVENTORY - {"sealed.json"})
        self.assertEqual(self.downloads(), 1)

    def test_partial_original_intent_holds_without_second_acquisition_or_repair(self):
        with mock.patch.object(intake, "acquire_run_snapshot", side_effect=Denied("possible partial")) as acquire:
            with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
                self.stage()
            path = next(self.root.iterdir())
            before = self.stamps(path)
            with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
                self.stage()
            self.assertEqual(acquire.call_count, 1)
        self.assertEqual(self.stamps(path), before)
        self.assertEqual(set(before), intake.INVENTORY - {"sealed.json"})
        self.assertEqual(self.downloads(), 0)

    def test_same_bytes_replaced_inode_cannot_be_adopted_or_redownloaded(self):
        result = self.stage()
        target = Path(result.directory, "source.tar.gz")
        data = target.read_bytes()
        original = target.stat().st_ino
        saved = self.fx.root / "original-archive"
        target.rename(saved)
        target.write_bytes(data)
        target.chmod(0o600)
        self.assertNotEqual(target.stat().st_ino, original)
        with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
            self.stage()
        self.assertEqual(target.read_bytes(), data)
        self.assertTrue(saved.exists())
        self.assertEqual(self.downloads(), 1)

    def test_foreign_entry_symlink_permissive_archive_and_intent_drift_hold(self):
        result = self.stage()
        directory = Path(result.directory)
        extra = directory / "foreign"
        extra.write_bytes(b"do not delete")
        with self.assertRaises(Denied):
            self.stage()
        self.assertEqual(extra.read_bytes(), b"do not delete")
        extra.unlink()
        target = directory / "controller.tar.gz"
        saved = self.fx.root / "original-controller"
        target.rename(saved)
        target.symlink_to(saved)
        with self.assertRaises(Denied):
            self.stage()
        self.assertTrue(target.is_symlink())
        target.unlink()
        saved.rename(target)
        target.chmod(0o644)
        with self.assertRaises(Denied):
            self.stage()
        target.chmod(0o600)
        intent = directory / "intent.json"
        content = json.loads(intent.read_bytes())
        content["original_job"]["job_id"] = 559
        intent.write_bytes(ledger.canonical(content))
        with self.assertRaises(Denied):
            self.stage()
        self.assertEqual(json.loads(intent.read_bytes())["original_job"]["job_id"], 559)
        self.assertEqual(self.downloads(), 1)

    def test_borrowed_run_and_foreign_base_denied_before_new_files(self):
        first = self.stage()
        self.who = replace(self.who, run_id=502)
        with self.assertRaises(Denied):
            self.stage()
        self.assertEqual(list(self.root.iterdir()), [Path(first.directory)])
        self.who = replace(self.who, run_id=501)
        self.root.chmod(0o755)
        with self.assertRaises(Denied):
            self.stage()
        self.assertEqual(self.downloads(), 1)

    def test_expired_initial_ticket_cannot_allocate_stage(self):
        def expired(*args):
            raise Denied("expired")
        with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
            self.stage(ticket=expired)
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.downloads(), 0)

    def test_archive_change_during_final_native_readback_denies_locator(self):
        def mutate_after_seal(*args):
            for directory in self.root.iterdir():
                if (directory / "sealed.json").exists():
                    with (directory / "artifact.zip").open("r+b") as stream:
                        stream.write(b"X")
            return self.ticket(*args)
        with self.assertRaisesRegex(Denied, "^intake-stage-held$"):
            self.stage(ticket=mutate_after_seal)
        directory = next(self.root.iterdir())
        self.assertEqual((directory / "artifact.zip").read_bytes()[:1], b"X")
        self.assertTrue((directory / "sealed.json").is_file())
        self.assertEqual(self.downloads(), 1)
