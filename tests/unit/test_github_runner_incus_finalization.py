"""Actual owned semantic/Unix cleanup boundary; native engine/kernel modeled.

Root creator state comes from real preparation, crypto, Ledger and fixed ELF
supervision fixtures. This is not an Incus7.6 binary, namespace or custody PASS.
"""
import hashlib
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

import test_github_runner_incus_cell_contract as cell_fixtures

FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))
from incus_lease_issuer import (cell_contract, engine_policy, finalization, identity, incus_admin,
                                incus_mutation, ledger, root_session)
from incus_lease_issuer.identity import Denied


class GuardTests(unittest.TestCase):
    def test_no_job_targets_policies_or_acceptance_flag(self):
        with mock.patch.object(os, "geteuid", return_value=2101):
            with self.assertRaisesRegex(Denied, "finalization-root-required"):
                finalization.RootFinalizer(None, None)
        with self.assertRaises(TypeError):
            finalization.RootFinalizer(None, None, approved=True)
        instance = object.__new__(finalization.RootFinalizer)
        with self.assertRaises(TypeError):
            instance.finalize(None, None, None, None, project="foreign")


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class OperatingFailureDiagnosticTests(unittest.TestCase):
    def test_unexpected_terminal_failure_keeps_diagnostics_without_an_acceptance_receipt(self):
        from contextlib import nullcontext
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace

        from incus_lease_issuer import engine_graph_prune, evidence_export, operating_cells, operating_custody
        from incus_lease_issuer import startup_retirement

        uuid = "12345678-1234-4234-8234-123456789abc"
        digest = "a" * 64
        empty = hashlib.sha256(b"").hexdigest()
        actual = {"pid": 33, "start_ticks": 44, "boot_id": uuid, "container_id": "b" * 64,
                  "manifest_sha256": digest, "exit_code": 2, "signal": None, "observed_at": 10,
                  "stdout_bytes": 0, "stdout_sha256": empty, "stdout_state": "complete",
                  "stderr_bytes": 0, "stderr_sha256": empty, "stderr_state": "complete"}
        store = mock.Mock()
        store.read_policy.return_value = {"retention_seconds": 0}
        record = {"state": "retained", "policy_sha256": digest, "native_terminal": {"conclusion": "failure"},
                  "identity": {"run_id": 105, "caller_sha": "1" * 40, "reusable_sha": "2" * 40},
                  "custody": {}, "owned_instance": {"uuid": uuid}, "cell_sha256": digest,
                  "effects": {"start": {"engine_exit": actual}}}
        with TemporaryDirectory(dir="/run/proof") as tmp:
            runroot = Path(tmp) / "run"
            output = Path(tmp) / "out"
            runroot.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            owner = SimpleNamespace(lease_id="3" * 32, engine_descriptor_sha256=digest, engine_policy_sha256=digest,
                                    creators={"engine-start": {"id": "start"}},
                                    incus={"instance": operating_cells.instance_name("failure", 105)},
                                    engine_descriptor_bytes=ledger.canonical({"engine": {"runroot": str(runroot)},
                                        "output_path": str(output), "environment": {
                                            "QUALITY_INPUT_PROFILE": "operating", "QUALITY_OPERATING_CASE": "failure"}}))
            runtime = SimpleNamespace(path="runtime.json", sha256=digest)
            with mock.patch.object(operating_custody, "require_cleanup_allowed", return_value=False), \
                 mock.patch.object(operating_custody, "_custody_record"), \
                 mock.patch.object(operating_custody, "validate_instance_record"), \
                 mock.patch.object(ledger, "_validate_engine_exit"), \
                 mock.patch.object(operating_custody, "operating_outcome",
                                   side_effect=Denied("operating-outcome-not-expected-failure")), \
                 mock.patch.object(startup_retirement, "preserve_custody_failure", return_value=("private", digest)), \
                 mock.patch.object(engine_graph_prune, "_diagnostics", return_value=digest), \
                 mock.patch.object(evidence_export, "_quota", side_effect=lambda *_: nullcontext()):
                inputs = (runtime, None, "operating-failure", store, owner)
                receipt = finalization._operating_evidence(*inputs, record, session=object(), released=False)
                path = Path(evidence_export._spool_directory(str(runroot))) / "operating-finalization.json"
                evidence = identity.decode_json(path.read_bytes())
                self.assertEqual(receipt, ledger.digest(evidence))
                self.assertFalse(evidence["quality_pass"])
                self.assertNotIn("stopped_receipt", evidence)
                with self.assertRaisesRegex(Denied, "finalization-operating-stopped-receipt-missing"):
                    finalization._operating_evidence(*inputs, dict(record, state="closed"), session=object(),
                                                   released=True, observation=True)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootFinalizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cell_fixtures.RootCleanupSemanticTests.setUpClass()

    def setUp(self):
        self.fixture = cell_fixtures.RootCleanupSemanticTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.owner = self.fixture.owner()
        self.store, self.lease, self.registry = self.fixture.store, self.fixture.lease, self.fixture.registry
        self.engine = self.fixture.engine_fixture
        self.io = self.engine.fixture
        self.server = self.io.server
        # Complete native inventory routes, not filtered status shortcuts.
        project = self.owner.incus["project"]
        self.server.resources["/1.0/instances?project="+project] = []
        self.server.resources["/1.0/operations?project="+project+"&recursion=1"] = {}
        self.runtime = self.io.root / "finalizer-runtime.json"
        capture = identity.decode_json(self.owner.engine_descriptor_bytes)["capture"]
        value = {"schema": 2, "registry_path": self.registry.path, "registry_sha256": self.registry.sha256,
            "preparation_config_path": str(self.io.config), "preparation_config_sha256": self.io.sha,
            "authentication_timeout_seconds": 5, "initial_transition_timeout_seconds": 60,
            "heartbeat_lead_seconds": 30, "cleanup_timeout_seconds": 60,
            "capture": {**capture, "max_total_evidence_bytes": 1048576, "max_members": 100, "max_member_bytes": 1048576}}
        self.runtime.write_bytes(ledger.canonical(value))
        self.runtime.chmod(0o600)
        self.sha = hashlib.sha256(self.runtime.read_bytes()).hexdigest()
        self.finalizer = finalization.RootFinalizer(str(self.runtime), self.sha)
        # Explicit kernel-stop observations only: the fixed ELF really exited;
        # this private EE has no native Podman/cgroup/namespace delegation.
        for operation, target in (("engine-stop", "engine:lit-lease-"+self.lease),
                                  ("fence-disable", "fence:"+self.lease)):
            effect = self.store.begin(self.lease, operation, target)
            self.store.record(self.lease, effect, "verified", evidence_sha256="d"*64)

    def cleanup(self, config):
        target = self.owner.incus
        fingerprint = self.owner.creator_targets["certificate-create"].removeprefix("certificate:")
        client = incus_admin.RootIncusAdmin(incus_admin.AdminTarget(config.incus_socket_path,
            target["project"], target["network"], "default", target["pool"], (fingerprint,)))
        return incus_mutation.RootIncusCleanup(client, self.owner, self.store)

    def test_early_safety_denial_is_finalization_denied_without_a_new_effect(self):
        """Exception domain only; real native fault/journal cases are composed separately."""
        from incus_lease_issuer import emergency_stop
        before = self.store.read(self.lease)
        with mock.patch.object(emergency_stop.RootEmergencyStop, "stop",
                               side_effect=emergency_stop.EmergencyStopDenied("fixture-read-held")):
            with self.assertRaises(finalization.FinalizationDenied):
                self.finalizer.finalize(self.registry, "approved", self.store, self.lease)
        self.assertEqual(self.store.read(self.lease), before)

    def test_early_safety_unknown_keeps_unknown_type_before_destructive_attempt(self):
        from incus_lease_issuer import emergency_stop
        before = self.store.read(self.lease)
        with mock.patch.object(emergency_stop.RootEmergencyStop, "stop",
                               side_effect=emergency_stop.EmergencyStopUnknown("fixture-native-unknown")):
            with self.assertRaises(finalization.FinalizationUnknown):
                self.finalizer.finalize(self.registry, "approved", self.store, self.lease)
        self.assertEqual(self.store.read(self.lease), before)

    def test_initial_record_failure_is_in_the_existing_finalizer_domain(self):
        with mock.patch.object(self.store, "read", side_effect=Denied("fixture-record-held")):
            with self.assertRaises(finalization.FinalizationDenied):
                self.finalizer.finalize(self.registry, "approved", self.store, self.lease)

    def deletes(self):
        return [request for request in self.server.requests if request[0] == "DELETE"]

    def revoke(self, cleanup, session):
        return self.finalizer._remote_delete(session, self.registry, "approved", self.store, self.owner,
            cleanup, "certificate-revoke", self.owner.creator_targets["certificate-create"],
            "certificate", cleanup.certificate_delete)

    def test_cancelled_real_entry_revokes_access_but_does_not_release_retained_storage(self):
        """Real finalizer/Ledger/Unix Incus boundary; kernel/export are models.

        Cancellation is recorded by the existing Root Ledger API. This is an
        offline failure-policy regression, never native job/VM acceptance.
        """
        from incus_lease_issuer import cleanup_storage, engine_executor, evidence_export, network_fence
        self.store.cancel(self.lease, "cancelled")
        descriptor = identity.decode_json(self.owner.engine_descriptor_bytes)
        exported = evidence_export.ExportReceipt(
            descriptor["engine"]["runroot"] + ".public-evidence/evidence.zip",
            "a" * 64, 100, 1, "b" * 64, True)
        start = self.store.read(self.lease)["effects"][self.owner.creators["engine-start"]["id"]]
        with mock.patch.object(engine_policy, "ENGINE", self.engine.original), \
             mock.patch.object(evidence_export, "export_existing", return_value=exported), \
             mock.patch.object(network_fence, "verify_disabled"), \
             mock.patch.object(engine_executor, "_retained", return_value=(object(), None, start)), \
             mock.patch.object(engine_executor, "_drained"), \
             mock.patch.object(cleanup_storage, "release_engine", side_effect=RuntimeError("destructive-release-observed")) as release:
            with self.assertRaises(Denied):
                self.finalizer.finalize(self.registry, "approved", self.store, self.lease)
        self.assertEqual(release.call_count, 0, "cancelled cell storage released before custody elapsed")
        self.assertNotEqual(self.store.read(self.lease)["state"], "closed")
        # Certificate withdrawal is allowed immediately; retained storage is not.
        self.assertTrue(any(row["operation"] == "certificate-revoke" and row["state"] == "verified"
                            for row in self.store.read(self.lease)["effects"].values()))

    def test_actual_vm_stops_and_is_privately_bound_before_pending_terminal_hold(self):
        """Real Unix VM inventory and durable ledger, not native acceptance."""
        from incus_lease_issuer import cleanup_storage, engine_executor, evidence_export, network_fence
        value = self.owner.incus
        url = "/1.0/instances/" + value["instance"] + "?project=" + value["project"]
        state_url = "/1.0/instances/" + value["instance"] + "/state?project=" + value["project"]
        own = value["ownership"]
        uuid = "12345678-1234-1234-1234-123456789abc"
        self.server.resources["/1.0/instances?project=" + value["project"]] = [url]
        self.server.resources[url] = {"name": value["instance"], "type": "virtual-machine", "config": {
            "volatile.uuid": uuid, "user.lit-molecule-owner": own["owner"],
            "user.lit-molecule-repository": own["repository"], "user.lit-molecule-run-id": str(own["run_id"]),
            "user.lit-molecule-attempt": str(own["run_attempt"]), "user.lit-molecule-scenario": own["scenario"],
            "user.lit-molecule-target": own["target"]}}
        self.server.resources[state_url] = {"status": "Stopped", "status_code": 102, "pid": 0}
        descriptor = identity.decode_json(self.owner.engine_descriptor_bytes)
        exported = evidence_export.ExportReceipt(descriptor["engine"]["runroot"] + ".public-evidence/evidence.zip",
            "a" * 64, 100, 1, "b" * 64, True)
        start = self.store.read(self.lease)["effects"][self.owner.creators["engine-start"]["id"]]
        with mock.patch.object(engine_policy, "ENGINE", self.engine.original), \
             mock.patch.object(evidence_export, "export_existing", return_value=exported), \
             mock.patch.object(network_fence, "verify_disabled"), \
             mock.patch.object(engine_executor, "_retained", return_value=(object(), None, start)), \
             mock.patch.object(engine_executor, "_drained"), \
             mock.patch.object(cleanup_storage, "release_engine") as release:
            with self.assertRaises(Denied):
                self.finalizer.finalize(self.registry, "approved", self.store, self.lease)
        record = self.store.read(self.lease)
        self.assertEqual(record["owned_instance"]["uuid"], uuid)
        self.assertFalse(any(row["operation"] == "instance-create" for row in record["effects"].values()))
        self.assertFalse(any(row[0] == "DELETE" and row[1] == url for row in self.server.requests))
        self.assertFalse(release.called)
        self.assertTrue(any(row["operation"] == "certificate-revoke" and row["state"] == "verified"
                            for row in record["effects"].values()))
        # A fabricated request-shaped ownership record is never accepted.
        with self.assertRaises(Denied):
            self.store.bind_observed_instance(self.lease, record["owned_instance"])

    def test_real_original_certificate_scope_revoke_and_read_only_verified_reentry(self):
        with mock.patch.object(engine_policy, "ENGINE", self.engine.original), \
             root_session._session(str(self.io.config), self.io.sha) as session:
            cleanup = self.cleanup(root_session._require_session(session))
            self.assertEqual(cleanup.quiet_project()["state"], "quiet_observed")
            self.revoke(cleanup, session)
            self.assertTrue(cleanup.certificates_absent())
            self.assertEqual(len(self.deletes()), 1)
            self.revoke(cleanup, session)  # Readback only, not a second DELETE.
            self.assertEqual(len(self.deletes()), 1)
        matches = [effect for effect in self.store.read(self.lease)["effects"].values()
                   if effect["operation"] == "certificate-revoke"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["state"], "verified")
        self.assertIn("certificate_revocation", matches[0])

    def test_completed_own_native_task_must_actually_disappear_before_quiet_project(self):
        import test_github_runner_incus_mutation as transport
        self.server.async_mode, self.server.operation_code = True, 200
        with mock.patch.object(engine_policy, "ENGINE", self.engine.original), \
             root_session._session(str(self.io.config), self.io.sha) as session:
            cleanup = self.cleanup(root_session._require_session(session))
            self.revoke(cleanup, session)
            writes = len(self.deletes())
            path = "/1.0/operations?project=" + self.owner.incus["project"] + "&recursion=1"
            own = {"success": [{"id": transport.OPERATION, "class": "task", "status_code": 200, "status": "Success", "err": ""}]}
            self.server.resources[path] = own
            original = self.server.handle
            polls = []
            def observe(method, url, body):
                if method == "GET" and url == path:
                    polls.append(1)
                    if len(polls) >= 3:
                        self.server.resources[path] = {}
                return original(method, url, body)
            self.server.handle = observe
            self.assertEqual(cleanup.wait_quiet(1)["state"], "quiet_observed")
            self.assertGreaterEqual(len(polls), 3)
            self.assertEqual(len(self.deletes()), writes)
            self.server.resources[path] = {"success": [{**own["success"][0], "id": "99999999-9999-9999-9999-999999999999"}]}
            self.server.handle = original
            with self.assertRaisesRegex(Denied, "mutation-project-operation-held"):
                cleanup.wait_quiet(1)
            self.assertEqual(len(self.deletes()), writes)

    def test_actual_applied_delete_with_lost_response_remains_unknown_no_retry(self):
        self.server.mutation_reply = b"HTTP/1.1 200 Fixture\r\nContent-Length: 3\r\n\r\nbad"
        with mock.patch.object(engine_policy, "ENGINE", self.engine.original), \
             root_session._session(str(self.io.config), self.io.sha) as session:
            cleanup = self.cleanup(root_session._require_session(session))
            with self.assertRaises(finalization.FinalizationUnknown):
                self.revoke(cleanup, session)
            first = len(self.deletes())
            self.assertEqual(first, 1)
            with self.assertRaises(Denied):
                self.revoke(cleanup, session)
            self.assertEqual(len(self.deletes()), first)
        self.assertNotEqual(self.store.read(self.lease)["state"], "closed")

    def test_foreign_project_scope_cannot_be_deleted_or_closed(self):
        fingerprint = self.owner.creator_targets["certificate-create"].removeprefix("certificate:")
        self.server.resources["/1.0/certificates/"+fingerprint]["projects"] = ["foreign-protected"]
        with mock.patch.object(engine_policy, "ENGINE", self.engine.original), \
             root_session._session(str(self.io.config), self.io.sha) as session:
            cleanup = self.cleanup(root_session._require_session(session))
            with self.assertRaises(Denied):
                self.revoke(cleanup, session)
        self.assertEqual(self.deletes(), [])
        self.assertNotEqual(self.store.read(self.lease)["state"], "closed")

    def test_forged_session_denies_before_any_native_delete(self):
        with self.assertRaises(Denied):
            self.finalizer._remote_delete(object(), self.registry, "approved", self.store, self.owner,
                None, "project-delete", "project:"+self.owner.incus["project"], "project", None)
        self.assertEqual(self.deletes(), [])


# This fixed, inert ELF is compiled only by the central proper-EE test runner.
# It does not implement Podman, start a container or claim image qualification.
# Unlike changing argv after compilation, it accepts the EXACT compiled argv so
# Root descriptor -> manifest -> JWS -> kernel process -> exit remain aligned.
FIXED_ENGINE_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
static const char *cid="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
static void path(char *out, const char *root, const char *leaf) {
  if (snprintf(out,4096,"%s/%s",root,leaf)>=4096) exit(80);
}
static void put(const char *p,const char *v) {
  int fd=open(p,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
  if(fd<0 || write(fd,v,strlen(v))!=(ssize_t)strlen(v) || fsync(fd)) exit(81);
  close(fd);
}
int main(int argc,char **argv) {
  const char *root=0,*name=0,*cidfile=0,*lease=0,*descriptor=0;
  int run=0;
  for(int i=1;i<argc;i++) {
    if(!strcmp(argv[i],"--runroot") && i+1<argc) root=argv[++i];
    else if(!strcmp(argv[i],"run")) run=1;
    else if(!strncmp(argv[i],"--name=",7)) name=argv[i]+7;
    else if(!strncmp(argv[i],"--cidfile=",10)) cidfile=argv[i]+10;
    else if(!strncmp(argv[i],"--label=io.lightning-it.lease=",30)) lease=argv[i]+30;
    else if(!strncmp(argv[i],"--label=io.lightning-it.descriptor=",35)) descriptor=argv[i]+35;
  }
  if(!root) return 82;
  char state[4096],stopped[4096]; path(state,root,"fixture-container.json");path(stopped,root,"fixture-stopped");
  if(run) {
    if(!name||!cidfile||!lease||!descriptor) return 83;
    char data[2048];
    snprintf(data,sizeof(data),"[{\"Id\":\"%s\",\"Name\":\"%s\",\"ImageDigest\":\"sha256:58955457d3410706520f34fa7ea9823d5650aa4844c562cd5c0107024d825711\",\"Image\":\"sha256:5b4ca16538abccb297f565dda30c511203fade0e30ff14adb439c6d2b06550fd\",\"Config\":{\"Labels\":{\"io.lightning-it.lease\":\"%s\",\"io.lightning-it.descriptor\":\"%s\"}},\"State\":{\"Running\":true}}]",cid,name,lease,descriptor);
    put(state,data); put(cidfile,cid);
    write(1,"fixed-root-fixture-output\n",26);
    usleep(1000000);
    return 0;
  }
  for(int i=1;i<argc;i++) {
    if(!strcmp(argv[i],"exists")) return access(state,F_OK)==0?0:1;
    if(!strcmp(argv[i],"stop")) { if(access(stopped,F_OK)) put(stopped,"stopped");return 0; }
    if(!strcmp(argv[i],"inspect")) {
      FILE *f=fopen(state,"r"); if(!f)return 84;
      char data[2048];size_t n=fread(data,1,sizeof(data)-1,f);data[n]=0;fclose(f);
      if(!access(stopped,F_OK)) {char *p=strstr(data,"\"Running\":true");if(p && n+1<sizeof(data)){memmove(p+15,p+14,strlen(p+14)+1);memcpy(p+10,"false",5);}}
      fputs(data,stdout);return 0;
    }
  }
  return 85;
}
'''


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootCompiledFixedEngineTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        import subprocess
        import test_github_runner_incus_engine_policy as compiler_fixtures
        base = Path("/run/executable-proof")
        if not base.is_dir() or base.stat().st_uid != 0:
            self.skipTest("requires private Root exec tmpfs /run/executable-proof")
        self.temp = tempfile.TemporaryDirectory(prefix="compiled-fixed-engine-", dir=base)
        self.addCleanup(self.temp.cleanup)
        self.binary = Path(self.temp.name) / "fixed-engine"
        source = Path(self.temp.name) / "fixture.c"
        source.write_text(FIXED_ENGINE_C)
        source.chmod(0o600)
        compiled = subprocess.run(["/usr/bin/cc", "-std=c11", "-D_DEFAULT_SOURCE", "-O2", str(source), "-o", str(self.binary)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "TMPDIR": self.temp.name}, timeout=15, check=False)
        self.assertEqual(compiled.returncode, 0, compiled.stderr[:4096].decode("utf-8", "replace"))
        self.binary.chmod(0o700)
        self.assertEqual(self.binary.read_bytes()[:4], b"\x7fELF")
        self.fixture = compiler_fixtures.RootEngineCompilerTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        # This is an actual fixture binary, so remove the absent-Podman package
        # read model. All compiler file/owner/hash reads now execute unchanged.
        self.fixture.mock_file.stop()
        self.fixture.data["engine"]["executable"] = str(self.binary)
        self.fixture.data["engine"]["executable_sha256"] = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        patch = mock.patch.object(engine_policy, "ENGINE", str(self.binary))
        patch.start()
        self.addCleanup(patch.stop)

    def test_exact_compiled_argv_real_elf_pid_cid_exit_and_metadata_without_argv_rewrite(self):
        import json
        import subprocess
        import time
        from incus_lease_issuer import engine_executor
        manifest = self.fixture.compile()
        actual = identity.decode_json(manifest.canonical_bytes)
        self.assertEqual(tuple(actual["argv"]), manifest.argv)
        proc = subprocess.Popen(manifest.argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=engine_executor._environment(manifest), close_fds=True, umask=0o077)
        pidfd = os.pidfd_open(proc.pid)
        try:
            observed = engine_executor._stable_process(proc.pid, manifest, pidfd)
            self.assertEqual(observed["exe_sha256"], actual["engine_executable_sha256"])
            self.assertGreater(len(manifest.argv), 32)
            deadline = time.monotonic()+0.5
            while not Path(actual["runtime"]["cidfile"]).exists() and time.monotonic()<deadline:
                time.sleep(0.005)
            self.assertEqual(engine_executor._cid(actual["runtime"]["cidfile"]), "c"*64)
            row = engine_executor._inspect(manifest, "c"*64)
            self.assertTrue(row["State"]["Running"])
            code, _ = engine_executor._command(manifest, ["container", "stop", "--time=10", "c"*64])
            self.assertEqual(code, 0)
            self.assertFalse(engine_executor._inspect(manifest, "c"*64)["State"]["Running"])
            stdout, stderr = proc.communicate(timeout=3)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(stdout, b"fixed-root-fixture-output\n")
            self.assertEqual(stderr, b"")
        finally:
            os.close(pidfd)
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
            proc.stdout.close()
            proc.stderr.close()


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Root Linux EE only")
class RootOperatingFinalizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_github_runner_incus_engine_graph_prune as fixtures
        fixtures.RootGraphPruneTests.setUpClass()

    def test_retained_operating_entry_never_demands_business_export_or_releases_early(self):
        import test_github_runner_incus_engine_graph_prune as fixtures
        from incus_lease_issuer import evidence_export
        helper=fixtures.RootGraphPruneTests();helper.setUp();self.addCleanup(helper.doCleanups)
        io=helper.io
        before=list(io.server.requests)
        with helper.model(), mock.patch.object(evidence_export,"export_existing",side_effect=AssertionError("not business")) as export:
            with self.assertRaises(finalization.FinalizationDenied):
                finalization.RootFinalizer(str(io.runtime),io.runtime_sha).finalize(
                    helper.registry,fixtures.ready_fixtures.SELECTOR,helper.store,helper.lease)
        self.assertFalse(export.called)
        self.assertEqual(helper.store.read(helper.lease)["state"],"retained")
        self.assertFalse(any(row[0]=="DELETE" for row in io.server.requests[len(before):]))

    def _immediate_helper(self):
        import test_github_runner_incus_engine_graph_prune as fixtures

        helper = fixtures.RootGraphPruneTests()
        self.addCleanup(helper.doCleanups)
        archive = ledger.Ledger.archive_policy
        scope = "a" * 64

        def archive_immediate(store, policy):
            return archive(store, dict(policy, retention_seconds=0, **{ledger.G06_NO_WAIT_MARKER: scope}))

        def prepare_bound(store, nonce, worker, who, **values):
            return store._prepare(nonce, worker, who, runtime=None, g06_no_wait_scope_sha256=scope, **values)

        with mock.patch.object(ledger.Ledger, "archive_policy", archive_immediate), \
             mock.patch.object(ledger.Ledger, "prepare", prepare_bound):
            helper.setUp()
        (helper.spool / "preserved.bin").unlink()
        helper.spool.rmdir()
        helper.raw.unlink()
        return helper

    def test_expired_broker_closes_only_as_a_physical_failure(self):
        from contextlib import nullcontext

        import test_github_runner_incus_engine_graph_prune as fixtures
        from incus_lease_issuer import evidence_export, operating_cells, runtime_rpc, startup_retirement

        ready = fixtures.ready_fixtures
        case = "broker-cancel"
        selector = operating_cells.selector(case)
        bind = fixtures.RootGraphPruneTests.bind_terminal

        def launch(io):
            io.supervisor.program("from pathlib import Path; import sys; "
                "ack=Path(" + repr(str(io.control / "root-operating-ready.json")) + "); "
                "exec('while not ack.exists():\\n time.sleep(0.01)'); sys.exit(137)")
            io.owned = io.supervisor.launch()

        def bind_then_expire(helper):
            bind(helper)
            record = helper.store.read(helper.lease)
            deadline = min(record["expires_at"], record["authorizations"][-1]["valid_until"])
            with mock.patch.object(helper.store, "_now", return_value=deadline - 1):
                with self.assertRaisesRegex(Denied, "authorization-not-expired"):
                    helper.store.expire_authorization(helper.lease)
            self.assertEqual(helper.store.read(helper.lease), record)
            self.enterContext(mock.patch.object(helper.store, "_now", return_value=deadline + 1))
            helper.store.expire_authorization(helper.lease)

        self.enterContext(mock.patch.object(ready, "CASE", case))
        self.enterContext(mock.patch.object(ready, "SELECTOR", selector))
        with mock.patch.object(ready.RootOperatingReadyCustodyTests, "launch", launch), \
             mock.patch.object(fixtures.RootGraphPruneTests, "bind_terminal", bind_then_expire):
            helper = self._immediate_helper()
        record = helper.store.read(helper.lease)
        with self.assertRaisesRegex(Denied, "operating-outcome-not-broker-cancel"):
            helper.io.outcome()
        runtime = runtime_rpc._configuration(str(helper.io.runtime), helper.io.runtime_sha)
        archive = helper.spool.with_suffix(".private")
        with helper.model(), helper.session() as (owner, _, session), \
             mock.patch.object(evidence_export, "_quota", side_effect=lambda *_: nullcontext()), \
             mock.patch.object(startup_retirement, "_post_engine_archive_path", return_value=archive), \
             mock.patch.object(startup_retirement, "_post_engine_evidence_quota", side_effect=lambda *_: nullcontext()):
            inputs = (runtime, helper.registry, selector, helper.store, owner)
            observe = finalization._operating_evidence
            deadline = min(record["expires_at"], record["authorizations"][-1]["valid_until"])
            self.assertEqual(record["authorization_expired_at"], deadline)
            self.assertEqual(record["cancelled_at"], deadline + 1)
            with mock.patch.object(helper.store, "_now", return_value=deadline):
                with self.assertRaisesRegex(Denied, "operating-outcome-not-broker-cancel"):
                    observe(*inputs, record, session=session, released=False)
            self.assertFalse(helper.spool.exists())
            actual_uuid = record["owned_instance"]["uuid"]
            helper.io.vm["config"]["volatile.uuid"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
            with self.assertRaisesRegex(Denied, "operating-outcome-unsafe"):
                observe(*inputs, record, session=session, released=False)
            self.assertFalse(helper.spool.exists())
            helper.io.vm["config"]["volatile.uuid"] = actual_uuid
            digest = observe(*inputs, record, session=session, released=False)
            path = helper.spool / "operating-finalization.json"
            evidence = identity.decode_json(path.read_bytes())
            self.assertEqual(digest, ledger.digest(evidence))
            self.assertEqual(evidence["diagnostic"]["root_engine_exit"]["exit_code"], 137)
            self.assertFalse(evidence["quality_pass"])
            self.assertNotIn("stopped_receipt", evidence)
            self.assertEqual((archive / "original.json").read_bytes(), ledger.canonical(record))
            closed = dict(record, state="closed", closed_at=helper.store._now())
            with mock.patch.object(helper.store, "read", return_value=closed):
                self.assertEqual(observe(*inputs, closed, session=session, released=True), digest)
                with self.assertRaisesRegex(Denied, "finalization-operating-stopped-receipt-missing"):
                    observe(*inputs, closed, session=session, released=True, observation=True)
                evidence["stopped_receipt"] = {"case": case, "state": "retained"}
                path.write_bytes(ledger.canonical(evidence))
                with self.assertRaisesRegex(Denied, "finalization-operating-stopped-receipt-drift"):
                    observe(*inputs, closed, session=session, released=True, observation=True)

    def test_zero_wait_seals_stop_before_cleanup_and_reads_it_after_closure(self):
        from contextlib import nullcontext
        import hashlib
        import shutil

        import test_github_runner_incus_engine_graph_prune as fixtures
        from incus_lease_issuer import evidence_export, operating_custody, runtime_rpc, startup_retirement

        helper = self._immediate_helper()
        runtime = runtime_rpc._configuration(str(helper.io.runtime), helper.io.runtime_sha)
        record = helper.store.read(helper.lease)
        self.assertEqual(record["custody"]["terminal_at"], record["custody"]["retain_until"])
        self.assertFalse(operating_custody.require_cleanup_allowed(helper.store, helper.lease))
        archive = helper.spool.with_suffix(".private")
        with helper.model(), helper.session() as (owner, _config, session), \
             mock.patch.object(evidence_export, "_quota", side_effect=lambda *_: nullcontext()), \
             mock.patch.object(startup_retirement, "_post_engine_archive_path", return_value=archive), \
             mock.patch.object(startup_retirement, "_post_engine_evidence_quota", side_effect=lambda *_: nullcontext()):
            inputs = (runtime, helper.registry, fixtures.ready_fixtures.SELECTOR, helper.store, owner)
            digest = finalization._operating_evidence(*inputs, record, session=session, released=False)
            path = helper.spool / "operating-finalization.json"
            data = identity.decode_json(path.read_bytes())
            self.assertEqual(ledger.digest(data), digest)
            self.assertEqual(data["stopped_receipt"]["instance_uuid"], record["owned_instance"]["uuid"])
            self.assertIs(data["quality_pass"], False)
            manifest_bytes = (archive / "manifest.json").read_bytes()
            self.assertEqual(data["binding"]["private_failure_archive_sha256"], hashlib.sha256(manifest_bytes).hexdigest())
            self.assertEqual((archive / "original.json").read_bytes(), ledger.canonical(record))
            self.assertEqual((archive / "terminal.json").read_bytes(), ledger.canonical(record["native_terminal"]))
            actual = record["effects"][owner.creators["engine-start"]["id"]]["engine_exit"]
            for stream in ("stdout", "stderr"):
                captured = (archive / (stream + ".log")).read_bytes()
                self.assertEqual(len(captured), actual[stream + "_bytes"])
                self.assertEqual(hashlib.sha256(captured).hexdigest(), actual[stream + "_sha256"])
            shutil.rmtree(helper.io.descriptor["engine"]["runroot"])
            closed = dict(record, state="closed", closed_at=helper.store._now())
            with mock.patch.object(helper.store, "read", return_value=closed):
                replay = finalization._operating_evidence(*inputs, closed, session=session, released=True, observation=True)
                self.assertEqual(replay, data["stopped_receipt"])
                data["stopped_receipt"]["instance_uuid"] = "00000000-0000-0000-0000-000000000000"
                path.write_bytes(ledger.canonical(data))
                with self.assertRaisesRegex(ValueError, "finalization-operating-stopped-receipt-drift"):
                    finalization._operating_evidence(*inputs, closed, session=session, released=True, observation=True)
                (archive / "stdout.log").write_bytes(b"altered")
                with self.assertRaisesRegex(ValueError, "post-engine-archive-member-drift|installation-file-limit"):
                    finalization._operating_evidence(*inputs, closed, session=session, released=True, observation=True)
