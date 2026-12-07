"""Scheduling changes are not generations; failed scans never become proof."""
from contextlib import nullcontext
import errno
import os
import select
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

FILES = Path(__file__).resolve().parents[2] / 'roles/github_runner/files'
sys.path.insert(0, str(FILES))
from incus_lease_issuer import cleanup_storage, network_fence
from incus_lease_issuer.identity import Denied


class ObservationChurnTests(unittest.TestCase):
    def test_observed_qemu_running_sleeping_transition_is_same_generation(self):
        self.assertTrue(cleanup_storage._same_live_process((b'1027352896', b'R'), (b'1027352896', b'S')))
        self.assertTrue(cleanup_storage._same_live_process((b'1027352896', b'S'), (b'1027352896', b'R')))

    def test_replaced_or_terminal_or_unknown_live_task_is_not_admitted(self):
        for before, after in [((b'1', b'R'), (b'2', b'R')),
                              ((b'1', b'R'), (b'1', b'Z')),
                              ((b'1', b'Z'), (b'1', b'R')),
                              ((b'1', b'?'), (b'1', b'?'))]:
            with self.subTest(before=before, after=after):
                self.assertFalse(cleanup_storage._same_live_process(before, after))

    def test_closed_local_socket_triggers_new_scan_but_permission_failure_propagates(self):
        with mock.patch.object(os, "dup", side_effect=OSError(errno.EBADF, "closed")):
            with self.assertRaisesRegex(Denied, "fence-proc-fds-changed"):
                network_fence._borrow_socket(os.getpid(), -1, 9)
        with mock.patch.object(os, "dup", side_effect=PermissionError(errno.EACCES, "denied")):
            with self.assertRaises(PermissionError):
                network_fence._borrow_socket(os.getpid(), -1, 9)

    def test_closed_remote_socket_requires_a_complete_new_observation(self):
        def scan(*_arguments):
            network_fence._borrow_socket(os.getpid() + 1, 7, 9)

        with mock.patch.object(network_fence.platform, "machine", return_value="x86_64"), \
             mock.patch.object(network_fence.ctypes, "CDLL") as libc, \
             mock.patch.object(network_fence.ctypes, "get_errno", return_value=errno.EBADF), \
             mock.patch.object(network_fence, "_namespace_refs_drained_once",
                               side_effect=scan) as acquire:
            libc.return_value.syscall.side_effect = [-1, 23]
            network_fence._namespace_refs_drained(3, "original-info", 25882)
        self.assertEqual(acquire.call_count, 2)
        self.assertEqual(acquire.call_args_list[0], acquire.call_args_list[1])

    def test_remote_socket_permission_failure_still_denies_observation(self):
        with mock.patch.object(network_fence.platform, "machine", return_value="x86_64"), \
             mock.patch.object(network_fence.ctypes, "CDLL") as libc, \
             mock.patch.object(network_fence.ctypes, "get_errno", return_value=errno.EPERM):
            libc.return_value.syscall.return_value = -1
            with self.assertRaisesRegex(Denied, "^fence-pidfd-getfd$"):
                network_fence._borrow_socket(os.getpid() + 1, 7, 9)

    def test_confirmed_exit_while_borrowing_socket_discards_the_complete_scan(self):
        def scan(*_arguments):
            network_fence._borrow_socket(os.getpid() + 1, 7, 9)

        with mock.patch.object(network_fence.platform, "machine", return_value="x86_64"), \
             mock.patch.object(network_fence.ctypes, "CDLL") as libc, \
             mock.patch.object(network_fence.ctypes, "get_errno", return_value=errno.ESRCH), \
             mock.patch.object(network_fence.select, "select", return_value=([7], [], [])) as poll, \
             mock.patch.object(network_fence, "_namespace_refs_drained_once", side_effect=scan) as acquire:
            libc.return_value.syscall.side_effect = [-1, 23]
            network_fence._namespace_refs_drained(3, "original-info", 25882)
        poll.assert_called_once_with([7], [], [], 0)
        self.assertEqual(acquire.call_count, 2)
        self.assertEqual(acquire.call_args_list[0], acquire.call_args_list[1])

    def test_esrch_without_pidfd_exit_readback_still_denies_observation(self):
        def scan(*_arguments):
            network_fence._borrow_socket(os.getpid() + 1, 7, 9)

        with mock.patch.object(network_fence.platform, "machine", return_value="x86_64"), \
             mock.patch.object(network_fence.ctypes, "CDLL") as libc, \
             mock.patch.object(network_fence.ctypes, "get_errno", return_value=errno.ESRCH), \
             mock.patch.object(network_fence.select, "select", return_value=([], [], [])), \
             mock.patch.object(network_fence, "_namespace_refs_drained_once", side_effect=scan) as acquire:
            libc.return_value.syscall.return_value = -1
            with self.assertRaisesRegex(Denied, "^fence-pidfd-getfd$"):
                network_fence._namespace_refs_drained(3, "original-info", 25882)
        self.assertEqual(acquire.call_count, 1)

    def test_complete_network_reacquire_uses_the_original_deadline(self):
        with mock.patch.object(network_fence.time, 'monotonic', side_effect=[10, 10, 11, 12]), \
             mock.patch.object(network_fence, '_namespace_refs_drained_once',
                               side_effect=[Denied('fence-proc-fds-changed'), None]) as acquire:
            network_fence._namespace_refs_drained(3, 'actual-info', 25882)
        self.assertEqual(acquire.call_args_list, [mock.call(3, 'actual-info', 25882, 20)] * 2)

    def test_live_reference_and_unknown_permission_never_retry(self):
        for reason in ['fence-namespace-fd-live', 'cleanup-consumers-fd-table-unavailable',
                       'fence-proc-bounds', 'foreign-unclassified-error']:
            with self.subTest(reason=reason), \
                 mock.patch.object(network_fence, '_namespace_refs_drained_once', side_effect=Denied(reason)) as acquire:
                with self.assertRaises(Denied):
                    network_fence._namespace_refs_drained(3, 'info', 25882)
                self.assertEqual(acquire.call_count, 1)

    def test_terminal_group_exit_reacquires_all_references(self):
        with mock.patch.object(network_fence.time, "monotonic", return_value=10), \
             mock.patch.object(network_fence, "_namespace_refs_drained_once",
                               side_effect=[Denied("fence-proc-group-exited"), None]) as acquire:
            network_fence._namespace_refs_drained(3, "actual-info", 25882)
        self.assertEqual(acquire.call_args_list, [mock.call(3, "actual-info", 25882, 20)] * 2)

    def test_unproven_terminal_group_reacquires_all_references(self):
        with mock.patch.object(network_fence.time, "monotonic", return_value=10), \
             mock.patch.object(network_fence, "_namespace_refs_drained_once",
                               side_effect=[Denied("fence-proc-terminal-group-unproven"), None]) as acquire:
            network_fence._namespace_refs_drained(3, "actual-info", 25882)
        self.assertEqual(acquire.call_args_list, [mock.call(3, "actual-info", 25882, 20)] * 2)

    def test_unproven_terminal_group_reacquisition_remains_bounded(self):
        with mock.patch.object(network_fence.time, "monotonic", return_value=10), \
             mock.patch.object(network_fence, "_namespace_refs_drained_once",
                               side_effect=Denied("fence-proc-terminal-group-unproven")) as acquire:
            with self.assertRaisesRegex(Denied, "fence-proc-acquire-unstable"):
                network_fence._namespace_refs_drained(3, "actual-info", 25882)
        self.assertEqual(acquire.call_count, network_fence._PROC_CENSUS_ACQUIRE_LIMIT)

    def test_unproven_terminal_group_reacquisition_keeps_original_deadline(self):
        with mock.patch.object(network_fence.time, "monotonic", side_effect=[10, 10, 20]), \
             mock.patch.object(network_fence, "_namespace_refs_drained_once",
                               side_effect=Denied("fence-proc-terminal-group-unproven")) as acquire:
            with self.assertRaisesRegex(Denied, "fence-proc-bounds"):
                network_fence._namespace_refs_drained(3, "actual-info", 25882)
        acquire.assert_called_once_with(3, "actual-info", 25882, 20)

    def test_unproven_terminal_group_then_live_reference_still_denies(self):
        with mock.patch.object(network_fence.time, "monotonic", return_value=10), \
             mock.patch.object(network_fence, "_namespace_refs_drained_once", side_effect=[
                 Denied("fence-proc-terminal-group-unproven"),
                 Denied("fence-namespace-task-live"),
             ]) as acquire:
            with self.assertRaisesRegex(Denied, "^fence-namespace-task-live$"):
                network_fence._namespace_refs_drained(3, "actual-info", 25882)
        self.assertEqual(acquire.call_args_list, [mock.call(3, "actual-info", 25882, 20)] * 2)

    def test_burst_of_discarded_scans_can_finish_inside_the_same_deadline(self):
        transient = [Denied("fence-proc-fds-changed"), FileNotFoundError()] * 5
        with mock.patch.object(network_fence.time, "monotonic", return_value=10), \
             mock.patch.object(network_fence, "_namespace_refs_drained_once",
                               side_effect=[*transient, None]) as acquire:
            network_fence._namespace_refs_drained(3, "actual-info", 25882)
        self.assertEqual(acquire.call_args_list, [mock.call(3, "actual-info", 25882, 20)] * 11)

    def test_thirty_two_discarded_scans_can_finish_on_the_next_acquisition(self):
        transient = [Denied("fence-proc-fds-changed")] * 32
        with mock.patch.object(network_fence.time, "monotonic", return_value=10), \
             mock.patch.object(network_fence, "_namespace_refs_drained_once",
                               side_effect=[*transient, None]) as acquire:
            network_fence._namespace_refs_drained(3, "actual-info", 25882)
        self.assertEqual(acquire.call_args_list, [mock.call(3, "actual-info", 25882, 20)] * 33)

    def test_reacquisition_exhaustion_is_a_hold(self):
        with mock.patch.object(network_fence.time, "monotonic", return_value=10), \
             mock.patch.object(network_fence, '_namespace_refs_drained_once',
                               side_effect=Denied('fence-proc-fds-changed')) as acquire:
            with self.assertRaisesRegex(Denied, 'fence-proc-acquire-unstable'):
                network_fence._namespace_refs_drained(3, 'info', 25882)
        self.assertEqual(acquire.call_count, network_fence._PROC_CENSUS_ACQUIRE_LIMIT)

    def test_deadline_expiry_prevents_another_complete_acquire(self):
        with mock.patch.object(network_fence.time, 'monotonic', side_effect=[10, 10, 20]), \
             mock.patch.object(network_fence, '_namespace_refs_drained_once',
                               side_effect=FileNotFoundError()) as acquire:
            with self.assertRaisesRegex(Denied, 'fence-proc-bounds'):
                network_fence._namespace_refs_drained(3, 'info', 25882)
        self.assertEqual(acquire.call_count, 1)

    def test_final_close_and_readback_must_finish_before_original_end(self):
        with mock.patch.object(network_fence.time, 'monotonic', side_effect=[10, 10, 20]), \
             mock.patch.object(network_fence, '_namespace_refs_drained_once', return_value=None) as acquire:
            with self.assertRaisesRegex(Denied, 'fence-proc-bounds'):
                network_fence._namespace_refs_drained(3, 'info', 25882)
        self.assertEqual(acquire.call_count, 1)


class TerminalProcessCensusTests(unittest.TestCase):
    def setUp(self):
        self.before = network_fence.kernel.worker.ProcStat(702, "child", "Z", 1, 19374)
        self.stamp = os.stat_result((0, 10, 4, 0, 0, 0, 0, 0, 0, 0))

    def test_group_exit_requires_pinned_process_and_two_pidfd_observations(self):
        with mock.patch.object(network_fence, "_process_stat", return_value=self.before) as process_stat, \
             mock.patch.object(network_fence.select, "select", return_value=([9], [], [])) as poll, \
             mock.patch.object(os, "fstat", return_value=self.stamp), \
             mock.patch.object(os, "stat", return_value=self.stamp) as named:
            network_fence._check_terminal_group(8, 9, self.before)
        process_stat.assert_called_once_with(8, 702, allow_terminal=True)
        named.assert_called_once_with("/proc/702")
        self.assertEqual(poll.call_args_list, [mock.call([9], [], [], 0)] * 2)

    def test_reparented_terminal_group_preserves_the_pinned_identity(self):
        after = network_fence.kernel.worker.ProcStat(702, "child", "Z", 42, 19374)
        with mock.patch.object(network_fence, "_process_stat", return_value=after), \
             mock.patch.object(network_fence.select, "select", return_value=([9], [], [])), \
             mock.patch.object(os, "fstat", return_value=self.stamp), \
             mock.patch.object(os, "stat", return_value=self.stamp):
            network_fence._check_terminal_group(8, 9, self.before)

    def test_same_identity_with_a_live_state_cannot_confirm_group_exit(self):
        after = network_fence.kernel.worker.ProcStat(702, "child", "S", 1, 19374)
        with mock.patch.object(network_fence, "_process_stat", return_value=after), \
             mock.patch.object(network_fence.select, "select", return_value=([9], [], [])), \
             mock.patch.object(os, "fstat", return_value=self.stamp), \
             mock.patch.object(os, "stat", return_value=self.stamp):
            with self.assertRaisesRegex(Denied, "^fence-proc-terminal-group-unproven$"):
                network_fence._check_terminal_group(8, 9, self.before)

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open"), "requires Linux pidfds")
    def test_unreaped_group_does_not_invalidate_initial_scan(self):
        with subprocess.Popen([sys.executable, "-c", "pass"]) as child:
            pidfd = os.pidfd_open(child.pid, 0)
            try:
                self.assertTrue(select.select([pidfd], [], [], 5)[0])
                self.assertEqual(os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT).si_pid, child.pid)
                with mock.patch.object(os, "scandir", side_effect=lambda _fd: nullcontext([
                    SimpleNamespace(name=str(child.pid))
                ])) as scan, mock.patch.object(network_fence, "_process_namespace_refs_drained") as inspect_refs:
                    network_fence._namespace_refs_drained(-1, None, (1 << 64) - 1)
                scan.assert_called_once()
                inspect_refs.assert_not_called()
                self.assertEqual(os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT).si_pid, child.pid)
            finally:
                os.close(pidfd)

    def test_zombie_group_leader_with_live_threads_cannot_trigger_reacquire(self):
        with mock.patch.object(network_fence.select, "select", return_value=([], [], [])), \
             mock.patch.object(network_fence, "_process_stat") as process_stat:
            with self.assertRaisesRegex(Denied, "^fence-proc-terminal-group-unproven$"):
                network_fence._check_terminal_group(8, 9, self.before)
        process_stat.assert_not_called()

    def test_exited_process_replacement_is_held(self):
        replacement = network_fence.kernel.worker.ProcStat(702, "child", "Z", 1, 19375)
        with mock.patch.object(network_fence.select, "select", return_value=([9], [], [])), \
             mock.patch.object(network_fence, "_process_stat", return_value=replacement):
            with self.assertRaisesRegex(Denied, "^fence-proc-terminal-group-unproven$"):
                network_fence._check_terminal_group(8, 9, self.before)

    def test_nonleader_terminal_reads_require_the_same_whole_group_exit(self):
        def proc_stat(pid, state, start):
            fields = [state, "1", *(["0"] * 17), str(start)]
            return (f"{pid} (fixture) " + " ".join(fields)).encode()

        live_task = proc_stat(703, "S", 19376)
        terminal_task = proc_stat(703, "X", 19376)
        for read in (0, 1):
            for terminal_read, group_state, expected in (
                (terminal_task, "Z", "fence-proc-group-exited"),
                (terminal_task, "S", "fence-proc-terminal-group-unproven"),
                (b"malformed", "Z", "invalid-proc-stat"),
            ):
                rows = [live_task] * 2
                rows[read] = terminal_read
                reads = iter(rows)

                def bounded_file(fd, name, limit):
                    self.assertEqual(name, "stat")
                    if fd == 8:
                        return proc_stat(702, group_state, self.before.start_ticks)
                    self.assertEqual(fd, 12)
                    return next(reads)

                with (self.subTest(read=read, expected=expected),
                      mock.patch.object(os, "open", side_effect=[10, 11, 12]),
                      mock.patch.object(os, "listdir", return_value=["703"]),
                      mock.patch.object(os, "stat", return_value=self.stamp),
                      mock.patch.object(os, "fstat", return_value=self.stamp),
                      mock.patch.object(os, "close") as close,
                      mock.patch.object(network_fence.kernel, "bounded_file", side_effect=bounded_file),
                      mock.patch.object(network_fence, "_fd_table", return_value={}),
                      mock.patch.object(network_fence, "_thread_file_table_drained") as thread_fds,
                      mock.patch.object(network_fence.select, "select", return_value=([9], [], [])) as poll):
                    with self.assertRaisesRegex(Denied, f"^{expected}$"):
                        network_fence._process_namespace_refs_drained_once(
                            8, 9, self.before, -1, (5, 12), 25882, 20)
                    self.assertEqual(thread_fds.call_count, read)
                    self.assertEqual(close.call_args_list, [mock.call(12), mock.call(11), mock.call(10)])
                    expected_polls = [mock.call([9], [], [], 0)] * 2 if expected == "fence-proc-group-exited" else []
                    self.assertEqual(poll.call_args_list, expected_polls)


class ProcessNamespaceChurnTests(unittest.TestCase):
    def setUp(self):
        self.before = SimpleNamespace(pid=702, start_ticks=19374)
        self.arguments = (8, 9, self.before, 10, (4, 4026532529), 25882, 20)

    def test_same_process_reacquires_every_task_and_descriptor_after_churn(self):
        with mock.patch.object(network_fence.time, "monotonic", return_value=10), \
             mock.patch.object(network_fence, "_leader_stat", return_value=self.before) as process_stat, \
             mock.patch.object(network_fence.select, "select", return_value=([], [], [])) as poll, \
             mock.patch.object(network_fence, "_process_namespace_refs_drained_once",
                               side_effect=[FileNotFoundError(), Denied("fence-proc-fds-changed"), None]) as scan:
            network_fence._process_namespace_refs_drained(*self.arguments)
        self.assertEqual(scan.call_args_list, [mock.call(*self.arguments)] * 3)
        self.assertEqual(process_stat.call_args_list, [mock.call(8, 9, 702, expected_start=19374)] * 2)
        self.assertEqual(poll.call_args_list, [mock.call([9], [], [], 0)] * 2)

    def test_process_exit_or_replacement_disallows_local_retry(self):
        for ticks, readable in [(19374, [9]), (19375, [])]:
            replacement = SimpleNamespace(pid=702, start_ticks=ticks)
            with self.subTest(ticks=ticks, readable=readable), \
                 mock.patch.object(network_fence.time, "monotonic", return_value=10), \
                 mock.patch.object(network_fence, "_leader_stat", return_value=replacement), \
                 mock.patch.object(network_fence.select, "select", return_value=(readable, [], [])), \
                 mock.patch.object(network_fence, "_process_namespace_refs_drained_once",
                                   side_effect=Denied("fence-proc-fds-changed")) as scan:
                with self.assertRaisesRegex(Denied, "^fence-proc-fds-changed$"):
                    network_fence._process_namespace_refs_drained(*self.arguments)
                scan.assert_called_once_with(*self.arguments)

    def test_live_socket_and_inaccessible_socket_hold_without_retry(self):
        for reason in ("fence-namespace-socket-live", "fence-socket-namespace-unavailable",
                       "fence-proc-terminal-group-unproven"):
            with self.subTest(reason=reason), \
                 mock.patch.object(network_fence.time, "monotonic", return_value=10), \
                 mock.patch.object(network_fence, "_leader_stat") as process_stat, \
                 mock.patch.object(network_fence, "_process_namespace_refs_drained_once",
                                   side_effect=Denied(reason)) as scan:
                with self.assertRaisesRegex(Denied, reason):
                    network_fence._process_namespace_refs_drained(*self.arguments)
                scan.assert_called_once_with(*self.arguments)
                process_stat.assert_not_called()

    def test_reacquisition_uses_original_deadline_and_remains_bounded(self):
        for ticks, expected, attempts in [
            ([19, 20], "fence-proc-bounds", 1),
            ([10] * 4, "fence-proc-task-changed", 4),
        ]:
            with self.subTest(expected=expected), \
                 mock.patch.object(network_fence.time, "monotonic", side_effect=ticks), \
                 mock.patch.object(network_fence, "_leader_stat", return_value=self.before), \
                 mock.patch.object(network_fence.select, "select", return_value=([], [], [])), \
                 mock.patch.object(network_fence, "_process_namespace_refs_drained_once",
                                   side_effect=Denied("fence-proc-task-changed")) as scan:
                with self.assertRaisesRegex(Denied, expected):
                    network_fence._process_namespace_refs_drained(*self.arguments)
                self.assertEqual(scan.call_args_list, [mock.call(*self.arguments)] * attempts)


class StorageConsumerChurnTests(unittest.TestCase):
    def invoke(self, end=100):
        return cleanup_storage._no_consumers('data', 'descriptor', 'lease', (), end, set(), (),
                                             forbidden_namespace=(4, 4026532529))

    def test_whole_storage_reacquisition_preserves_original_end(self):
        with mock.patch.object(cleanup_storage.time, 'monotonic', return_value=10), \
             mock.patch.object(cleanup_storage, '_no_consumers_once',
                               side_effect=[Denied('cleanup-consumers-task-inventory-changed'), None]) as scan:
            self.invoke()
        self.assertEqual(scan.call_args_list, [mock.call('data', 'descriptor', 'lease', (), 100,
            set(), (), None, forbidden_namespace=(4, 4026532529), retained_namespace_alias=False)] * 2)

    def test_real_consumers_visibility_and_bounds_never_retry(self):
        for reason in ['cleanup-consumers-open-reference', 'cleanup-consumers-mapped-reference',
                       'cleanup-consumers-fd-table-unavailable', 'cleanup-consumers-task-bound',
                       'cleanup-consumers-fd-bound', 'cleanup-consumers-namespace-bound',
                       'cleanup-consumers-terminal-changed', 'unknown-error']:
            with self.subTest(reason=reason), \
                 mock.patch.object(cleanup_storage.time, 'monotonic', return_value=10), \
                 mock.patch.object(cleanup_storage, '_no_consumers_once', side_effect=Denied(reason)) as scan:
                with self.assertRaisesRegex(Denied, reason):
                    self.invoke()
                self.assertEqual(scan.call_count, 1)
        with mock.patch.object(cleanup_storage, '_no_consumers_once', side_effect=PermissionError()) as scan:
            with self.assertRaises(PermissionError):
                self.invoke(end=float('inf'))
            self.assertEqual(scan.call_count, 1)

    def test_eighth_unstable_full_scan_remains_a_hold(self):
        with mock.patch.object(cleanup_storage.time, 'monotonic', return_value=10), \
             mock.patch.object(cleanup_storage, '_no_consumers_once',
                               side_effect=Denied('cleanup-consumers-process-replaced')) as scan:
            with self.assertRaisesRegex(Denied, 'cleanup-consumers-acquire-unstable'):
                self.invoke()
            self.assertEqual(scan.call_count, 8)

    def test_original_expiry_stops_another_scan_and_final_success(self):
        for sequence in ([Denied('cleanup-consumers-observation-race')], [None]):
            with self.subTest(sequence=sequence), \
                 mock.patch.object(cleanup_storage.time, 'monotonic', side_effect=[10, 100]), \
                 mock.patch.object(cleanup_storage, '_no_consumers_once', side_effect=sequence) as scan:
                with self.assertRaisesRegex(Denied, 'cleanup-storage-budget'):
                    self.invoke()
                self.assertEqual(scan.call_count, 1)

    def test_real_task_growth_restarts_complete_scan_instead_of_false_global_bound(self):
        import tempfile
        import time
        original_path = Path
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = root / '123'
            tasks = leader / 'task'
            tasks.mkdir(parents=True)
            def process(folder):
                folder.mkdir(exist_ok=True)
                (folder / 'stat').write_bytes(b'1 (fixture) Z ' + b'0 ' * 18 + b'7\n')
                (folder / 'maps').write_bytes(b'')
                (folder / 'fd').mkdir(exist_ok=True)
            process(leader)
            process(tasks / '1')
            actual_inventory = cleanup_storage._consumer_tasks
            inventories = []
            def changing_inventory(path, maximum, end):
                if len(inventories) == 1:
                    process(tasks / '2')
                result = actual_inventory(path, maximum, end)
                inventories.append((maximum, {p.name for p in result}))
                return result
            with mock.patch.object(cleanup_storage, 'Path',
                                   side_effect=lambda name: root if name == '/proc' else original_path(name)), \
                 mock.patch.object(cleanup_storage, '_consumer_tasks', side_effect=changing_inventory):
                cleanup_storage._no_consumers({'engine': {'storage_root': '/unused/storage',
                    'runroot': '/unused/run'}, 'output_path': '/unused/output',
                    'context_path': '/unused/context'}, '/unused/descriptor', 'lease', (),
                    time.monotonic() + 10, set(), ())
            self.assertEqual(inventories, [(65536, {'1'}), (65536, {'1', '2'}),
                                           (65536, {'1', '2'}), (65536, {'1', '2'})])

    def test_real_task_inventory_still_rejects_actual_limit_and_malformed_names(self):
        import tempfile
        import time
        with tempfile.TemporaryDirectory() as directory:
            leader = Path(directory)
            (leader / 'task').mkdir()
            (leader / 'task/1').mkdir()
            (leader / 'task/2').mkdir()
            with self.assertRaisesRegex(Denied, 'cleanup-consumers-task-bound'):
                cleanup_storage._consumer_tasks(leader, 1, time.monotonic() + 10)
            (leader / 'task/2').rmdir()
            (leader / 'task/unclassified').mkdir()
            with self.assertRaisesRegex(Denied, 'cleanup-consumers-task-bound'):
                cleanup_storage._consumer_tasks(leader, 65536, time.monotonic() + 10)


class BorrowedSocketIdentityTests(unittest.TestCase):
    def test_reused_real_fd_slot_is_churn_without_claiming_target_cookie(self):
        import os
        import socket
        import stat
        left, right = socket.socketpair()
        self.addCleanup(left.close); self.addCleanup(right.close)
        observed = os.fstat(left.fileno())
        expected = observed.st_dev, observed.st_ino, stat.S_IFMT(observed.st_mode)
        with mock.patch.object(network_fence, '_socket_cookie') as cookie:
            with self.assertRaisesRegex(Denied, 'fence-proc-fds-changed'):
                network_fence._require_drained_socket(right.fileno(), expected, 25882)
            cookie.assert_not_called()

    def test_same_fd_with_forbidden_cookie_is_an_immediate_live_reference(self):
        import os
        import socket
        import stat
        left, right = socket.socketpair()
        self.addCleanup(left.close); self.addCleanup(right.close)
        row = os.fstat(left.fileno())
        expected = row.st_dev, row.st_ino, stat.S_IFMT(row.st_mode)
        with mock.patch.object(network_fence, '_socket_cookie', return_value=25882):
            with self.assertRaisesRegex(Denied, 'fence-namespace-socket-live'):
                network_fence._require_drained_socket(left.fileno(), expected, 25882)
        with mock.patch.object(network_fence, '_socket_cookie', return_value=25883):
            self.assertIsNone(network_fence._require_drained_socket(left.fileno(), expected, 25882))
