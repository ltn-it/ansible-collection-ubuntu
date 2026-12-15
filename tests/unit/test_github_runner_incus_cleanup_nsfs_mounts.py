"""Kernel nsfs mount roots remain typed tokens, never filesystem aliases."""
from pathlib import Path
import os
import tempfile
import time
from types import SimpleNamespace
from unittest import mock
import sys
import unittest

FILES = Path(__file__).resolve().parents[2] / 'roles/github_runner/files'
sys.path.insert(0, str(FILES))
from incus_lease_issuer import cleanup_storage as subject
from incus_lease_issuer.identity import Denied


class NamespaceMountRows(unittest.TestCase):
    def row(self, root='net:[4026532529]', filesystem='nsfs', device='0:4', point='/run/netns/test'):
        return f'87 36 {device} {root} {point} rw - {filesystem} nsfs rw\n'.encode()

    def test_actual_stacked_namespace_rows_are_preserved(self):
        raw = self.row() + self.row().replace(b'87 ', b'88 ', 1)
        rows = subject._consumer_mount_rows(raw)
        self.assertEqual([row[0] for row in rows], [87, 88])
        self.assertEqual([row[2] for row in rows], ['net:[4026532529]'] * 2)
        subject._consumer_mount_aliases(rows, [(1792, '/private', '/', '/')])

    def test_namespace_token_cannot_be_selected_as_original_filesystem_root(self):
        rows = subject._consumer_mount_rows(self.row())
        with self.assertRaises(Denied):
            subject._consumer_mount_targets(rows, [('/run/netns/test', rows[0][1], 87)])

    def test_non_path_root_requires_exact_namespace_filesystem_and_device(self):
        for values in [{'filesystem': 'ext4'}, {'device': '8:1'}, {'device': '0:0'},
                       {'root': 'foreign:[1]'}, {'root': 'net:[0]'}, {'root': 'net:[1]/x'},
                       {'root': '../escape'}, {'point': 'net:[1]'}]:
            with self.subTest(values=values), self.assertRaises(Denied):
                subject._consumer_mount_rows(self.row(**values))

    def test_ordinary_filesystem_alias_still_holds(self):
        raw = b'10 1 8:1 / /srv/quota rw - ext4 /dev/test rw\n'
        rows = subject._consumer_mount_rows(raw)
        targets = subject._consumer_mount_targets(rows, [('/srv/quota/raw', rows[0][1], 10)])
        alias = subject._consumer_mount_rows(b'11 1 8:1 /raw /alias rw - ext4 /dev/test rw\n')
        with self.assertRaises(Denied):
            subject._consumer_mount_aliases(alias, targets)

    def test_duplicate_mount_id_and_malformed_tail_hold(self):
        for raw in [self.row() * 2, self.row().rstrip() + b' extra\n']:
            with self.assertRaises(Denied):
                subject._consumer_mount_rows(raw)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "private Linux Root proc walk")
class NamespaceMountConsumerWalk(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = {"engine": {"storage_root": str(self.root / "graph"), "runroot": str(self.root / "run")},
                     "output_path": str(self.root / "output"), "context_path": str(self.root / "context")}

    def observe(self, forbidden=None, *, retained_alias=False):
        subject._no_consumers(self.data, str(self.root / "descriptor"), "fixture-unowned",
                              [], time.monotonic() + 10, set(), [], forbidden_namespace=forbidden,
                              retained_namespace_alias=retained_alias)

    def append_namespace(self, raw, point="/unrelated/ns-alias"):
        # Only the mountinfo input is modeled; the process/task/FD/map walk
        # still observes real private-container proc resources.
        identifier = max(int(row.split()[0]) for row in raw.splitlines()) + 1
        return raw + f"{identifier} 1 0:4 net:[4026532529] {point} rw - nsfs nsfs rw\n".encode()

    def test_retained_namespace_exception_allows_only_its_exact_host_mount(self):
        actual_read = subject._consumer_read
        coordinates = (4, 4026532529)
        alias = "/run/netns/lit-lease-fixture-unowned"

        def read(path, limit, end):
            raw = actual_read(path, limit, end)
            return self.append_namespace(raw, alias) if path.name == "mountinfo" else raw

        with mock.patch.object(subject, "_consumer_read", side_effect=read):
            self.observe(coordinates, retained_alias=True)
            with self.assertRaisesRegex(Denied, "namespace-mount-reference"):
                self.observe(coordinates)
            with self.assertRaisesRegex(Denied, "namespace-alias"):
                self.observe(retained_alias=True)

        def second_alias(path, limit, end):
            raw = read(path, limit, end)
            return self.append_namespace(raw) if path.name == "mountinfo" else raw

        with mock.patch.object(subject, "_consumer_read", side_effect=second_alias), \
             self.assertRaisesRegex(Denied, "namespace-mount-reference"):
            self.observe(coordinates, retained_alias=True)

    def test_same_retained_alias_in_foreign_mount_namespace_still_holds(self):
        readfd, writefd = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(writefd)
            os.read(readfd, 1)
            os._exit(0)
        os.close(readfd)
        actual_read, actual_stat = subject._consumer_read, Path.stat
        target = Path(f"/proc/{child}/task/{child}/ns/mnt")
        native = target.stat()
        common = self.append_namespace(Path("/proc/self/mountinfo").read_bytes(),
                                       "/run/netns/lit-lease-fixture-unowned")

        def stat(path, *args, **kwargs):
            if path == target:
                return SimpleNamespace(st_dev=native.st_dev, st_ino=native.st_ino + 10000000)
            return actual_stat(path, *args, **kwargs)

        def read(path, limit, end):
            return common if path.name == "mountinfo" else actual_read(path, limit, end)

        try:
            with mock.patch.object(subject, "_consumer_read", side_effect=read):
                self.observe((4, 4026532529), retained_alias=True)
                with mock.patch.object(Path, "stat", stat), \
                     self.assertRaisesRegex(Denied, "namespace-mount-reference"):
                    self.observe((4, 4026532529), retained_alias=True)
        finally:
            os.close(writefd)
            os.waitpid(child, 0)

    def test_retained_alias_requires_direct_propagation_from_the_mount_and_parent(self):
        readfd, writefd = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(writefd)
            os.read(readfd, 1)
            os._exit(0)
        os.close(readfd)
        actual_read, actual_stat = subject._consumer_read, Path.stat
        task = Path(f"/proc/{child}/task/{child}")
        alias = "/run/netns/lit-lease-fixture-unowned"
        coordinates = (4, 4026532529)
        child_parent = b"shared:41 master:5"
        child_mount = b"shared:45 master:49"
        child_point = alias

        def stat(path, *args, **kwargs):
            observed = actual_stat(path, *args, **kwargs)
            if path == task / "ns/mnt":
                return SimpleNamespace(st_dev=observed.st_dev, st_ino=observed.st_ino + 10000000)
            return observed

        def read(path, limit, end):
            raw = actual_read(path, limit, end)
            if path.name != "mountinfo":
                return raw
            parent_id = max(int(row.split()[0]) for row in raw.splitlines()) + 1
            foreign = path == task / "mountinfo"
            parent = child_parent if foreign else b"shared:5"
            mount = child_mount if foreign else b"shared:49"
            point = child_point if foreign else alias
            return (raw + f"{parent_id} 1 0:27 / /lease-fixture-parent rw ".encode() + parent
                    + b" - tmpfs tmpfs rw\n"
                    + f"{parent_id + 1} {parent_id} 0:4 net:[4026532529] {point} rw ".encode() + mount
                    + b" - nsfs nsfs rw\n")

        try:
            with mock.patch.object(subject, "_consumer_read", side_effect=read), \
                 mock.patch.object(Path, "stat", stat):
                self.observe(coordinates, retained_alias=True)
                with self.assertRaisesRegex(Denied, "namespace-mount-reference"):
                    self.observe(coordinates)
                for child_parent, child_mount, child_point in (
                    (b"shared:41 master:999", b"shared:45 master:49", alias),
                    (b"shared:41 master:5", b"shared:45 master:999", alias),
                    (b"shared:41 master:5", b"shared:45 master:49", "/unrelated/ns-alias"),
                ):
                    with self.subTest(parent=child_parent, mount=child_mount, point=child_point), \
                         self.assertRaisesRegex(Denied, "namespace-mount-reference"):
                        self.observe(coordinates, retained_alias=True)
        finally:
            os.close(writefd)
            os.waitpid(child, 0)

    def test_exact_namespace_identity_holds_despite_unrelated_mountpoint_and_storage_device(self):
        actual = subject._consumer_read
        def read(path, limit, end):
            raw = actual(path, limit, end)
            return self.append_namespace(raw) if path.name == "mountinfo" else raw
        with mock.patch.object(subject, "_consumer_read", side_effect=read):
            self.observe()
            self.observe((4, 4026532530))
            with self.assertRaisesRegex(Denied, "namespace-mount-reference"):
                self.observe((4, 4026532529))

    def test_invalid_namespace_coordinates_hold_before_any_proc_scan(self):
        for value in [(True, 1), (4, True), (0, 1), (4, 0), (4,), [4, 1], (os.makedev(8, 1), 1), (4, 2**63)]:
            with self.subTest(value=value), self.assertRaisesRegex(Denied, "forbidden-namespace"):
                self.observe(value)

    def test_every_task_mount_view_is_observed_in_shared_and_distinct_namespaces(self):
        readfd, writefd = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(writefd)
            os.read(readfd, 1)
            os._exit(0)
        os.close(readfd)
        actual_read, actual_stat = subject._consumer_read, Path.stat
        target = f"/proc/{child}/task/{child}/ns/mnt"
        initial = actual_stat(Path(target))
        def stat(path, *args, **kwargs):
            if str(path) == target:
                return SimpleNamespace(st_dev=initial.st_dev, st_ino=initial.st_ino + 10000000)
            return actual_stat(path, *args, **kwargs)
        def read(path, limit, end):
            raw = actual_read(path, limit, end)
            if str(path) == f"/proc/{child}/task/{child}/mountinfo":
                identifier = max(int(row.split()[0]) for row in raw.splitlines()) + 2
                point = self.data["engine"]["storage_root"]
                mount = f"{identifier} 1 8:1 / {point} rw - ext4 /dev/test rw\n".encode()
                return self.append_namespace(raw) + mount
            return raw
        try:
            # Only the later task sees the extra mount in its root-relative view.
            for task_stat in (actual_stat, stat):
                with self.subTest(shared=task_stat is actual_stat), mock.patch.object(Path, "stat", task_stat), \
                     mock.patch.object(subject, "_consumer_read", side_effect=read):
                    with self.assertRaisesRegex(Denied, "namespace-mount-reference"):
                        self.observe((4, 4026532529))
                    with self.assertRaisesRegex(Denied, "cleanup-consumers-mount-reference"):
                        self.observe()
        finally:
            os.close(writefd)
            os.waitpid(child, 0)
