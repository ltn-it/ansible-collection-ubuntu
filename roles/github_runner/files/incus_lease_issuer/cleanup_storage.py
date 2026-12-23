"""Exact Root-owned raw storage release after verified execution withdrawal.

Only the finalizer calls these factories. Immutable Root creator evidence binds
the three original directory inodes and context contents. Descendants are
untrusted: traversal uses directory FDs, never follows links or crosses mounts.
No prefix scan, arbitrary path, mount teardown or destructive retry is exposed.
The separately bounded public-evidence sibling is deliberately retained.
"""
import ctypes
import hashlib
import os
import platform
import re
import stat
import struct
import threading
import time
import weakref
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import (
    cell_contract,
    engine_executor,
    identity,
    installation,
    ledger,
    preparation,
    signed_context,
    storage_quota,
)
from . import engine_policy as engine
from .identity import Denied, require


class CleanupStorageUnknown(Denied):
    """Possible owned deletion retained in the journal; never retry here."""


@dataclass(frozen=True)
class StorageReceipt:
    lease_id: str
    operation: str
    evidence_sha256: str


def _fresh(owner, store, config):
    if type(owner) is cell_contract.PartialPreparationOwner:
        from . import operating_custody
        require(os.geteuid() == 0 and type(store) is ledger.Ledger and store.owner_uid == 0
                and type(config) is preparation.RootConfiguration, "partial-storage-root-inputs")
        require(preparation._config(config.path, config.sha256)[0] == config
                and (owner.registry.path, owner.registry.sha256) == (config.registry_path, config.registry_sha256)
                and cell_contract.partial_preparation_owner(owner.registry, owner.selector, store, owner.lease_id) == owner,
                "partial-storage-owner-drift")
        # During our own one cleanup intent, policy remains checked against the
        # same immutable retention value; unknown effects are always denied by
        # the partial-owner factory, no intent is re-sent by _effect.
        record = store.read(owner.lease_id)
        retained = operating_custody._partial_custody_record(record.get("partial_preparation_custody"), record,
                                                            store.read_policy(record["policy_sha256"]))
        require(store._now() >= retained["retain_until"], "partial-storage-retention")
        return record
    require(os.geteuid() == 0 and type(owner) is cell_contract.OwnedCellForCleanup
            and type(store) is ledger.Ledger and store.owner_uid == 0
            and type(config) is preparation.RootConfiguration, "cleanup-storage-root-inputs")
    require(preparation._config(config.path, config.sha256)[0] == config
            and owner.registry.path == config.registry_path
            and owner.registry.sha256 == config.registry_sha256
            and cell_contract.owned_cell_for_cleanup(owner.registry, owner.selector, store, owner.lease_id) == owner,
            "cleanup-storage-owner-drift")
    return store.read(owner.lease_id)


def _effect(record, operation, target):
    found = [(key, value) for key, value in record["effects"].items()
             if value["operation"] == operation]
    require(len(found) <= 1, "cleanup-storage-ambiguous-effect")
    if not found:
        return None
    require(found[0][1]["target"] == target and found[0][1]["state"] == "verified",
            "cleanup-storage-unresolved-effect")
    return found[0]


def _cleanup_limits(config):
    policy, _, _ = storage_quota._policy(config.storage_quota_policy_path, config.storage_quota_policy_sha256)
    return min(policy["max_inodes"] * 4, 1000000), config.operation_wait_seconds


def _identity(info):
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_uid, info.st_gid


def _deadline(end):
    require(time.monotonic() < end, "cleanup-storage-budget")


@contextmanager
def _fresh_entries(root):
    fd = os.open(".", installation.DIR_FLAGS, dir_fd=root)
    try:
        require(_identity(os.fstat(fd)) == _identity(os.fstat(root))
                and storage_quota._mount_id(fd) == storage_quota._mount_id(root),
                "cleanup-storage-directory-replaced")
        with os.scandir(fd) as entries:
            yield entries
    finally:
        os.close(fd)


def _directory_at(root, components, identities, mount_id):
    # A fresh open file description avoids sharing readdir state with another
    # observer of the pinned directory FD. Never reopen via a mutable pathname.
    fd = os.open(".", installation.DIR_FLAGS, dir_fd=root)
    try:
        require(_identity(os.fstat(fd)) == identities[()]
                and storage_quota._mount_id(fd) == mount_id, "cleanup-storage-root-replaced")
        for index, name in enumerate(components):
            child = os.open(name, installation.DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            require(_identity(os.fstat(fd)) == identities[components[:index + 1]]
                    and storage_quota._mount_id(fd) == mount_id, "cleanup-storage-directory-replaced")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _inventory_tree(root, end, maximum):
    """Metadata-only bounded inventory; O_PATH never opens device contents."""
    mount_id = storage_quota._mount_id(root)
    identities, nodes, pending = {(): _identity(os.fstat(root))}, [], [()]
    while pending:
        _deadline(end)
        components = pending.pop()
        require(len(components) <= 256, "cleanup-storage-depth")
        fd = _directory_at(root, components, identities, mount_id)
        try:
            with _fresh_entries(fd) as entries:
                for entry in entries:
                    name = entry.name
                    _deadline(end)
                    require(type(name) is str and name not in {"", ".", ".."} and "/" not in name,
                            "cleanup-storage-entry")
                    path = components + (name,)
                    observed = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    leaf = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try:
                        require(_identity(os.fstat(leaf)) == _identity(observed)
                                and observed.st_dev == os.fstat(root).st_dev
                                and storage_quota._mount_id(leaf) == mount_id, "cleanup-storage-foreign-mount")
                    finally:
                        os.close(leaf)
                    require(len(nodes) < maximum, "cleanup-storage-entry-limit")
                    identities[path] = _identity(observed)
                    nodes.append((path, _identity(observed), stat.S_ISDIR(observed.st_mode)))
                    if stat.S_ISDIR(observed.st_mode):
                        pending.append(path)
        finally:
            os.close(fd)
    return tuple(nodes), identities, mount_id


class _Timestamp(ctypes.Structure):
    _fields_ = [('seconds', ctypes.c_int64), ('nanoseconds', ctypes.c_uint32), ('reserved', ctypes.c_int32)]

class _Statx(ctypes.Structure):
    _fields_ = [('mask', ctypes.c_uint32), ('blksize', ctypes.c_uint32), ('attributes', ctypes.c_uint64), ('nlink', ctypes.c_uint32), ('uid', ctypes.c_uint32), ('gid', ctypes.c_uint32), ('mode', ctypes.c_uint16), ('spare0', ctypes.c_uint16), ('ino', ctypes.c_uint64), ('size', ctypes.c_uint64), ('blocks', ctypes.c_uint64), ('attributes_mask', ctypes.c_uint64), ('atime', _Timestamp), ('btime', _Timestamp), ('ctime', _Timestamp), ('mtime', _Timestamp), ('rdev_major', ctypes.c_uint32), ('rdev_minor', ctypes.c_uint32), ('dev_major', ctypes.c_uint32), ('dev_minor', ctypes.c_uint32), ('mount_id', ctypes.c_uint64), ('dio_mem_align', ctypes.c_uint32), ('dio_offset_align', ctypes.c_uint32), ('spare3', ctypes.c_uint64 * 12)]
_LIBC = ctypes.CDLL(None, use_errno=True)
_STATX = getattr(_LIBC, 'statx', None)
if _STATX is not None:
    _STATX.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.POINTER(_Statx)]
    _STATX.restype = ctypes.c_int

def _unique_mount_id(fd):
    # Linux 6.8 STATX_MNT_ID_UNIQUE is never reused during this boot.
    value = _Statx()
    require(_STATX is not None and ctypes.sizeof(value) == 256 and _Statx.mount_id.offset == 144,
            "cleanup-storage-unique-mount-unavailable")
    require(_STATX(fd, b"", 0x1000, 0x4000, ctypes.byref(value)) == 0
            and value.mask & 0x4000 and value.mount_id > 0, "cleanup-storage-unique-mount-unavailable")
    return value.mount_id


def _relative_metadata(parent, name):
    """One no-follow relative stat+mount query; unsupported kernels fail closed."""
    require(type(name) is str and name not in {'', '.', '..'} and ('/' not in name) and ('\x00' not in name), 'cleanup-storage-entry')
    require(platform.system() == 'Linux' and platform.machine() in {'x86_64', 'aarch64'} and (ctypes.sizeof(ctypes.c_void_p) == 8) and (ctypes.sizeof(_Statx) == 256) and (_Statx.mount_id.offset == 144), 'cleanup-storage-statx-layout')
    value = _Statx()
    call = _STATX
    require(call is not None, 'cleanup-storage-statx-unavailable')
    require(call(parent, os.fsencode(name), 256 | 2048, 2047 | 4096, ctypes.byref(value)) == 0, 'cleanup-storage-statx-denied')
    require(value.mask & 4377 == 4377 and value.mount_id > 0, 'cleanup-storage-statx-mount-unavailable')
    return ((os.makedev(value.dev_major, value.dev_minor), value.ino, stat.S_IFMT(value.mode), value.uid, value.gid), value.mount_id)

class _PinnedAncestry:
    """At most root+256 directory FDs; validate named chain on EVERY operation."""

    def __init__(self, root, identities, mount_id):
        self.identities, self.mount_id = (identities, mount_id)
        self.components, self.fds = ((), [])
        fd = os.open('.', installation.DIR_FLAGS, dir_fd=root)
        self.fds.append(fd)
        try:
            require(_identity(os.fstat(fd)) == identities[()] and storage_quota._mount_id(fd) == mount_id, 'cleanup-storage-root-replaced')
        except BaseException:
            self.close()
            raise

    def close(self):
        while self.fds:
            os.close(self.fds.pop())
        self.components = ()

    def trim(self, length):
        while len(self.fds) > length + 1:
            os.close(self.fds.pop())
        self.components = self.components[:length]

    def entry(self, parent, name, expected, *, reason="cleanup-storage-entry-replaced"):
        actual, mount = _relative_metadata(parent, name)
        require(actual == expected and mount == self.mount_id, reason)

    def directory(self, components, end):
        _deadline(end)
        require(type(components) is tuple and len(components) <= 256, 'cleanup-storage-depth')
        common = 0
        for left, right in zip(components, self.components):
            if left != right:
                break
            common += 1
        self.trim(common)
        require(_identity(os.fstat(self.fds[0])) == self.identities[()], 'cleanup-storage-root-replaced')
        for index, name in enumerate(components):
            _deadline(end)
            path = components[:index + 1]
            parent = self.fds[index]
            self.entry(parent, name, self.identities[path], reason="cleanup-storage-directory-replaced")
            if index + 1 == len(self.fds):
                fd = os.open(name, installation.DIR_FLAGS, dir_fd=parent)
                self.fds.append(fd)
                require(len(self.fds) <= 257, 'cleanup-storage-fd-cap')
                require(storage_quota._mount_id(fd) == self.mount_id, 'cleanup-storage-directory-replaced')
                self.entry(parent, name, self.identities[path], reason="cleanup-storage-directory-replaced")
            require(_identity(os.fstat(self.fds[index + 1])) == self.identities[path], 'cleanup-storage-directory-replaced')
        self.components = components
        return self.fds[-1]

_SYNCFS = getattr(_LIBC, 'syncfs', None)

if _SYNCFS is not None:
    _SYNCFS.argtypes = [ctypes.c_int]
    _SYNCFS.restype = ctypes.c_int

def _syncfs_ready(root, identity, mount_id, end):
    """Complete exact pinned filesystem writeback BEFORE directory batch."""
    _deadline(end)
    release = platform.release().split('.')
    require(len(release) >= 2 and release[0].isdigit() and release[1].isdigit() and ((int(release[0]), int(release[1])) >= (5, 8)), 'cleanup-storage-syncfs-kernel')
    require(_SYNCFS is not None, 'cleanup-storage-syncfs-unavailable')
    require(_identity(os.fstat(root)) == identity and storage_quota._mount_id(root) == mount_id, 'cleanup-storage-root-replaced')

def _sync_depth(root, identity, mount_id, end):
    _syncfs_ready(root, identity, mount_id, end)
    require(_SYNCFS(root) == 0, 'cleanup-storage-syncfs-denied')
    require(_identity(os.fstat(root)) == identity and storage_quota._mount_id(root) == mount_id, 'cleanup-storage-root-replaced')
    _deadline(end)

def _remove_tree(root, inventory, end):
    """Depth barriers preserve children-durable BEFORE parent-rmdir semantics."""
    nodes, identities, mount_id = inventory
    require(_identity(os.fstat(root)) == identities[()] and storage_quota._mount_id(root) == mount_id, 'cleanup-storage-root-replaced')
    _syncfs_ready(root, identities[()], mount_id, end)
    batches = {}
    for path, expected, directory in nodes:
        require(1 <= len(path) <= 257, 'cleanup-storage-depth')
        batch = batches.setdefault(len(path), ([], []))
        batch[1 if directory else 0].append((path, expected))
    cache = _PinnedAncestry(root, identities, mount_id)
    removed, directory_count, barriers = (0, 0, 0)
    try:
        for depth in sorted(batches, reverse=True):
            files, directories = batches[depth]
            for path, expected in files:
                _deadline(end)
                parent = cache.directory(path[:-1], end)
                cache.entry(parent, path[-1], expected)
                os.unlink(path[-1], dir_fd=parent)
                removed += 1
            if directories:
                _sync_depth(root, identities[()], mount_id, end)
                barriers += 1
                for path, expected in directories:
                    _deadline(end)
                    parent = cache.directory(path[:-1], end)
                    cache.entry(parent, path[-1], expected)
                    cache.directory(path, end)
                    _deadline(end)
                    cache.trim(len(path) - 1)
                    os.rmdir(path[-1], dir_fd=parent)
                    removed += 1
                    directory_count += 1
        cache.trim(0)
        with _fresh_entries(root) as entries:
            require(next(entries, None) is None, 'cleanup-storage-new-entry')
        _deadline(end)
        os.fsync(root)
        require(_identity(os.fstat(root)) == identities[()] and storage_quota._mount_id(root) == mount_id, 'cleanup-storage-root-replaced')
        _deadline(end)
        return None
    finally:
        cache.close()


def _absent(paths):
    for path in paths:
        parent = engine._directory(str(PurePosixPath(path).parent), private=True)
        try:
            require(PurePosixPath(path).name not in os.listdir(parent), "cleanup-storage-returned-path")
        finally:
            os.close(parent)


def _drain_engine(owner, store, config):
    from . import runtime_rpc
    record = _fresh(owner, store, config)
    require(_effect(record, "engine-stop", "engine:lit-lease-" + owner.lease_id) is not None
            and _effect(record, "fence-disable", "fence:" + owner.lease_id) is not None,
            "cleanup-storage-withdrawal-required")
    receipt = runtime_rpc._receipt(owner.registry, owner.selector, store, owner.lease_id)
    manifest, _, effect = engine_executor._retained(config, owner.registry, owner.selector,
                                                   store, owner.lease_id, receipt)
    require(effect == record["effects"][owner.creators["engine-start"]["id"]]
            and "engine_exit" in effect, "cleanup-storage-original-exit")
    ledger._validate_engine_exit(effect["engine_exit"], effect)
    engine_executor._drained(manifest, effect["engine_capture"])
    return manifest, effect


def _mark_unknown(store, owner, effect, operation):
    try:
        store.record(owner.lease_id, effect, "unknown", evidence_sha256=ledger.digest({
            "component": "cleanup-storage", "operation": operation, "state": "unknown"}))
    except Exception:
        pass


def _published_cleanup_after_failure(store, identifier, operation, target):
    """A failed API return is not proof that its atomic publication failed."""
    record = store.read(identifier)
    candidates = [key for key, row in record['effects'].items()
                  if row['operation'] == operation and row['target'] == target
                  and (row['state'] in {'intent', 'unknown'} or 'cleanup_postcheck' in row)]
    require(len(candidates) <= 1, 'cleanup-storage-publication-ambiguous')
    return candidates[0] if candidates else None


def _consumer_read(path, limit, end):
    """Proc seq files may return a short non-EOF chunk even for large reads."""
    _deadline(end)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        chunks, size = [], 0
        while True:
            _deadline(end)
            chunk = os.read(fd, min(65536, limit + 1 - size))
            if not chunk:
                return b"".join(chunks)
            size += len(chunk)
            require(size <= limit, "cleanup-consumers-read-bound")
            chunks.append(chunk)
    finally:
        os.close(fd)


def _consumer_mount_rows(raw, end=None):
    rows = []
    for line in raw.decode("utf-8", "strict").splitlines():
        if end is not None:
            _deadline(end)
        fields = line.split()
        require(len(fields) >= 10 and "-" in fields and fields[0].isdecimal()
                and re.fullmatch(r"[0-9]+:[0-9]+", fields[2]), "cleanup-consumers-mount-shape")
        separator = fields.index("-")
        require(separator >= 6 and len(fields) == separator + 4,
                "cleanup-consumers-mount-shape")
        major, minor = map(int, fields[2].split(":"))
        paths = []
        for index, value in enumerate(fields[3:5]):
            require(not re.search(r"\\(?!040|011|012|134)", value), "cleanup-consumers-mount-escape")
            value = re.sub(r"\\(040|011|012|134)", lambda m: chr(int(m[1], 8)), value).removesuffix(" (deleted)")
            namespace_root = (index == 0 and fields[separator + 1] == "nsfs"
                              and major == 0 and minor > 0
                              and re.fullmatch(r"(?:net|mnt|uts|ipc|pid|user|cgroup|time):\[[1-9][0-9]*\]", value))
            require((value.startswith("/") and ".." not in PurePosixPath(value).parts)
                    or namespace_root, "cleanup-consumers-mount-path")
            paths.append(value)
        rows.append((int(fields[0]), os.makedev(major, minor), *paths))
    require(len({r[0] for r in rows}) == len(rows), "cleanup-consumers-mount-duplicate")
    return rows


def _namespace_mount_propagation(raw, mount_ids, field, end):
    """Project both the namespace mount and the mount that propagates its unmount."""
    entries = {}
    for line in raw.splitlines():
        _deadline(end)
        parts = line.split()
        entries[int(parts[0])] = (int(parts[1]), parts[6:parts.index(b"-")])

    def group(mount_id):
        prefix = field + b":"
        groups = [part[len(prefix):] for part in entries[mount_id][1] if part.startswith(prefix)]
        require(len(groups) <= 1 and all(re.fullmatch(rb"[1-9][0-9]*", value) for value in groups),
                "cleanup-consumers-namespace-mount-propagation")
        return groups[0] if groups else None

    return tuple((group(mount_id), group(entries[mount_id][0]) if entries[mount_id][0] in entries else None)
                 for mount_id in mount_ids)


def _namespace_mount_ids(rows, namespace, alias):
    matches = [row for row in rows if row[1:3] == namespace]
    require(all(row[3] == alias for row in matches), "cleanup-consumers-namespace-mount-reference")
    return [row[0] for row in matches]


def _consumer_mount_targets(rows, pinned):
    """Translate pinned local paths to filesystem-relative roots, never host absolutes."""
    targets = []
    for path, device, mount_id in pinned:
        found = [row for row in rows if row[0] == mount_id and row[1] == device]
        require(len(found) == 1, "cleanup-consumers-original-mount")
        row = found[0]
        require(row[2].startswith("/"), "cleanup-consumers-original-filesystem-root")
        require(path == row[3] or path.startswith(row[3].rstrip("/") + "/"),
                "cleanup-consumers-original-path")
        relative = str(PurePosixPath(row[2]) / PurePosixPath(path).relative_to(row[3]))
        targets.append((device, relative, row[2], row[3]))
    return targets


def _consumer_mount_aliases(rows, targets, end=None):
    def contains(parent, child):
        return parent == child or child.startswith(parent.rstrip("/") + "/")
    for _, device, root, point in rows:
        if end is not None:
            _deadline(end)
        for dev, target, original_root, original_point in targets:
            if device == dev and (contains(root, target) or contains(target, root)):
                # A normal copy of the original containing mount is harmless;
                # a differently rooted/located bind (including an ancestor) is not.
                require((root, point) == (original_root, original_point),
                        "cleanup-consumers-mount-reference")


def _same_fd_table(tid, observer):
    if tid == observer:
        return True
    require(platform.system() == "Linux" and platform.machine() in {"x86_64", "aarch64"},
            "cleanup-consumers-kcmp-platform")
    number = {"x86_64": 312, "aarch64": 272}[platform.machine()]
    result = _LIBC.syscall(number, tid, observer, 2, 0, 0)  # linux/kcmp.h KCMP_FILES
    if result == -1 and ctypes.get_errno() == 3:
        raise ProcessLookupError()
    require(result >= 0, "cleanup-consumers-fd-table-unavailable")
    return result == 0


def _same_live_process(before, after):
    """Scheduling state may change; start ticks bind the observed generation.

    Terminal/unknown states require the separate absence path, never a live
    process witness. PID/TID, complete task and mount-namespace checks remain
    mandatory at the calling observation boundary.
    """
    live = {b"R", b"S", b"D", b"T", b"t", b"I", b"W", b"K", b"P"}
    return (before[0] == after[0] and before[1] in live and after[1] in live)


def _consumer_tasks(leader, maximum, end):
    tasks = []
    for task in (leader / "task").iterdir():
        _deadline(end)
        require(task.name.isdecimal() and len(tasks) < maximum, "cleanup-consumers-task-bound")
        tasks.append(task)
    require(tasks, "cleanup-consumers-task-inventory")
    return tuple(tasks)


def _no_consumers(data, descriptor_path, lease_id, opened, end, identities, mount_targets,
                  original_process=None, *, forbidden_namespace=None, retained_namespace_alias=False):
    """Acquire a whole stable observation; churn never becomes an absence proof."""
    churn = {"cleanup-consumers-task-inventory-changed", "cleanup-consumers-process-replaced",
             "cleanup-consumers-observation-race"}
    for _ in range(8):
        _deadline(end)
        try:
            _no_consumers_once(data, descriptor_path, lease_id, opened, end, identities, mount_targets,
                               original_process, forbidden_namespace=forbidden_namespace,
                               retained_namespace_alias=retained_namespace_alias)
        except Denied as error:
            if str(error) not in churn:
                raise
        else:
            _deadline(end)
            return
    raise Denied("cleanup-consumers-acquire-unstable")


def _check_task_maps(mappings, protected, identities, end, previous):
    """Reuse only decoded coordinates for identical bytes read from sibling tasks."""
    _deadline(end)
    require(not any(root in mappings for root in protected), "cleanup-consumers-mapped-reference")
    if previous is not None and mappings == previous[0]:
        # The decoded set is limited to 128 KiB of input. Check the
        # caller's current identities even when sibling map bytes agree.
        require(previous[1].isdisjoint(identities), "cleanup-consumers-mapped-reference")
        _deadline(end)
        return previous

    # Larger maps still take the original full validation path. Bound the
    # optional retained parser output independently of the kernel read limit.
    parsed = set() if len(mappings) <= 128 * 1024 else None
    for line in mappings.decode("utf-8", "strict").splitlines():
        _deadline(end)
        fields = line.split(None, 5)
        require(len(fields) >= 5 and re.fullmatch(r"[0-9a-fA-F]+:[0-9a-fA-F]+", fields[3])
                and fields[4].isdecimal(), "cleanup-consumers-maps-shape")
        major, minor = (int(v, 16) for v in fields[3].split(":"))
        pair = os.makedev(major, minor), int(fields[4])
        require(pair not in identities, "cleanup-consumers-mapped-reference")
        if parsed is not None:
            parsed.add(pair)
    _deadline(end)
    return (mappings, frozenset(parsed)) if parsed is not None else None


def _no_consumers_once(data, descriptor_path, lease_id, opened, end, identities, mount_targets,
                       original_process=None, *, forbidden_namespace=None, retained_namespace_alias=False):
    require(forbidden_namespace is None or type(forbidden_namespace) is tuple
            and len(forbidden_namespace) == 2
            and all(type(value) is int and 0 < value < 2**63 for value in forbidden_namespace)
            and os.major(forbidden_namespace[0]) == 0 and os.minor(forbidden_namespace[0]) > 0,
            "cleanup-consumers-forbidden-namespace")
    require(type(retained_namespace_alias) is bool
            and (not retained_namespace_alias or forbidden_namespace is not None), "cleanup-consumers-namespace-alias")
    namespace_target = (forbidden_namespace[0], "net:[" + str(forbidden_namespace[1]) + "]") \
        if forbidden_namespace is not None else None
    namespace_alias = "/run/netns/lit-lease-" + lease_id if retained_namespace_alias else None
    alias_mount_namespace = None
    alias_groups = frozenset()

    def observed_alias_groups():
        raw = _consumer_read(Path("/proc/self/mountinfo"), 4 * 1024**2, end)
        ids = _namespace_mount_ids(_consumer_mount_rows(raw, end), namespace_target, namespace_alias)
        return frozenset(pair for pair in _namespace_mount_propagation(raw, ids, b"shared", end)
                         if None not in pair)

    if retained_namespace_alias:
        host_mounts = os.stat("/proc/self/ns/mnt")
        alias_mount_namespace = (host_mounts.st_dev, host_mounts.st_ino)
        alias_groups = observed_alias_groups()
    protected = (data["engine"]["storage_root"], data["engine"]["runroot"],
                 data["output_path"], data["context_path"], descriptor_path)
    protected_bytes = tuple(path.encode() for path in protected)
    allowed = {str(fd): _identity(os.fstat(fd)) for fd in opened if stat.S_ISDIR(os.fstat(fd).st_mode)}
    protected_roots = frozenset(protected)
    protected_prefixes = tuple(root + "/" for root in protected)
    def referenced(value):
        value = value.removesuffix(" (deleted)")
        return value in protected_roots or value.startswith(protected_prefixes)
    def read(path, limit):
        return _consumer_read(path, limit, end)
    def stamp(proc):
        raw = read(proc / "stat", 65536)
        suffix = raw.rsplit(b")", 1)
        fields = suffix[-1].split(None, 20)
        require(len(suffix) == 2 and len(fields) >= 20, "cleanup-consumers-process-stat")
        return fields[19], fields[0]
    observer = threading.get_native_id()
    count = total_fds = leaders = 0
    namespaces = set()
    previous_mountinfo = None
    for leader in Path("/proc").iterdir():
        if not leader.name.isdecimal():
            continue
        _deadline(end)
        leaders += 1
        require(leaders <= 65536, "cleanup-consumers-process-bound")
        try:
            leader_stamp = stamp(leader)
            if original_process is not None and int(leader.name) == original_process["pid"]:
                raw = read(leader / "stat", 65536).rsplit(b")", 1)[1].split()
                require(leader_stamp[0] != str(original_process["start_ticks"]).encode() or raw[0] == b"Z",
                        "cleanup-storage-engine-process-live")
            tasks = _consumer_tasks(leader, 65536 - count, end)
        except (FileNotFoundError, ProcessLookupError):
            require(not leader.exists(), "cleanup-consumers-observation-race")
            continue
        previous_maps = None
        for proc in tasks:
            _deadline(end)
            count += 1
            require(count <= 65536, "cleanup-consumers-task-bound")
            try:
                before = stamp(proc)
                if before[1] == b"Z":
                    # An unreaped terminal TASK has no FD table, mm or nsproxy.
                    # Prove those absences rather than skipping its whole leader;
                    # every live sibling task is still inspected independently.
                    with os.scandir(proc / "fd") as entries:
                        require(next(entries, None) is None, "cleanup-consumers-terminal-fd")
                    require(not read(proc / "maps", 4 * 1024**2).strip(),
                            "cleanup-consumers-terminal-maps")
                    for link in ("cwd", "root", "exe", "ns/mnt"):
                        try:
                            os.readlink(proc / link)
                        except FileNotFoundError:
                            pass
                        else:
                            raise Denied("cleanup-consumers-terminal-reference")
                    require(stamp(proc) == before, "cleanup-consumers-terminal-changed")
                    continue
                shared = False
                groups = read(proc / "cgroup", 65536)
                require(lease_id.encode() not in groups, "cleanup-consumers-owned-cgroup")
                for name in ("cwd", "root", "exe"):
                    try:
                        value = os.readlink(proc / name)
                    except FileNotFoundError:
                        # Kernel threads may lack these links; process identity is
                        # still rechecked below, and visibility errors never pass.
                        continue
                    require(not referenced(value), "cleanup-consumers-process-reference")
                mappings = read(proc / "maps", 8 * 1024**2)
                previous_maps = _check_task_maps(mappings, protected_bytes, identities, end, previous_maps)
                fds = []
                directory = str(proc / "fd")
                with os.scandir(directory) as entries:
                    for entry in entries:
                        _deadline(end)
                        total_fds += 1
                        require(len(fds) < 65536 and total_fds <= 262144, "cleanup-consumers-fd-bound")
                        fds.append(entry.name)
                for name in fds:
                    descriptor = directory + "/" + name
                    _deadline(end)
                    try:
                        value = os.readlink(descriptor)
                        observed = os.stat(descriptor)
                    except FileNotFoundError:
                        # A descriptor closed during this observation is no longer
                        # a consumer. Visibility errors on live FDs still hold.
                        continue
                    if referenced(value) or (observed.st_dev, observed.st_ino) in identities:
                        require(int(leader.name) == os.getpid() and name in allowed
                                and _identity(os.fstat(int(name))) == allowed[name]
                                and _same_fd_table(int(proc.name), observer),
                                "cleanup-consumers-open-reference")
                        shared = True
                ns = (proc / "ns/mnt").stat()
                namespace = (ns.st_dev, ns.st_ino)
                namespaces.add(namespace)
                require(len(namespaces) <= 4096, "cleanup-consumers-namespace-bound")
                # mountinfo is relative to this task's root, even when tasks
                # share a namespace. Compare only fully read task views.
                mountinfo = read(proc / "mountinfo", 4 * 1024**2)
                permits_alias = namespace == alias_mount_namespace
                mount_view = mountinfo, permits_alias
                if mount_view != previous_mountinfo:
                    rows = _consumer_mount_rows(mountinfo, end)
                    if namespace_target is not None:
                        mount_ids = _namespace_mount_ids(rows, namespace_target, namespace_alias)
                        if mount_ids and not permits_alias:
                            # The ordinary shared-parent unmount reaches these direct
                            # copies. The separate post-removal census allows no alias.
                            require(alias_groups and all(pair in alias_groups for pair in
                                    _namespace_mount_propagation(mountinfo, mount_ids, b"master", end)),
                                    "cleanup-consumers-namespace-mount-reference")
                    require(not any(referenced(row[3]) for row in rows), "cleanup-consumers-mount-reference")
                    _consumer_mount_aliases(rows, mount_targets, end)
                    previous_mountinfo = mount_view
                require(not shared or _same_fd_table(int(proc.name), observer),
                        "cleanup-consumers-fd-table-changed")
                after_ns = (proc / "ns/mnt").stat()
                require(_same_live_process(before, stamp(proc)) and namespace == (after_ns.st_dev, after_ns.st_ino),
                        "cleanup-consumers-process-replaced")
            except (FileNotFoundError, ProcessLookupError):
                require(not proc.exists(), "cleanup-consumers-observation-race")
        try:
            after_leader = stamp(leader)
            require((leader_stamp == after_leader if leader_stamp[1] == b"Z" else
                     _same_live_process(leader_stamp, after_leader))
                    and {p.name for p in tasks} == {p.name for p in _consumer_tasks(leader, 65536 - count + len(tasks), end)},
                    "cleanup-consumers-task-inventory-changed")
        except (FileNotFoundError, ProcessLookupError):
            require(not leader.exists(), "cleanup-consumers-observation-race")
    if retained_namespace_alias:
        require(observed_alias_groups() == alias_groups, "cleanup-consumers-observation-race")
    _deadline(end)


def observe_post_engine_consumers(owner, store, config, start):
    """Pin the live, disabled namespace and prove it and owned storage have no consumers."""
    from . import kernel, network_fence

    record = _fresh(owner, store, config)
    require(type(owner) is cell_contract.OwnedCellForCleanup
            and record["effects"][owner.creators["engine-start"]["id"]] == start,
            "cleanup-post-engine-original")
    ledger._validate_engine_exit(start["engine_exit"], start)
    process = start["engine_process"]
    fence = record["effects"][owner.creators["fence-create"]["id"]]["fence"]
    boot = kernel.read_boot_id()
    require(process["boot_id"] == fence["boot_id"] == boot, "cleanup-post-engine-boot")
    coordinates = (fence["netns_device"], fence["netns_inode"])
    namespace = "lit-lease-" + owner.lease_id
    host = network_fence._host_namespace()
    require(coordinates != host, "cleanup-post-engine-host-namespace")
    data = identity.decode_json(owner.engine_descriptor_bytes)
    paths = (data["engine"]["storage_root"], data["engine"]["runroot"], data["output_path"], data["context_path"])
    descriptor = owner.engine_descriptor_path
    maximum, seconds = _cleanup_limits(config)
    end = time.monotonic() + seconds
    opened, inventories, identities, pinned = [], [], set(), []
    try:
        for path in paths:
            fd = engine._directory(path, private=True)
            opened.append(fd)
            inventory = _inventory_tree(fd, end, maximum)
            maximum -= len(inventory[0])
            inventories.append(inventory)
            identities.update(info[:2] for info in inventory[1].values())
            pinned.append((path, inventory[1][()][0], inventory[2]))
        creator = record["effects"][owner.creators["engine-prepare"]["id"]]
        directories = [{"path": path, "device": inventory[1][()][0], "inode": inventory[1][()][1]}
                       for path, inventory in zip(paths[:3], inventories)]
        require(creator["evidence_sha256"] == ledger.digest({"prepared": owner.prepared_sha256,
                    "directories": directories}), "cleanup-post-engine-creator-inodes")
        parent = engine._directory(str(PurePosixPath(descriptor).parent), private=True)
        opened.append(parent)
        proof = installation._file(descriptor, engine.MAX_DESCRIPTOR, private=True)
        require(proof[0].sha256 == owner.engine_descriptor_sha256
                and proof[0].device == os.fstat(parent).st_dev, "cleanup-post-engine-descriptor")
        identities.add((proof[0].device, proof[0].inode))
        pinned.append((descriptor, proof[0].device, storage_quota._mount_id(parent)))
        rows = _consumer_mount_rows(_consumer_read(Path("/proc/self/mountinfo"), 4 * 1024**2, end), end)
        targets = _consumer_mount_targets(rows, pinned)
        with network_fence._namespace_witness(namespace) as (fd, info):
            require((info.st_dev, info.st_ino) == coordinates, "cleanup-post-engine-namespace")
            cookie = network_fence._namespace_cookie(fd, info)
            for _ in range(2):
                _no_consumers(data, descriptor, owner.lease_id, opened, end, identities, targets, process,
                              forbidden_namespace=coordinates, retained_namespace_alias=True)
                network_fence._namespace_refs_drained(fd, info, cookie)
                _deadline(end)
            with network_fence._namespace_witness(namespace) as (_, again):
                require((again.st_dev, again.st_ino) == coordinates
                        and network_fence._host_namespace() == host, "cleanup-post-engine-namespace-drift")
        for path, fd, inventory in zip(paths, opened, inventories):
            again = engine._directory(path, private=True)
            try:
                require(_identity(os.fstat(again)) == _identity(os.fstat(fd))
                        and _inventory_tree(again, end, len(inventory[0]))[1:] == inventory[1:],
                        "cleanup-post-engine-tree-drift")
            finally:
                os.close(again)
        require(installation._file(descriptor, engine.MAX_DESCRIPTOR, private=True) == proof
                and _fresh(owner, store, config) == record and kernel.read_boot_id() == boot,
                "cleanup-post-engine-observation-drift")
        _deadline(end)
        return ledger.digest({"boot_id": boot, "coords": coordinates, "cookie": cookie, "mounts": targets,
                              "identities": sorted(identities), "descriptor_sha256": proof[0].sha256})
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _partial_no_consumers(owner, opened, end, inventories):
    require(type(owner) is cell_contract.PartialPreparationOwner, "partial-consumers-owner")
    data = identity.decode_json(owner.engine_descriptor_bytes)
    identities = {value[:2] for _, _, inventory in inventories for value in inventory[1].values()}
    pinned = [(path, inventory[1][()][0], inventory[2]) for path, _, inventory in inventories]
    rows = _consumer_mount_rows(_consumer_read(Path("/proc/self/mountinfo"), 4 * 1024**2, end), end)
    _no_consumers(data, owner.engine_descriptor_path, owner.lease_id, opened, end,
                  identities, _consumer_mount_targets(rows, pinned))


def _postcheck_observation(owner, inventories, spool, end):
    from . import kernel
    identities = {value[:2] for _, _, inventory in inventories for value in inventory[1].values()}
    parents = []
    for path, _, inventory in inventories:
        parent = str(PurePosixPath(path).parent)
        fd = engine._directory(parent, private=True)
        try:
            info = os.fstat(fd); mount = storage_quota._mount_id(fd)
            require(info.st_dev == inventory[1][()][0] and mount == inventory[2],
                    "cleanup-observation-parent-mount")
            parents.append({"path": parent, "identity": list(_identity(info)), "mount_id": mount})
        finally:
            os.close(fd)
    rows = _consumer_mount_rows(_consumer_read(Path("/proc/self/mountinfo"), 4 * 1024**2, end), end)
    pinned = [(path, inventory[1][()][0], inventory[2]) for path, _, inventory in inventories]
    packed = bytearray()
    for pair in sorted(identities):
        _deadline(end); packed.extend(struct.pack(">QQ", *pair))
    group = engine._directory("/sys/fs/cgroup", private=False)
    try:
        require(engine_executor._fs_type(group) == engine_executor.CGROUP2_MAGIC, "cleanup-observation-cgroup-filesystem")
        cgroup_root = [*_identity(os.fstat(group)), storage_quota._mount_id(group)]
    finally:
        os.close(group)
    return {"schema": 1, "paths": [row[0] for row in inventories], "parents": parents,
        "targets": [list(row) for row in _consumer_mount_targets(rows, pinned)],
        "descriptor_sha256": owner.engine_descriptor_sha256, "spool": spool,
        "deadline_monotonic": end, "boot_id": kernel.read_boot_id(), "cgroup_root": cgroup_root}, bytes(packed)


@dataclass(frozen=True, eq=False)
class _CleanupReconciliation:
    store: object
    session: object
    identifier: str
    effect_id: str
    payload: dict
    pid: int
    thread: object

_RECONCILIATIONS = weakref.WeakSet()
_RECONCILIATION_LOCK = threading.Lock()


def _consume_reconciliation(proof, store, identifier, effect_id):
    from . import root_session
    require(type(proof) is _CleanupReconciliation and proof.store is store
            and proof.identifier == identifier and proof.effect_id == effect_id
            and proof.pid == os.getpid() and proof.thread is threading.current_thread(),
            "cleanup-reconciliation-proof")
    with _RECONCILIATION_LOCK:
        require(proof in _RECONCILIATIONS, "cleanup-reconciliation-proof")
        _RECONCILIATIONS.remove(proof)
    root_session._require_session(proof.session)
    return proof.payload


def reconcile_postchecks(session, owner, store, config, cleanup):
    """GET-only original-scope resolution, never a repeated delete or timing PASS."""
    from . import operating_custody, root_session
    require(root_session._require_session(session) == config, "cleanup-reconciliation-session")
    _fresh(owner, store, config)
    if type(owner) is not cell_contract.PartialPreparationOwner:
        operating_custody.require_cleanup_allowed(store, owner.lease_id)
    _reconcile_verified_postchecks(session, owner, store, config, cleanup)


def _evidence_quota_directory(owner, data, private_archive):
    runroot = data["engine"]["runroot"]
    if private_archive is not None:
        from . import startup_retirement
        require(private_archive == startup_retirement._post_engine_archive_path(owner),
                "cleanup-storage-private-archive")
        return str(private_archive)
    if type(owner) is cell_contract.PartialPreparationOwner:
        return str(PurePosixPath(runroot).parent)
    return runroot + ".public-evidence"


def _reconcile_verified_postchecks(session, owner, store, config, cleanup, *, refresh=False, private_archive=None):
    """Read verified effects for callers that have already checked custody."""
    from . import kernel, root_session
    require(root_session._require_session(session) == config, "cleanup-reconciliation-session")
    record = _fresh(owner, store, config)
    require(not any(e["state"] in {"intent", "unknown"} for e in record["effects"].values()),
            "cleanup-reconciliation-uncertain")
    namespace_census = {}
    if private_archive is not None:
        target = "fence:" + owner.lease_id
        creator = _effect(record, "fence-create", target)
        require(creator is not None and creator[0] == owner.creators["fence-create"]["id"],
                "cleanup-reconciliation-fence-creator")
        fence = creator[1].get("fence")
        ledger._validate_fence(fence)
        require(fence["boot_id"] == kernel.read_boot_id(), "cleanup-reconciliation-fence-boot")
        alias_retained = _effect(record, "fence-remove", target) is None
        require(not refresh or not alias_retained, "cleanup-reconciliation-fence-unremoved")
        namespace_census = {"forbidden_namespace": (fence["netns_device"], fence["netns_inode"]),
                            "retained_namespace_alias": alias_retained}
    for effect_id, effect in record["effects"].items():
        if "cleanup_postcheck" not in effect:
            continue
        if not refresh:
            try:
                store.require_cleanup_postchecks(owner.lease_id)
                return  # The original process already has the complete live witnesses.
            except Denied:
                pass
        end = time.monotonic() + config.operation_wait_seconds
        require(effect["state"] == "verified", "cleanup-reconciliation-uncertain")
        value = store.read_cleanup_observation(owner.lease_id, effect_id, deadline=end)
        require(value is not None, "cleanup-reconciliation-metadata-required")
        metadata, pairs = value
        require(set(metadata) == {"schema", "paths", "parents", "targets", "descriptor_sha256", "spool",
                                  "deadline_monotonic", "boot_id", "cgroup_root"}
                and metadata["schema"] == 1 and type(metadata["schema"]) is int
                and metadata["descriptor_sha256"] == owner.engine_descriptor_sha256
                and metadata["boot_id"] == kernel.read_boot_id(), "cleanup-reconciliation-metadata")
        data = identity.decode_json(owner.engine_descriptor_bytes)
        expected = ([data["engine"]["storage_root"], data["engine"]["runroot"], data["output_path"]]
                    if effect["operation"] == "engine-release" else [data["context_path"], owner.engine_descriptor_path])
        require(metadata["paths"] == expected and len(metadata["parents"]) == len(expected),
                "cleanup-reconciliation-paths")
        spool = _evidence_quota_directory(owner, data, private_archive)
        require(metadata["spool"] == spool, "cleanup-reconciliation-spool")
        identities = set(struct.iter_unpack(">QQ", pairs))
        require(len(identities) * 16 == len(pairs), "cleanup-reconciliation-duplicate-inode")
        opened = []
        try:
            pinned = []
            for path, parent in zip(expected, metadata["parents"]):
                require(set(parent) == {"path", "identity", "mount_id"}
                        and parent["path"] == str(PurePosixPath(path).parent), "cleanup-reconciliation-parent")
                fd = engine._directory(parent["path"], private=True); opened.append(fd)
                info = os.fstat(fd)
                require(list(_identity(info)) == parent["identity"]
                        and storage_quota._mount_id(fd) == parent["mount_id"], "cleanup-reconciliation-parent")
                pinned.append((path, info.st_dev, parent["mount_id"]))
            rows = _consumer_mount_rows(_consumer_read(Path("/proc/self/mountinfo"), 4 * 1024**2, end), end)
            targets = _consumer_mount_targets(rows, pinned)
            require([list(row) for row in targets] == metadata["targets"], "cleanup-reconciliation-mount")
            _absent(expected)
            reconciled = (ledger._reconciled_pre_capture_start(record)
                          if type(owner) is cell_contract.PartialPreparationOwner else None)
            start = next((e for e in record["effects"].values()
                          if e["operation"] == "engine-start" and e is not reconciled), None)
            process = None
            if start is not None:
                ledger._validate_engine_exit(start["engine_exit"], start)
                process = start["engine_process"]
                require(process["boot_id"] == kernel.read_boot_id(), "cleanup-reconciliation-engine-boot")
            group = engine._directory("/sys/fs/cgroup", private=False)
            try:
                require([*_identity(os.fstat(group)), storage_quota._mount_id(group)] == metadata["cgroup_root"]
                        and engine_executor._fs_type(group) == engine_executor.CGROUP2_MAGIC,
                        "cleanup-reconciliation-cgroup-root")
                if start is not None:
                    relative = "lit.slice/lit-lease.slice/lit-lease-" + owner.lease_id + ".slice"
                    try:
                        child = os.open(relative, installation.DIR_FLAGS, dir_fd=group)
                    except FileNotFoundError:
                        child = None
                    if child is not None:
                        try:
                            info = os.fstat(child); capture = start["engine_capture"]
                            require((info.st_dev, info.st_ino) == (capture["cgroup_device"], capture["cgroup_inode"]),
                                    "cleanup-reconciliation-cgroup-replaced")
                            events = dict(line.split() for line in kernel.bounded_file(child, "cgroup.events", 4096).splitlines())
                            require(events.get(b"populated") == b"0" and not kernel.bounded_file(child, "cgroup.procs", 65536).strip(),
                                    "cleanup-reconciliation-live-owner")
                        finally:
                            os.close(child)
            finally:
                os.close(group)
            _no_consumers(data, owner.engine_descriptor_path, owner.lease_id, opened, end,
                          identities, targets, process, **namespace_census)
            with storage_quota.acquire_existing_evidence_quota(config.storage_quota_policy_path,
                    config.storage_quota_policy_sha256, metadata["spool"]):
                require(cleanup.certificates_absent(), "cleanup-reconciliation-certificate-live")
                project = cleanup.readback("project")
                quiet = cleanup.quiet_project() if project["state"] != "absent_observed" else None
                _absent(expected)
                _fresh(owner, store, config)
                for fd, parent in zip(opened, metadata["parents"]):
                    require(list(_identity(os.fstat(fd))) == parent["identity"]
                            and storage_quota._mount_id(fd) == parent["mount_id"], "cleanup-reconciliation-parent")
                    current = engine._directory(parent["path"], private=True)
                    try:
                        require(_identity(os.fstat(current)) == _identity(os.fstat(fd))
                                and storage_quota._mount_id(current) == parent["mount_id"], "cleanup-reconciliation-parent")
                    finally:
                        os.close(current)
            for fd in reversed(opened): os.close(fd)
            opened.clear()
            state = store._load()
            require(state["leases"][owner.lease_id] == record, "cleanup-reconciliation-record-drift")
            payload = {"generation": state["generation"], "effect_sha256": ledger.digest(effect),
                "deadline": end, "observation_sha256": ledger.digest({"sidecar": effect["cleanup_observation"],
                "paths_absent": expected, "native_scope": {"project": project, "quiet": quiet,
                    "certificate_scope_absent": True}, "quota": "verified"})}
            _deadline(end)
            proof = _CleanupReconciliation(store, session, owner.lease_id, effect_id, payload,
                                           os.getpid(), threading.current_thread())
            with _RECONCILIATION_LOCK: _RECONCILIATIONS.add(proof)
            store.resolve_cleanup_postcheck(owner.lease_id, effect_id, proof)
        finally:
            for fd in reversed(opened): os.close(fd)


def release_engine(owner, store, config, *, private_archive=None):
    """Release only the three directory inodes created by engine-prepare."""
    effect, opened = None, []
    publication_attempted = False
    try:
        started = time.monotonic()
        record = _fresh(owner, store, config)
        store.require_cleanup_postchecks(owner.lease_id)
        data = identity.decode_json(owner.engine_descriptor_bytes)
        paths = (data["engine"]["storage_root"], data["engine"]["runroot"], data["output_path"])
        target = "engine:" + owner.lease_id
        previous = _effect(record, "engine-release", target)
        if previous is not None:
            _absent(paths)
            return StorageReceipt(owner.lease_id, "engine-release", previous[1]["evidence_sha256"])
        if type(owner) is not cell_contract.PartialPreparationOwner:
            _drain_engine(owner, store, config)
        maximum, seconds = _cleanup_limits(config)
        end = started + seconds
        _deadline(end)
        directories, inventories, used = [], [], 0
        for path in paths:
            parent = engine._directory(str(PurePosixPath(path).parent), private=True)
            opened.append(parent)
            fd = engine._directory(path, private=True)
            opened.append(fd)
            info = os.fstat(fd)
            directories.append({"path": path, "device": info.st_dev, "inode": info.st_ino})
            inventory = _inventory_tree(fd, end, maximum - used)
            used += len(inventory[0])
            inventories.append((path, parent, fd, inventory))
        creator = record["effects"][owner.creators["engine-prepare"]["id"]]
        require(creator["evidence_sha256"] == ledger.digest({"prepared": owner.prepared_sha256,
                    "directories": directories}), "cleanup-storage-original-inodes")
        # The retained evidence stays on the original Root quota after raw cleanup.
        spool = _evidence_quota_directory(owner, data, private_archive)
        require(all(spool != path and not spool.startswith(path + "/") for path in paths),
                "cleanup-storage-spool-inside-raw")
        with storage_quota.acquire_existing_evidence_quota(
                config.storage_quota_policy_path, config.storage_quota_policy_sha256, spool):
            _fresh(owner, store, config)
            _deadline(end)
            if type(owner) is cell_contract.PartialPreparationOwner:
                _partial_no_consumers(owner, opened, end,
                    [(path, fd, inventory) for path, _, fd, inventory in inventories])
                _deadline(end)
            observation = _postcheck_observation(owner, [(path, fd, inventory)
                    for path, _, fd, inventory in inventories], spool, end)
            publication_attempted = True
            effect, guard = store.begin_cleanup_with_postcheck(owner.lease_id, 'engine-release', target, end, observation=observation)
            for path, parent, fd, inventory in inventories:
                _deadline(end)
                named = os.stat(PurePosixPath(path).name, dir_fd=parent, follow_symlinks=False)
                require(_identity(named) == _identity(os.fstat(fd)), "cleanup-storage-root-replaced")
                _remove_tree(fd, inventory, end)
                os.rmdir(PurePosixPath(path).name, dir_fd=parent)
                os.fsync(parent)
            _absent(paths)
            evidence = ledger.digest({"lease_id": owner.lease_id, "operation": "engine-release",
                                      "directories": directories, "removed_entries": used})
        # Quota-exit readback precedes the success receipt, within the SAME end.
        _deadline(end)
        store.record(owner.lease_id, effect, "verified", evidence_sha256=evidence)
        for fd in reversed(opened):
            os.close(fd)
        opened.clear()
        store.complete_cleanup_postcheck(guard)
        return StorageReceipt(owner.lease_id, "engine-release", evidence)
    except BaseException:
        if effect is None and publication_attempted:
            try:
                effect = _published_cleanup_after_failure(store, owner.lease_id, 'engine-release', target)
            except BaseException:
                raise CleanupStorageUnknown('cleanup-storage-publication-unknown') from None
        if effect is not None:
            _mark_unknown(store, owner, effect, "engine-release")
            raise CleanupStorageUnknown("cleanup-storage-unknown") from None
        raise Denied("cleanup-storage-denied") from None
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _partial_context_files(owner, store, config, record, context, binding, binding_proof):
    """Authenticate an existing publication for deletion, never renew authority."""
    publication = owner.creators.get("context-publish")
    if publication is None:
        require("admission" not in binding, "partial-context-unrecorded-publication")
        files = signed_context._files(context, binding, None)
        unsigned = binding
    else:
        payload, _ = signed_context._decode_signed(binding.get("admission"), config.signing_public_key)
        engine_sha256 = engine._hash(payload.get("engine_policy_sha256"))
        receipt = preparation.PreparationReceipt(owner.lease_id, owner.cell_sha256, engine_sha256,
                                                 binding_proof.sha256, owner.expires_at)
        # This existing ownership verifier deliberately accepts expired signed
        # ownership while binding every original field/file. It grants nothing.
        engine_executor._authenticate(config, owner.registry, owner.selector, store, owner.lease_id, receipt)
        effect = record["effects"][publication["id"]]
        require(effect["state"] == "verified" and effect["evidence_sha256"] == ledger.digest({
            "prepared": owner.prepared_sha256, "binding_sha256": binding_proof.sha256,
            "engine_policy_sha256": engine_sha256}), "partial-context-original-publication")
        files = signed_context._files(context, binding, binding["admission"])
        unsigned = signed_context._projection(binding)
    files["binding.json"] = hashlib.sha256(ledger.canonical(unsigned)).hexdigest()
    return files


def delete_context(owner, store, config, *, private_archive=None):
    """Authenticate the original TLS context, then unlink that exact inventory."""
    effect, opened = None, []
    publication_attempted = False
    try:
        started = time.monotonic()
        record = _fresh(owner, store, config)
        store.require_cleanup_postchecks(owner.lease_id)
        data = identity.decode_json(owner.engine_descriptor_bytes)
        context, descriptor = data["context_path"], owner.engine_descriptor_path
        target = "context:" + owner.cell_sha256
        previous = _effect(record, "context-delete", target)
        if previous is not None:
            _absent((context, descriptor))
            return StorageReceipt(owner.lease_id, "context-delete", previous[1]["evidence_sha256"])
        require((type(owner) is cell_contract.PartialPreparationOwner and "engine-prepare" not in owner.creators
                 or _effect(record, "engine-release", "engine:" + owner.lease_id) is not None)
                and (type(owner) is cell_contract.PartialPreparationOwner and "certificate-create" not in owner.creators
                 or _effect(record, "certificate-revoke", owner.creator_targets["certificate-create"]) is not None),
                "cleanup-storage-parents-live")
        raw, binding_proof = signed_context._sealed(context + "/binding.json", 32768)
        binding = identity.decode_json(raw)
        if type(owner) is cell_contract.PartialPreparationOwner:
            files = _partial_context_files(owner, store, config, record, context, binding, binding_proof)
        else:
            receipt = preparation.PreparationReceipt(owner.lease_id, owner.cell_sha256, owner.engine_policy_sha256,
                                                     binding_proof.sha256, owner.expires_at)
            engine_executor._authenticate(config, owner.registry, owner.selector, store, owner.lease_id, receipt)
            files = signed_context._files(context, binding, binding["admission"])
            unsigned = {key: value for key, value in binding.items() if key != "admission"}
            files["binding.json"] = hashlib.sha256(ledger.canonical(unsigned)).hexdigest()
        cert_raw, _ = signed_context._sealed(context + "/client.crt")
        fingerprint = hashlib.sha256(x509.load_pem_x509_certificate(cert_raw).public_bytes(
            serialization.Encoding.DER)).hexdigest()
        creator = record["effects"][owner.creators["context-create"]["id"]]
        require((type(owner) is cell_contract.PartialPreparationOwner and "certificate-create" not in owner.creators
                 or "certificate:" + fingerprint == owner.creator_targets["certificate-create"])
                and creator["evidence_sha256"] == ledger.digest({"prepared": owner.prepared_sha256,
                    "files": files, "descriptor": owner.engine_descriptor_sha256, "certificate": fingerprint}),
                "cleanup-storage-original-context")
        proof, descriptor_raw, _ = installation._file(descriptor, engine.MAX_DESCRIPTOR, private=True, keep=True)
        require(proof.sha256 == owner.engine_descriptor_sha256
                and descriptor_raw == owner.engine_descriptor_bytes, "cleanup-storage-original-descriptor")
        parent = engine._directory(str(PurePosixPath(context).parent), private=True)
        opened.append(parent)
        fd = engine._directory(context, private=True)
        opened.append(fd)
        descriptor_parent = engine._directory(str(PurePosixPath(descriptor).parent), private=True)
        opened.append(descriptor_parent)
        maximum, seconds = _cleanup_limits(config)
        end = started + seconds
        _deadline(end)
        inventory = _inventory_tree(fd, end, min(maximum, 16))
        require({"/".join(row[0]) for row in inventory[0]} == {
            "binding.json", "config.yml", "client.crt", "client.key", "servercerts", "servercerts/quality.crt"},
            "cleanup-storage-context-inventory")
        _fresh(owner, store, config)
        if type(owner) is cell_contract.PartialPreparationOwner:
            descriptor_fd = os.open(descriptor, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            opened.append(descriptor_fd)
            descriptor_info = os.fstat(descriptor_fd)
            require((descriptor_info.st_dev, descriptor_info.st_ino) == (proof.device, proof.inode),
                    "cleanup-storage-descriptor-replaced")
            descriptor_mount = storage_quota._mount_id(descriptor_fd)
            os.close(opened.pop())
            _partial_no_consumers(owner, opened, end,
                [(context, fd, inventory), (descriptor, descriptor_parent,
                  ((), {(): _identity(descriptor_info)}, descriptor_mount))])
            _deadline(end)
        descriptor_fd = os.open(descriptor, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            descriptor_inventory = ((), {(): _identity(os.fstat(descriptor_fd))}, storage_quota._mount_id(descriptor_fd))
            context_observation = _postcheck_observation(owner,
                [(context, fd, inventory), (descriptor, descriptor_fd, descriptor_inventory)],
                _evidence_quota_directory(owner, data, private_archive), end)
        finally:
            os.close(descriptor_fd)
        publication_attempted = True
        effect, guard = store.begin_cleanup_with_postcheck(owner.lease_id, 'context-delete', target, end, observation=context_observation)
        _remove_tree(fd, inventory, end)
        require(_identity(os.stat(PurePosixPath(context).name, dir_fd=parent, follow_symlinks=False))
                == _identity(os.fstat(fd)), "cleanup-storage-context-replaced")
        os.rmdir(PurePosixPath(context).name, dir_fd=parent)
        os.fsync(parent)
        observed = os.stat(PurePosixPath(descriptor).name, dir_fd=descriptor_parent, follow_symlinks=False)
        require((observed.st_dev, observed.st_ino) == (proof.device, proof.inode), "cleanup-storage-descriptor-replaced")
        os.unlink(PurePosixPath(descriptor).name, dir_fd=descriptor_parent)
        os.fsync(descriptor_parent)
        _absent((context, descriptor))
        evidence = ledger.digest({"lease_id": owner.lease_id, "operation": "context-delete",
                                  "creator_sha256": owner.creator_digests["context-create"]})
        store.record(owner.lease_id, effect, "verified", evidence_sha256=evidence)
        for fd in reversed(opened):
            os.close(fd)
        opened.clear()
        store.complete_cleanup_postcheck(guard)
        return StorageReceipt(owner.lease_id, "context-delete", evidence)
    except BaseException:
        if effect is None and publication_attempted:
            try:
                effect = _published_cleanup_after_failure(store, owner.lease_id, 'context-delete', target)
            except BaseException:
                raise CleanupStorageUnknown('cleanup-storage-publication-unknown') from None
        if effect is not None:
            _mark_unknown(store, owner, effect, "context-delete")
            raise CleanupStorageUnknown("cleanup-storage-unknown") from None
        raise Denied("cleanup-storage-denied") from None
    finally:
        for fd in reversed(opened):
            os.close(fd)
