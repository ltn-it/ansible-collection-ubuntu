"""Perform only the fixed network probe on an admitted, isolated Incus VM.

This worker is a library. The protected carrier validates current native job
identity, holds Runner01 exclusivity and persists intent before calling run().
It also runs independent_readback() after the worker exits. The worker does
not read runner-controlled paths, arguments, credentials, or network targets.
"""

from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import time

import poc_bridge_policy as policy
import poc_vm_guest as guest


IMAGE = "38a97063887ebedb3596275e498ee5da4bb0508c28f14d247118d6205fc8cc9c"
POOL = "g06-7565c02215a4"
VM = "network-poc"
PATH = "/usr/sbin:/usr/bin"
ENVIRONMENT = {"PATH": PATH, "LC_ALL": "C", "TZ": "UTC"}
PEER_IF = "poc-peer"
INCUS_SOCKET = "/var/lib/incus/unix.socket"


def command(*args, deadline=12, data=None):
    # Deliver EOF to tools that read stdin, keeping the broker's socket private.
    result = subprocess.run(args, timeout=deadline, input=b"" if data is None else data,
                            capture_output=True, env=ENVIRONMENT)
    if result.returncode:
        # Child output is retained only by private custody, never returned as workflow logs.
        detail = result.stderr.decode(errors="replace").partition("\n")[0][:160]
        raise RuntimeError(f"{args[0]} returned {result.returncode} during {args[1]} {detail}")
    return result.stdout


def incus(*args, deadline=12):
    return command("/usr/bin/incus", "--force-local", *args, deadline=deadline)


def ip(*args):
    return command("/usr/bin/ip", *args)


def nft(data):
    command("/usr/sbin/nft", "-f", "-", data=data.encode("ascii"))


def table_name(lease):
    return policy._table(lease)


def project_name(lease):
    table_name(lease)
    return "g06-netpoc-" + lease


def json_query(path):
    return json.loads(incus("query", path))


def vm_query(project, suffix=""):
    return json_query(f"/1.0/instances/{VM}{suffix}?project={project}")


def ipv6_setting(nic, setting, value):
    (Path("/proc/sys/net/ipv6/conf") / nic / setting).write_text(value + "\n")


def project_names():
    return {entry["name"] for entry in json.loads(incus("project", "list", "--format=json"))}


def networks():
    return json.loads(incus("network", "list", "--project", "default", "--format=json"))


def incus_operations(project):
    from incus_lease_issuer.incus_admin import AdminTarget, RootIncusAdmin

    return RootIncusAdmin(AdminTarget(INCUS_SOCKET, project, policy.BRIDGE, "default", POOL, instance=VM)).operations()


def require_incus_quiet(project):
    deadline = time.monotonic() + 15
    idle_observations = 0
    while time.monotonic() < deadline:
        observations = incus_operations("default"), incus_operations(project)
        idle = all(not any(groups.values()) for groups in observations)
        idle_observations = idle_observations + 1 if idle else 0
        if idle_observations == 2 and time.monotonic() < deadline:
            return
        time.sleep(0.25)
    raise RuntimeError("Incus still has an unresolved POC operation")


def bridge_members():
    links = json.loads(ip("-j", "link", "show", "master", policy.BRIDGE))
    return {link["ifname"] for link in links}


def links_present():
    return {name for name in (policy.BRIDGE, policy.GUEST_PORT, policy.TARGET_PORT)
            if (Path("/sys/class/net") / name).exists()}


def firewall_present(lease):
    rows = json.loads(command("/usr/sbin/nft", "-j", "list", "tables"))["nftables"]
    tables = [row["table"] for row in rows if "table" in row]
    return any(row.get("family") == "bridge" and row.get("name") == table_name(lease) for row in tables)


def assert_binding():
    gates = {"allow4": (str(policy.ALLOW4), policy.TCP_PORT), "deny4": (str(policy.DENY4), policy.TCP_PORT),
             "allow6": (str(policy.ALLOW6), policy.TCP_PORT), "deny6": (str(policy.DENY6), policy.TCP_PORT)}
    if guest.ENDPOINTS != gates or (guest.GUEST4, guest.GUEST6) != (str(policy.GUEST4), str(policy.GUEST6)):
        raise RuntimeError("Network POC guest address contract changed")
    if (guest.GUEST_MAC, guest.PEER_MAC) != (policy.GUEST_MAC, policy.TARGET_MAC):
        raise RuntimeError("Network POC guest MAC contract changed")


def assert_exclusive(lease):
    if os.geteuid() != 0 or not Path("/dev/kvm").is_char_device():
        raise RuntimeError("A Root-controlled KVM host is required")
    assert_binding()
    if (links_present() or firewall_present(lease) or project_name(lease) in project_names()
            or any(row.get("name") == policy.BRIDGE for row in networks())):
        raise RuntimeError("A POC resource is already present")
    image = json_query(f"/1.0/images/{IMAGE}?project=default")
    if (image.get("fingerprint"), image.get("type"), image.get("architecture")) != (IMAGE, "virtual-machine", "x86_64"):
        raise RuntimeError("The sealed Ubuntu VM image is unavailable")
    pool = json_query(f"/1.0/storage-pools/{POOL}")
    if (pool.get("name"), pool.get("driver"), pool.get("status")) != (POOL, "dir", "Created"):
        raise RuntimeError("The sealed G06 storage pool is unavailable")


def private_bridge(lease):
    incus("network", "create", policy.BRIDGE, "--project", "default", "--type", "bridge",
          "ipv4.address=none", "ipv6.address=none", "dns.mode=none", f"user.g06-poc-lease={lease}")
    ipv6_setting(policy.BRIDGE, "accept_ra", "0")
    ipv6_setting(policy.BRIDGE, "disable_ipv6", "1")
    if bridge_members() or any(row.get("addr_info") for row in json.loads(ip("-j", "addr", "show", policy.BRIDGE))):
        raise RuntimeError("The POC bridge must have no uplink, ports or host address before setup")


def create_vm(project, lease):
    incus("project", "create", project, "--config", "restricted=true", "--config", "features.networks=false",
          "--config", "features.images=false", "--config", "restricted.devices.nic=managed",
          "--config", f"restricted.networks.access={policy.BRIDGE}", "--config", "restricted.devices.disk=managed",
          "--config", f"restricted.storage-pools.access={POOL}", "--config", "limits.instances=1",
          "--config", "limits.virtual-machines=1", "--config", "limits.containers=0",
          "--config", "limits.cpu=2", "--config", "limits.memory=2GiB", "--config", "limits.disk=12GiB",
          "--config", f"user.g06-poc-lease={lease}")
    incus("init", IMAGE, VM, "--project", project, "--vm", "--no-profiles", "--storage", POOL,
          "--device", "root,size=10GiB", "--config", "limits.cpu=2", "--config", "limits.memory=2GiB",
          "--config", "boot.autostart=false", "--config", f"user.g06-poc-lease={lease}", deadline=75)
    incus("config", "device", "add", VM, "probe", "nic", f"network={policy.BRIDGE}", "name=eth0",
          f"host_name={policy.GUEST_PORT}", f"hwaddr={policy.GUEST_MAC}", "--project", project)
    vm = vm_query(project)
    if vm.get("type") != "virtual-machine" or vm["config"].get("user.g06-poc-lease") != lease:
        raise RuntimeError("Incus VM identity drifted")
    config = vm["expanded_devices"]
    if (set(config) != {"root", "probe"} or config["root"].get("pool") != POOL
            or config["probe"].get("network") != policy.BRIDGE or config["probe"].get("host_name") != policy.GUEST_PORT):
        raise RuntimeError("Incus VM devices drifted")


def bounded_peer(pid, *args):
    return command("/usr/bin/nsenter", f"--net=/proc/{pid}/ns/net", "--", *args)


def peer_line(process):
    with selectors.DefaultSelector() as ready:
        ready.register(process.stdout, selectors.EVENT_READ)
        if not ready.select(7):
            raise RuntimeError("The controlled peer did not return its observation")
    line = process.stdout.readline(1024)
    if not line.endswith(b"\n"):
        raise RuntimeError("The controlled peer returned an incomplete observation")
    return line


@contextmanager
def target_namespace(source):
    keeper = subprocess.Popen(("/usr/bin/unshare", "--net", "--", "/usr/bin/sleep", "240"), env=ENVIRONMENT)
    peer = None
    try:
        first = Path("/proc/self/ns/net").stat().st_ino
        end = time.monotonic() + 4
        while Path(f"/proc/{keeper.pid}/ns/net").stat().st_ino == first:
            if time.monotonic() >= end:
                raise RuntimeError("The controlled target namespace did not start")
            time.sleep(0.02)
        ip("link", "add", policy.TARGET_PORT, "type", "veth", "peer", "name", PEER_IF, "netns", str(keeper.pid))
        ip("link", "set", policy.TARGET_PORT, "master", policy.BRIDGE)
        ip("link", "set", policy.TARGET_PORT, "up")
        bounded_peer(keeper.pid, "/usr/bin/ip", "link", "set", PEER_IF, "address", policy.TARGET_MAC, "up")
        bounded_peer(keeper.pid, "/usr/bin/ip", "link", "set", "lo", "up")
        for endpoint, _ in guest.ENDPOINTS.values():
            address = ipaddress.ip_address(endpoint)
            prefix = 24 if address.version == 4 else 64
            options = ("nodad",) if address.version == 6 else ()
            bounded_peer(keeper.pid, "/usr/bin/ip", f"-{address.version}", "addr", "add",
                         f"{address}/{prefix}", "dev", PEER_IF, *options)
        for address in (policy.GUEST4.ip, policy.GUEST6.ip):
            bounded_peer(keeper.pid, "/usr/bin/ip", f"-{address.version}", "neigh", "replace", str(address),
                         "lladdr", policy.GUEST_MAC, "dev", PEER_IF, "nud", "permanent")
        peer = subprocess.Popen(("/usr/bin/nsenter", f"--net=/proc/{keeper.pid}/ns/net", "--", "/usr/bin/setpriv",
                                 "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
                                 "/usr/bin/python3", "-I", "-B", "-u", "-c", source, "listen"),
                                stdout=subprocess.PIPE, bufsize=0, env=ENVIRONMENT)
        controls = [json.loads(peer_line(peer)) for _ in guest.ENDPOINTS]
        if (peer_line(peer) != b"ready\n" or {row["target"] for row in controls} != set(guest.ENDPOINTS)
                or any(row["source"] != guest.ENDPOINTS[row["target"]][0] and row["source"] not in
                       {target[0] for target in guest.ENDPOINTS.values()} for row in controls)):
            raise RuntimeError("Invalid controlled endpoint readiness")
        yield peer, controls
    finally:
        if peer is not None:
            peer.terminate()
            peer.wait(timeout=6)
        keeper.terminate()
        keeper.wait(timeout=6)


def guest_command(project, source, phase):
    return json.loads(incus("exec", VM, "--project", project, "--mode", "non-interactive",
                            "--", "/usr/bin/python3", "-I", "-B", "-c", source, phase, deadline=8))


def packet_counters(lease):
    rows = json.loads(command("/usr/sbin/nft", "-j", "list", "table", "bridge", table_name(lease)))["nftables"]
    return {entry["counter"]["name"]: entry["counter"]["packets"] for entry in rows if "counter" in entry}


def resource_scope(lease, guest_sha256):
    return {"lease": lease, "image": IMAGE, "project": project_name(lease), "pool": POOL, "vm": VM,
            "bridge": policy.BRIDGE, "guest_sha256": guest_sha256}


def run(lease, valid_until, source, intent, record):
    """Use a Root-supplied one-use intent and stop explicitly on any ambiguous effect."""
    project = project_name(lease)
    assert_exclusive(lease)
    now = int(time.time())
    if type(valid_until) is not int or valid_until - now < 150:
        raise RuntimeError("The original native authorization lacks the required probe budget")
    if not isinstance(source, str) or not source or len(source.encode()) > 32768:
        raise RuntimeError("The sealed guest probe source is unavailable")
    intent(resource_scope(lease, hashlib.sha256(source.encode()).hexdigest()) | {"valid_until": valid_until})
    # The first installed ruleset is deny-only and covers even the initial VM NIC attachment.
    nft(policy.rules(lease, expires_at=now + 5, now=now, admitted=False))
    private_bridge(lease)
    record("bridge-created")
    create_vm(project, lease)
    record("vm-prepared")
    with target_namespace(source) as (peer, controls):
        if bridge_members() != {policy.TARGET_PORT}:
            raise RuntimeError("Unexpected port in the isolated bridge before VM start")
        incus("start", VM, "--project", project, deadline=35)
        state = vm_query(project, "/state")
        config = vm_query(project)["config"]
        vm_uuid = config.get("volatile.uuid")
        if (state.get("status") != "Running" or state.get("status_code") != 103
                or not re.fullmatch(r"[a-f0-9-]{36}", vm_uuid or "")
                or type(state.get("pid")) is not int or state["pid"] <= 0
                or bridge_members() != {policy.GUEST_PORT, policy.TARGET_PORT}):
            raise RuntimeError("Could not bind the running Incus VM to the isolated bridge")
        record("vm-running", {"uuid": vm_uuid, "pid": state["pid"]})
        until = min(time.monotonic() + 25, time.monotonic() + valid_until - time.time() - 50)
        while True:
            try:
                guest_identity = guest_command(project, source, "configure")
                break
            except RuntimeError:
                if time.monotonic() >= until:
                    raise
                time.sleep(0.5)
        now = int(time.time())
        cutoff = min(valid_until - 31, now + 45)
        if cutoff < now + 15:
            raise RuntimeError("The original native authorization is too close to expiry")
        nft(f"delete table bridge {table_name(lease)}\n" + policy.rules(lease, now=now, expires_at=cutoff))
        try:
            observed = guest_command(project, source, "all")
            require_results(observed, allow=True)
            live = packet_counters(lease)
            if any(live.get(name, 0) <= 0 for name in ("allow_v4", "allow_v6", "deny_v4", "deny_v6")):
                raise RuntimeError("Missing native IPv4/IPv6 packet evidence")
            target_observed = [json.loads(peer_line(peer)) for _ in range(2)]
            expected = {("allow4", str(policy.GUEST4.ip)), ("allow6", str(policy.GUEST6.ip))}
            if {(event["target"], event["source"]) for event in target_observed} != expected:
                raise RuntimeError("The target connections do not match the authorized VM addresses")
        finally:
            nft(policy.withdraw(lease))
        withdrawn = guest_command(project, source, "allowed")
        require_results(withdrawn, allow=False)
        final = packet_counters(lease)
    return {"lease": lease, "vm": {"uuid": vm_uuid, "pid": state["pid"], "state": "Running", **guest_identity},
            "results": observed, "withdrawn": withdrawn, "packet_counters": live, "final_packet_counters": final,
            "target_controls": controls, "target_vm_connections": target_observed}


def require_results(observed, *, allow):
    names = set(guest.ENDPOINTS) if allow else {"allow4", "allow6"}
    if type(observed) is not dict or set(observed) != names:
        raise RuntimeError("Unexpected test result inventory")
    for name in names:
        expected = {"connected": True, "reply": name} if allow and name.startswith("allow") else {
            "connected": False, "error": "timeout"}
        if observed[name] != expected:
            raise RuntimeError(f"Unexpected result for {name}")


def reconcile(lease, record):
    """Revoke and remove only resources from the already claimed POC operation."""
    project = project_name(lease)
    if firewall_present(lease):
        nft(policy.withdraw(lease))
    require_incus_quiet(project)
    if project in project_names():
        owner = json_query(f"/1.0/projects/{project}")
        if owner["config"].get("user.g06-poc-lease") != lease:
            raise RuntimeError("The POC project no longer belongs to this lease")
        instances = json.loads(incus("list", "--project", project, "--format=json"))
        if instances:
            if (len(instances) != 1 or instances[0].get("name") != VM or instances[0].get("type") != "virtual-machine"
                    or vm_query(project)["config"].get("user.g06-poc-lease") != lease):
                raise RuntimeError("The POC project has an unexpected instance inventory")
            if vm_query(project, "/state").get("status") != "Stopped":
                incus("stop", VM, "--project", project, "--force", deadline=25)
            if vm_query(project, "/state").get("status") != "Stopped":
                raise RuntimeError("The POC VM did not stop")
            incus("delete", VM, "--project", project, deadline=25)
        incus("project", "delete", project)
        record("project-removed")
    if any(row.get("name") == policy.BRIDGE for row in networks()):
        bridge = json_query(f"/1.0/networks/{policy.BRIDGE}?project=default")
        has_members = policy.BRIDGE in links_present() and bridge_members()
        if bridge["config"].get("user.g06-poc-lease") != lease or has_members or bridge.get("used_by"):
            raise RuntimeError("The POC bridge owner or member inventory is ambiguous")
        incus("network", "delete", policy.BRIDGE, "--project", "default")
        record("bridge-removed")
    if firewall_present(lease):
        nft(f"delete table bridge {table_name(lease)}\n")
    return independent_readback(lease)


def independent_readback(lease):
    """Observe direct Linux/Incus inventory after the protected executor returns."""
    project = project_name(lease)
    require_incus_quiet(project)
    clean = {"lease": lease, "links_absent": not links_present(), "firewall_absent": not firewall_present(lease),
             "project_absent": project not in project_names(),
             "incus_network_absent": not any(row.get("name") == policy.BRIDGE for row in networks())}
    if not all(value is True for key, value in clean.items() if key != "lease"):
        raise RuntimeError("The POC resources require protected reconciliation")
    return clean
