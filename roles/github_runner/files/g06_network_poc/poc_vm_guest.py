"""Fixed commands for the private G06 network acceptance VM and its test peer."""

import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Thread


GUEST_MAC = "02:06:00:00:00:01"
PEER_MAC = "02:06:00:00:00:02"
GUEST4 = "10.77.6.2/24"
GUEST6 = "fd77:6::2/64"
ENDPOINTS = {"allow4": ("10.77.6.10", 18080), "deny4": ("10.77.6.11", 18080),
             "allow6": ("fd77:6::10", 18080), "deny6": ("fd77:6::11", 18080)}


def ip(*args):
    executable = shutil.which("ip", path="/usr/sbin:/usr/bin")
    if not executable:
        raise RuntimeError("The sealed guest image has no iproute2")
    return subprocess.check_output((executable, *args), timeout=5)


def address(nic, value):
    family = ipaddress.ip_interface(value).version
    extras = ("nodad",) if family == 6 else ()
    ip(f"-{family}", "address", "replace", value, "dev", nic, *extras)


def neighbour(nic, value, mac):
    family = ipaddress.ip_address(value).version
    ip(f"-{family}", "neigh", "replace", value, "lladdr", mac, "dev", nic, "nud", "permanent")


def guest_configure():
    links = json.loads(ip("-j", "link", "show"))
    nonlo = [row for row in links if row["ifname"] != "lo"]
    if len(nonlo) != 1 or nonlo[0].get("address") != GUEST_MAC:
        raise RuntimeError("The test VM does not have exactly the expected NIC")
    nic = nonlo[0]["ifname"]
    for setting in ("accept_ra", "autoconf"):
        (Path("/proc/sys/net/ipv6/conf") / nic / setting).write_text("0\n")
    ip("link", "set", nic, "up")
    for cidr in (GUEST4, GUEST6):
        address(nic, cidr)
    for host, _ in ENDPOINTS.values():
        neighbour(nic, host, PEER_MAC)
    if any(json.loads(ip("-j", f"-{family}", "route", "show", "default")) for family in (4, 6)):
        raise RuntimeError("The test VM unexpectedly has a default route")
    return {"nic": nic, "mac": GUEST_MAC, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}


def connect(name):
    try:
        conn = socket.create_connection(ENDPOINTS[name], timeout=1.5)
    except TimeoutError:
        return name, {"connected": False, "error": "timeout"}
    with conn, conn.makefile("rb") as response:
        reply = response.readline(128).decode("ascii").strip()
    return name, {"connected": True, "reply": reply}


def measure(names):
    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(pool.map(connect, names))


def serve(label, endpoint):
    while True:
        conn, peer = endpoint.accept()
        with conn:
            line = (json.dumps({"target": label, "source": peer[0]}) + "\n").encode("ascii")
            os.write(sys.stdout.fileno(), line)
            conn.sendall(label.encode("ascii") + b"\n")


def listen():
    for label, (host, port) in ENDPOINTS.items():
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        endpoint = socket.socket(family, socket.SOCK_STREAM)
        if family == socket.AF_INET6:
            endpoint.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        endpoint.bind((host, port))
        endpoint.listen()
        Thread(target=serve, args=(label, endpoint), daemon=True).start()
    if any(row.get("reply") != label for label, row in measure(ENDPOINTS).items()):
        raise RuntimeError("A controlled test target is unavailable")
    print("ready", flush=True)
    Event().wait()


if __name__ == "__main__":
    if sys.argv[1:] == ["listen"]:
        listen()
    elif sys.argv[1:] == ["configure"]:
        print(json.dumps(guest_configure(), sort_keys=True))
    elif sys.argv[1:] == ["all"]:
        print(json.dumps(measure(ENDPOINTS), sort_keys=True))
    elif sys.argv[1:] == ["allowed"]:
        print(json.dumps(measure(("allow4", "allow6")), sort_keys=True))
    else:
        raise SystemExit("unsupported G06 network probe phase")
