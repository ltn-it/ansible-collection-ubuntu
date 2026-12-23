#!/usr/bin/python3 -I
"""Request a single authenticated network POC from the installed Root broker."""

import importlib.machinery
import importlib.util
import json
import os
import re
import socket
import stat
import struct
import sys


SOCKET = "/run/lightning-it/g06-network-poc.sock"
AUDIENCE = "urn:lightning-it:g06:network-poc:"
BASE_CLIENT = "/usr/libexec/lightning-it/incus-runtime-client"
# Passive wait only. The broker still has a 340-second unit lifetime, and the
# authenticated grant keeps the earlier OIDC deadline and its safety margin.
RECEIPT_IDLE_SECONDS = 350


def load_installed_client():
    info = os.stat(BASE_CLIENT, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1:
        raise ValueError("Invalid installed G06 client")
    loader = importlib.machinery.SourceFileLoader("_lit_poc_existing_runtime_client", BASE_CLIENT)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def closed_receipt(client, peer, run_id):
    result = client._authenticated_reply(peer, idle_seconds=RECEIPT_IDLE_SECONDS)
    keys = {"schema", "run_id", "job_id", "runner_id", "result_sha256", "state"}
    if (set(result) != keys or result["schema"] != 1 or result["state"] != "network-poc-closed"
            or result["runner_id"] != 78 or str(result["run_id"]) != run_id
            or type(result["job_id"]) is not int or result["job_id"] <= 0
            or not re.fullmatch("[0-9a-f]{64}", result["result_sha256"] or "")):
        raise ValueError("The exact Root POC closure receipt is missing")
    return result


def run():
    client = load_installed_client()
    auth = client._authentication()
    parent, leaf = client._parent(SOCKET)
    try:
        opened = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISSOCK(opened.st_mode) or opened.st_uid != 0
                or stat.S_IMODE(opened.st_mode) != 0o660):
            raise ValueError("Invalid Root POC socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            peer.settimeout(8)
            peer.connect(SOCKET)
            _, uid, gid = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            observed = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
            if uid != 0 or gid != 0 or (observed.st_dev, observed.st_ino) != (opened.st_dev, opened.st_ino):
                raise ValueError("The Root POC socket changed")
            message = client._authenticated_reply(peer, idle_seconds=60)
            nonce = message.get("nonce")
            if set(message) != {"schema", "nonce"} or message["schema"] != 1 or not re.fullmatch("[0-9a-f]{64}", nonce or ""):
                raise ValueError("Invalid Root POC challenge")
            token = auth._oidc(AUDIENCE + nonce)
            peer.sendall(client._frame({"schema": 1, "nonce": nonce, "token": token,
                                       "api_token": auth._secret(os.environ.get("GITHUB_TOKEN"))}, 32768))
            del token
            result = closed_receipt(client, peer, os.environ.get("GITHUB_RUN_ID"))
        print(json.dumps(result, sort_keys=True))
    finally:
        os.close(parent)


if __name__ == "__main__":
    try:
        run()
    except Exception:
        # Credentials, guest output, and incomplete receipts stay in Root custody.
        print("G06 network POC did not return a closed result", file=sys.stderr)
        raise SystemExit(1) from None
