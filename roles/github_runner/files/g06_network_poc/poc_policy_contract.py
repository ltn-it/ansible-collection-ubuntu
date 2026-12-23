"""Validate the exact G06 native POC policy before installing or using it."""

import json
import re
import sys


DIGEST = re.compile(r"[a-f0-9]{64}\Z")
COMMIT = re.compile(r"[a-f0-9]{40}\Z")
FIELDS = {"schema", "caller_sha", "caller_workflow_sha256", "reusable_sha", "workflow_id", "run_id", "job_id",
          "anchor_sha256", "bootstrap_sha256", "files"}
FILES = {"poc_bridge_policy.py", "poc_vm_guest.py", "poc_vm_job.py"}


def matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def validate(data):
    if type(data) is not dict or set(data) != FIELDS or type(data["schema"]) is not int or data["schema"] != 1:
        raise ValueError("Invalid G06 network POC policy fields")
    if not all(type(data[key]) is int and 0 < data[key] < 2 ** 63 for key in ("workflow_id", "run_id", "job_id")):
        raise ValueError("Invalid G06 network POC workflow or job identity")
    if not all(matches(DIGEST, data[key]) for key in ("anchor_sha256", "bootstrap_sha256", "caller_workflow_sha256")):
        raise ValueError("Invalid G06 network POC policy digest")
    if not all(matches(COMMIT, data[key]) for key in ("caller_sha", "reusable_sha")):
        raise ValueError("Invalid G06 network POC policy revision")
    if type(data["files"]) is not dict or set(data["files"]) != FILES or not all(
            matches(DIGEST, digest) for digest in data["files"].values()):
        raise ValueError("Invalid G06 network POC worker manifest")
    return data


if __name__ == "__main__":
    try:
        payload = sys.stdin.buffer.read(16385)
        if not payload or len(payload) > 16384:
            raise ValueError("Invalid G06 network POC policy length")
        validate(json.loads(payload))
    except (ValueError, UnicodeError):
        print("Invalid G06 network POC policy", file=sys.stderr)
        raise SystemExit(1) from None
