"""Schema-49 must retain the current host gate while re-reading C47 history."""

from contextlib import nullcontext
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock


UNIT = Path(__file__).resolve().parent
FILES = UNIT.parents[1] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))

from incus_lease_issuer import (cleanup_storage, engine_executor, host_api_fence, incus_admin,
                                incus_mutation, ledger, network_fence, operating_cells, run_factory)
from incus_lease_issuer.identity import Denied


def _bound_successor(source_identity, lease_id, host_ifindex, record=None):
    retained = run_factory._RetainedHostGate(
        canonical_record=ledger.canonical({} if record is None else record),
        source_identity=source_identity,
        lease_id=lease_id,
        host_ifindex=host_ifindex,
    )
    successor = {
        "source_sha": "1" * 40,
        "run_id": source_identity[0] + 1,
        "reusable_sha": "2" * 40,
    }
    return run_factory._BoundSuccessor(ledger.canonical(successor), retained)


class Schema49HostGateRoutingTests(unittest.TestCase):
    def test_schema49_threads_current_gate_into_c48_revalidation(self):
        raw_successor = {
            "source_sha": "1" * 40,
            "run_id": operating_cells.FORTY_NINTH_RUN + 1,
            "reusable_sha": "2" * 40,
        }
        descriptor = {"schema": 49, "successor": raw_successor}
        receipt = {"catalogues": {}, "previous_qualification": {"schema": 46}}
        failed = {"failed": "c49"}
        current = _bound_successor(
            (operating_cells.FORTY_NINTH_RUN, operating_cells.FORTY_NINTH_MAIN,
             operating_cells.FORTY_NINTH_SUCCESSOR_REUSABLE),
            operating_cells.FORTY_NINTH_LEASE, 49)
        bootstrap = SimpleNamespace(value={"ledger_path": "/active/ledger"})

        class PastC48(Exception):
            pass

        with (
            mock.patch.object(run_factory, "_failed_delivery_receipt",
                              return_value=(failed, object(), object())),
            mock.patch.object(run_factory, "_revalidate_forty_ninth_failed_delivery",
                              return_value=current),
            mock.patch.object(run_factory, "_forty_ninth_retired_catalogues", return_value={}),
            mock.patch.object(run_factory, "_revalidate_forty_eighth_prelease",
                              side_effect=PastC48) as c48,
            self.assertRaises(PastC48),
        ):
            run_factory._continuation_origin_observations(
                bootstrap, (descriptor, receipt, {}, None))

        c48.assert_called_once_with(
            receipt, "/active/ledger", raw_successor, current_successor=current)

    def test_c48_threads_current_gate_into_c47_revalidation(self):
        failed = {"failed": "c47"}
        previous = {"schema": 46}
        receipt = {
            "previous_bootstrap": {"path": "/c47/bootstrap", "sha256": "a" * 64,
                                   "device": 41, "inode": 42},
            "previous_failed_delivery": failed,
            "previous_qualification": previous,
        }
        descriptor = {"schema": 47}
        original = SimpleNamespace(
            path="/c47/bootstrap", sha256="a" * 64, file_stamp=(41, 42),
            value={"operating_continuation": descriptor})
        raw_successor = {"source_sha": "1" * 40, "run_id": 500, "reusable_sha": "2" * 40}
        current = _bound_successor(
            (operating_cells.FORTY_NINTH_RUN, operating_cells.FORTY_NINTH_MAIN,
             operating_cells.FORTY_NINTH_SUCCESSOR_REUSABLE),
            operating_cells.FORTY_NINTH_LEASE, 49)

        with (
            mock.patch.object(run_factory, "load_bootstrap", return_value=original),
            mock.patch.object(run_factory, "_continuation_receipt",
                              return_value=(descriptor, previous, {}, None)),
            mock.patch.object(run_factory, "_failed_delivery_receipt",
                              return_value=(failed, object(), object())),
            mock.patch.object(run_factory, "_revalidate_forty_seventh_failed_delivery",
                              return_value=current) as c47,
            mock.patch.object(run_factory, "_revalidate_sealed_intake_only_prelease"),
        ):
            self.assertIs(run_factory._revalidate_forty_eighth_prelease(
                receipt, "/active/ledger", raw_successor,
                current_successor=current), current)

        c47.assert_called_once_with(
            failed, previous, "/active/ledger", raw_successor,
            current_successor=current)

    def test_c47_absence_uses_historical_ifindex_and_current_live_gate(self):
        c47 = _bound_successor(
            (operating_cells.FORTY_SEVENTH_RUN, operating_cells.FORTY_SEVENTH_MAIN,
             operating_cells.FORTY_SEVENTH_SUCCESSOR_REUSABLE),
            operating_cells.FORTY_SEVENTH_LEASE, 47)
        c49 = _bound_successor(
            (operating_cells.FORTY_NINTH_RUN, operating_cells.FORTY_NINTH_MAIN,
             operating_cells.FORTY_NINTH_SUCCESSOR_REUSABLE),
            operating_cells.FORTY_NINTH_LEASE, 49)
        owner = SimpleNamespace(
            incus={"project": "project", "network": "network", "pool": "pool",
                   "instance": "instance"},
            creator_targets={"certificate-create": "certificate:cert"},
            engine_descriptor_bytes=ledger.canonical({
                "engine": {"storage_root": "/storage", "runroot": "/runroot"},
                "output_path": "/output", "context_path": "/context",
            }),
        )
        admin = mock.Mock()
        admin.pool_volumes.return_value = []
        cleanup = mock.Mock()
        cleanup.readback.side_effect = lambda kind: {"state": "absent_observed", "kind": kind}
        cleanup.certificates_absent.return_value = True
        config = SimpleNamespace(
            incus_socket_path="/run/incus.socket", network_fence_policy_path="/network-policy",
            network_fence_policy_sha256="a" * 64)

        with (
            mock.patch.object(run_factory.cell_contract, "owned_cell_for_cleanup", return_value=owner),
            mock.patch.object(incus_admin, "RootIncusAdmin", return_value=admin),
            mock.patch.object(incus_mutation, "RootIncusCleanup", return_value=cleanup),
            mock.patch.object(network_fence, "_bound_policy", return_value=object()),
            mock.patch.object(network_fence, "_removed_observed",
                              return_value={"host_ifindex": 47}),
            mock.patch.object(cleanup_storage, "_absent"),
            mock.patch.object(engine_executor, "_slice_inactive"),
            mock.patch.object(run_factory, "_twelfth_host_fence") as fence,
        ):
            run_factory._revalidate_forty_seventh_absence(
                config, object(), object(), object(), {}, "/active/ledger", c47,
                current_successor=c49)

        self.assertEqual(fence.call_count, 2)
        for call in fence.call_args_list:
            self.assertEqual(call.args, (config, 47, "/active/ledger", c49))
            self.assertEqual(call.kwargs, {"original_lease": operating_cells.FORTY_SEVENTH_LEASE})


class Schema49HostGateDeadlineTests(unittest.TestCase):
    @staticmethod
    def _record(baseline, deadline, host_ifindex):
        lease = operating_cells.FORTY_NINTH_LEASE
        identity = (operating_cells.FORTY_NINTH_RUN, operating_cells.FORTY_NINTH_MAIN,
                    operating_cells.FORTY_NINTH_SUCCESSOR_REUSABLE)
        source = {
            "audience": "urn:unit:c49",
            "token_id_sha256": "a" * 64,
            "valid_until": deadline,
        }
        target = "fence:" + lease
        return {
            "state": "closed",
            "identity": {"run_id": identity[0], "caller_sha": identity[1],
                         "reusable_sha": identity[2]},
            "authorizations": [source],
            "effects": {
                "create": {"operation": "fence-create", "state": "verified",
                           "target": target, "at": 10, "host_api": baseline,
                           "fence": {"host_ifindex": host_ifindex}},
                "grant": {"operation": "fence-renew", "state": "verified",
                          "target": target + ":" + source["token_id_sha256"], "at": 11,
                          "host_api_authorization": {
                              "baseline_sha256": baseline["baseline_sha256"],
                              "host_ifindex": host_ifindex, "peer_ipv4": "10.250.23.2",
                              "issued_boot_ns": 1_000_000_000,
                              "authorization_sha256": ledger.digest(source),
                              "allow_expires_at": deadline}},
                "withdraw": {"operation": "fence-disable", "state": "verified",
                             "target": target, "at": 12,
                             "host_api_withdrawal": {
                                 "baseline_sha256": baseline["baseline_sha256"]}},
                "remove": {"operation": "fence-remove", "state": "verified",
                           "target": target, "at": 13},
            },
        }

    def test_empty_bank_accepts_c49_deadline_not_distinct_c47_deadline(self):
        baseline = {"baseline_sha256": "b" * 64, "policy_sha256": "c" * 64,
                    "nft_table_handle": 111}
        c47_deadline = 1_800_000_000
        c49_deadline = 1_900_000_000
        record = self._record(baseline, c49_deadline, 49)
        identity = (operating_cells.FORTY_NINTH_RUN, operating_cells.FORTY_NINTH_MAIN,
                    operating_cells.FORTY_NINTH_SUCCESSOR_REUSABLE)
        current = _bound_successor(
            identity, operating_cells.FORTY_NINTH_LEASE, 49, record=record)
        policy = SimpleNamespace(sha256=baseline["policy_sha256"])
        config = SimpleNamespace(host_api_fence_policy_path="/host-policy",
                                 host_api_fence_policy_sha256=policy.sha256)
        store = mock.Mock()
        store.lease_ids.return_value = ()
        store.host_api_claimants.return_value = ()

        def verify(deadline):
            with (
                mock.patch.object(host_api_fence, "_bound", return_value=policy),
                mock.patch.object(host_api_fence, "_host", return_value=nullcontext()),
                mock.patch.object(host_api_fence, "_baseline", return_value=baseline),
                mock.patch.object(host_api_fence, "_readback",
                                  return_value=(baseline["nft_table_handle"], 99, 0, deadline)),
                mock.patch.object(ledger, "Ledger", return_value=nullcontext(store)),
            ):
                return run_factory._twelfth_host_fence(
                    config, 47, "/active/ledger", current,
                    original_lease=operating_cells.FORTY_SEVENTH_LEASE)

        self.assertIsNone(verify(c49_deadline))
        with self.assertRaisesRegex(Denied, "continuation-twelfth-host-fence-withdrawn"):
            verify(c47_deadline)


if __name__ == "__main__":
    unittest.main()
