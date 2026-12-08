"""Schema-52 exact C52 unsealed-intake-only successor."""

from copy import deepcopy
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


FILES = Path(__file__).resolve().parents[2] / "roles/github_runner/files"
sys.path.insert(0, str(FILES))

from incus_lease_issuer import ledger, operating_cells, run_factory
from incus_lease_issuer.identity import Denied


SUCCESSOR = "1" * 40
SUCCESSOR_REUSABLE = "4d3747b86d39469aa10dd614014ede3ea1b3d33d"
SUCCESSOR_WORKFLOW = "46d67d3f425229385aba558870062f99095b16fda79cd1e079e870eb9cbbd855"
QUALIFICATION_SHA256 = "d52c14d52bb1ceaf2a78927e88ac65164748b86b7465ebab67eaebbca136879d"
LIVE_PREFIX_NAME = "54f3e3709c1f90d4531137195bfa15b5b9e22c8ea5b802503c026e0c4cdde64c"
LIVE_PREFIX_INTENT = "82fb45ca140a434d3d7ac6b029ff286126f9235d4f8597775ef515c8689fe754"
LIVE_PREFIX_INVENTORY = "d8337fb5f81ce27a3d47458194266e8a5da77aad96109cecb0279d91d22b1929"
LIVE_BANK_STATE = "7538a38e752d0e632412b728c3783511911470b116d785a9199bc723aa4a869d"


def _qualification():
    old = {
        "native_intake_catalogue": {"5" * 64: "6" * 64},
        "native_run_configuration_catalogue": {"7" * 64: "8" * 64},
    }
    previous = {"schema": 51, "catalogues": old}
    prefix = {
        "name": LIVE_PREFIX_NAME,
        "device": 64517,
        "inode": 2131540,
        "intent_sha256": LIVE_PREFIX_INTENT,
        "inventory_sha256": LIVE_PREFIX_INVENTORY,
    }
    native = {"run": {"id": operating_cells.FIFTY_SECOND_RUN}, "jobs": []}
    value = {
        "schema": 52,
        "purpose": operating_cells.FIFTY_SECOND_REASON,
        "native_fifty_second": native,
        "previous_qualification": previous,
        "retirement": {
            "original_bootstrap": {
                "path": "/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/oidc-config-successor-9a0e19a897660879ee68da5991a30d28/bootstrap.json",
                "sha256": operating_cells.FIFTY_SECOND_BOOTSTRAP,
                "device": 64517,
                "inode": 2228989,
            },
            "original_bank": {
                "path": "/var/lib/lightning-it/g06-runtime-root-6848ed621bfd41cbae720bc576c6eeb4/oidc-config-successor-9a0e19a897660879ee68da5991a30d28/ledger",
                "device": 64517,
                "inode": 2228985,
                "state_file_sha256": LIVE_BANK_STATE,
            },
            "intake_prefix": prefix,
            "catalogues": {
                "native_intake_catalogue": old["native_intake_catalogue"]
                                           | {prefix["name"]: prefix["inventory_sha256"]},
                "native_run_configuration_catalogue":
                    old["native_run_configuration_catalogue"].copy(),
            },
        },
    }
    return value, native, previous


def _descriptor():
    return {
        "schema": 52,
        "reason": operating_cells.FIFTY_SECOND_REASON,
        "qualification": {
            "path": "/private/c52-qualification.json",
            "sha256": QUALIFICATION_SHA256,
        },
        "successor": {
            "source_sha": SUCCESSOR,
            "run_id": operating_cells.FIFTY_SECOND_RUN + 1,
            "run_attempt": 1,
            "first_parent": operating_cells.FIFTY_SECOND_MAIN,
            "source_workflow_sha256": SUCCESSOR_WORKFLOW,
            "reusable_sha": SUCCESSOR_REUSABLE,
        },
    }


class Schema52QualificationTests(unittest.TestCase):
    def _validate(self, value, native, previous):
        identities = {"runtime_lease_count": 0}
        with (
            mock.patch.object(operating_cells, "FIFTY_SECOND_QUALIFICATION",
                              ledger.digest(value)),
            mock.patch.object(operating_cells, "FIFTY_SECOND_GRAPH",
                              ledger.digest(native)),
            mock.patch.object(operating_cells, "_validate_fifty_first_qualification",
                              return_value=identities) as prior,
        ):
            result = operating_cells.validate_continuation_qualification(value)
        prior.assert_called_once_with(previous)
        return result

    def test_exact_published_pins(self):
        self.assertEqual(operating_cells.FIFTY_SECOND_MAIN,
                         "b0b5d7e17f649cc20b2347087e6198b5d3b16354")
        self.assertEqual(operating_cells.FIFTY_SECOND_RUN, 47983583241)
        self.assertEqual(operating_cells.FIFTY_SECOND_CHECKS,
                         (147204043794, 147211363415))
        self.assertEqual(operating_cells.FIFTY_SECOND_GRAPH,
                         "2944b23b58acc6946d7459fd6d57a8932f04511abc4768e402d9681b63ba6754")
        self.assertEqual(operating_cells.FIFTY_SECOND_QUALIFICATION,
                         QUALIFICATION_SHA256)
        self.assertEqual(operating_cells.FIFTY_SECOND_SUCCESSOR_REUSABLE,
                         SUCCESSOR_REUSABLE)
        self.assertEqual(operating_cells.FIFTY_SECOND_SUCCESSOR_WORKFLOW,
                         SUCCESSOR_WORKFLOW)

    def test_exact_offline_evidence_binds_empty_bank_and_unsealed_prefix(self):
        evidence = json.loads((Path(__file__).parent / "fixtures"
            / "g06-c52-schema52-qualification-evidence.json").read_bytes())
        self.assertEqual(evidence["state"],
                         "C52_SCHEMA52_QUALIFICATION_OFFLINE_VERIFIED")
        self.assertEqual((evidence["github_writes"], evidence["host_writes"]),
                         (0, 0))
        self.assertEqual((evidence["bank"]["leases"], evidence["bank"]["tokens"]),
                         (0, 0))
        self.assertEqual(evidence["catalogue_counts"],
                         {"configuration": 32, "intake": 41})
        self.assertFalse(evidence["intake_prefix"]["sealed_present"])
        self.assertEqual(evidence["intake_prefix"], {
            "device": 64517,
            "inode": 2131540,
            "intent_sha256": LIVE_PREFIX_INTENT,
            "inventory_sha256": LIVE_PREFIX_INVENTORY,
            "name": LIVE_PREFIX_NAME,
            "sealed_present": False,
        })
        self.assertEqual(evidence["native_graph_sha256"],
                         operating_cells.FIFTY_SECOND_GRAPH)
        self.assertEqual(evidence["qualification_sha256"],
                         operating_cells.FIFTY_SECOND_QUALIFICATION)
        self.assertEqual(evidence["previous_qualification_sha256"],
                         operating_cells.FIFTY_FIRST_QUALIFICATION)

    def test_descriptor_requires_exact_parent_workflow_and_replay_boundary(self):
        descriptor = _descriptor()
        self.assertIs(operating_cells.validate_continuation_descriptor(
            descriptor, SUCCESSOR_WORKFLOW, SUCCESSOR_REUSABLE), descriptor)
        operating_cells.validate_continuation_commit(
            {"sha": SUCCESSOR,
             "parents": [{"sha": operating_cells.FIFTY_SECOND_MAIN}]},
            descriptor, SUCCESSOR, operating_cells.FIFTY_SECOND_RUN + 1,
            SUCCESSOR_REUSABLE)
        for field, changed, reason in (
            ("first_parent", "9" * 40, "continuation-fifty-second-successor"),
            ("source_workflow_sha256", "a" * 64,
             "continuation-fifty-second-successor"),
            ("run_id", operating_cells.FIFTY_SECOND_RUN,
             "continuation-fifty-second-replay"),
        ):
            candidate = deepcopy(descriptor)
            candidate["successor"][field] = changed
            with self.subTest(field=field), self.assertRaisesRegex(Denied, reason):
                operating_cells.validate_continuation_descriptor(
                    candidate, candidate["successor"]["source_workflow_sha256"],
                    candidate["successor"]["reusable_sha"])

    def test_qualification_extends_only_intake_catalogue_once(self):
        value, native, previous = _qualification()
        self.assertEqual(self._validate(value, native, previous),
                         {"runtime_lease_count": 0})
        for mutation in ("missing", "extra-intake", "extra-config", "wrong-prefix-digest"):
            changed = deepcopy(value)
            rows = changed["retirement"]["catalogues"]
            if mutation == "missing":
                rows["native_intake_catalogue"].pop(LIVE_PREFIX_NAME)
            elif mutation == "extra-intake":
                rows["native_intake_catalogue"]["9" * 64] = "a" * 64
            elif mutation == "extra-config":
                rows["native_run_configuration_catalogue"]["b" * 64] = "c" * 64
            else:
                rows["native_intake_catalogue"][LIVE_PREFIX_NAME] = "d" * 64
            with self.subTest(mutation=mutation), self.assertRaisesRegex(
                    Denied, "continuation-fifty-second-exact-prefix-extension"):
                self._validate(changed, native, previous)

    def test_qualification_binds_live_prefix_and_empty_bank_coordinates(self):
        value, native, previous = _qualification()
        retired = value["retirement"]
        self.assertEqual(
            (retired["intake_prefix"]["device"], retired["intake_prefix"]["inode"],
             retired["intake_prefix"]["inventory_sha256"]),
            (64517, 2131540, LIVE_PREFIX_INVENTORY))
        self.assertEqual(
            (retired["original_bank"]["device"], retired["original_bank"]["inode"],
             retired["original_bank"]["state_file_sha256"]),
            (64517, 2228985, LIVE_BANK_STATE))
        changed = deepcopy(value)
        changed["previous_qualification"]["schema"] = 50
        with self.assertRaisesRegex(Denied, "continuation-fifty-second-previous-schema"):
            self._validate(changed, native, changed["previous_qualification"])
        changed = deepcopy(value)
        changed["retirement"]["original_bank"]["path"] = "/private/other/ledger"
        with self.assertRaisesRegex(Denied, "continuation-fifty-second-original-locators"):
            self._validate(changed, native, previous)

    def test_native_family_and_prelease_chain_are_exact(self):
        projected = object()
        with mock.patch.object(operating_cells, "_terminal_native_projection",
                               return_value=projected) as projection:
            self.assertIs(operating_cells.fifty_second_native_projection({}, {}, []),
                          projected)
        projection.assert_called_once_with(
            {}, {}, [], operating_cells.FIFTY_SECOND_REUSABLE,
            operating_cells.FIFTY_SECOND_GRAPH, operating_cells.FIFTY_SECOND_CHECKS,
            operating_cells.FIFTY_SECOND_MAIN)
        receipt = {"previous_qualification": {"schema": 51}, "retirement": {
            "original_bootstrap": {"fixture": "bootstrap"},
            "original_bank": {"fixture": "bank"},
            "intake_prefix": {"fixture": "prefix"},
        }}
        with (
            mock.patch.object(run_factory, "_revalidate_prelease_origin") as origin,
            mock.patch.object(run_factory, "_revalidate_fifty_second_intake_prefix") as prefix,
        ):
            run_factory._revalidate_fifty_second_prelease(receipt, "/active-bank")
        origin.assert_called_once_with(
            {"previous_bootstrap": {"fixture": "bootstrap"},
             "previous_bank": {"fixture": "bank"},
             "previous_qualification": {"schema": 51}},
            "/active-bank", 51, operating_cells.FIFTY_SECOND_RUN,
            operating_cells.FIFTY_SECOND_MAIN, "continuation-fifty-second")
        prefix.assert_called_once_with({"fixture": "prefix"})

    def test_current_catalogue_uses_schema52_retirement(self):
        retired = {"d" * 64: "e" * 64}
        qualified = (
            {"schema": 52},
            {"retirement": {"catalogues": {
                "native_run_configuration_catalogue": retired}}},
            {}, None,
        )
        current = object()
        with (
            mock.patch.object(run_factory, "_continuation_receipt",
                              return_value=qualified),
            mock.patch.object(run_factory, "_continuation_origin_absent"),
            mock.patch.object(run_factory.run_intake, "_directory_identity",
                              return_value=(41, 42)),
            mock.patch.object(run_factory.run_intake, "_entries",
                              return_value=set(retired)),
            mock.patch.object(run_factory.installation, "_open_directory",
                              return_value=current),
            mock.patch.object(run_factory, "_read_complete") as read_complete,
            mock.patch.object(run_factory.os, "close"),
        ):
            self.assertEqual(list(run_factory._current_configuration_catalogue(
                SimpleNamespace(value={}), object())), [])
        read_complete.assert_not_called()

    def test_native_reader_uses_exact_c52_family(self):
        get = object()
        expected = object()
        with mock.patch.object(run_factory, "_terminal_family",
                               return_value=expected) as family:
            self.assertIs(run_factory._continuation_fifty_second_native(get), expected)
        family.assert_called_once_with(
            get, operating_cells.FIFTY_SECOND_RUN,
            operating_cells.FIFTY_SECOND_CHECKS,
            operating_cells.fifty_second_native_projection)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0,
                     "isolated Root filesystem required")
class Schema52PrefixFilesystemTests(unittest.TestCase):
    @staticmethod
    def _fixture(parent):
        binding = {
            "schema": 1,
            "source": {
                "repository": run_factory.SOURCE,
                "repository_id": 1103407173,
                "commit_sha": operating_cells.FIFTY_SECOND_MAIN,
            },
            "controller": {
                "repository": run_factory.VALIDATION,
                "repository_id": 1269461997,
                "commit_sha": operating_cells.FIFTY_SECOND_REUSABLE,
            },
            "artifact": {
                "run_id": operating_cells.FIFTY_SECOND_RUN,
                "head_sha": operating_cells.FIFTY_SECOND_MAIN,
                "run_attempt": 1,
            },
        }
        job = operating_cells.FIFTY_SECOND_CHECKS[0]
        intent = {"schema": 1, "binding": binding,
                  "original_job": {"run_id": operating_cells.FIFTY_SECOND_RUN,
                                   "job_id": job, "check_run_id": job}}
        name = ledger.digest(binding)
        path = Path(parent, name)
        path.mkdir(mode=0o700)
        fd = run_factory.installation._open_directory(str(path))
        digest = run_factory.run_intake._write_at(fd, "intent.json", intent)
        for member in run_factory.run_intake.ARCHIVES:
            run_factory.run_intake._write_at(fd, member, {"inert_fixture": member})
        device, inode, *_ = run_factory.run_intake._directory_identity(fd)
        receipt = {"previous_qualification": {"schema": 51}, "retirement": {
            "original_bootstrap": {"fixture": "bootstrap"},
            "original_bank": {"fixture": "bank"},
            "intake_prefix": {
                "name": name, "device": device, "inode": inode,
                "intent_sha256": digest,
                "inventory_sha256": run_factory._fifth_retired_entry(path),
            },
        }}
        return fd, path, receipt

    def test_prefix_remains_immutable_and_unsealed(self):
        base = Path("/run/proof")
        if (not base.is_dir() or base.stat().st_uid != 0
                or stat.S_IMODE(base.stat().st_mode) != 0o700):
            self.skipTest("private Root0700 /run/proof required")
        for mutation, reason in (
            ("archive-bytes", "continuation-fifty-second-original-intake-drift"),
            ("sealed", "continuation-fifty-second-unsealed-intake"),
            ("unknown", "continuation-fifty-second-unsealed-intake"),
            ("same-bytes-new-inode", "continuation-fifty-second-original-intake-drift"),
        ):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(dir=base) as parent, \
                    mock.patch.object(run_factory.run_intake, "ROOT", parent), \
                    mock.patch.object(run_factory, "_revalidate_prelease_origin") as origin:
                fd, path, receipt = self._fixture(parent)
                try:
                    target = path / "artifact.zip"
                    before = target.read_bytes()
                    if mutation == "archive-bytes":
                        target.write_bytes(b"changed")
                    elif mutation == "sealed":
                        run_factory.run_intake._write_at(fd, "sealed.json", {"unexpected": True})
                    elif mutation == "unknown":
                        (path / "unknown").write_bytes(b"kept")
                    else:
                        old_inode = target.stat().st_ino
                        retired = path / "artifact.previous"
                        os.rename(target, retired)
                        raw = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        try:
                            os.write(raw, before)
                            os.fsync(raw)
                        finally:
                            os.close(raw)
                        self.assertNotEqual(target.stat().st_ino, old_inode)
                        self.assertEqual(target.read_bytes(), before)
                        os.unlink(retired)
                    with self.assertRaisesRegex(Denied, reason):
                        run_factory._revalidate_fifty_second_prelease(
                            receipt, "/exact-next-bank")
                    origin.assert_called_once()
                    if mutation == "sealed":
                        self.assertTrue((path / "sealed.json").exists())
                    elif mutation == "unknown":
                        self.assertEqual((path / "unknown").read_bytes(), b"kept")
                    else:
                        self.assertEqual(target.read_bytes(),
                                         b"changed" if mutation == "archive-bytes" else before)
                finally:
                    os.close(fd)


if __name__ == "__main__":
    unittest.main()
