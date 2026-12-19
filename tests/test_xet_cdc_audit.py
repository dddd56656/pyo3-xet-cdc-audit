import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import pyo3_xet_cdc_audit as cdc


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pyo3_xet_cdc_audit", *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestXetCdcAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.rng = random.Random(20261219)
        self.blob = self.rng.randbytes(1024 * 1024)
        self.prefix = self.rng.randbytes(137)
        self.shifted = self.blob[:17] + self.prefix + self.blob[17:]

    def test_empty_inputs(self) -> None:
        self.assertEqual(cdc.chunk_bytes(b"", 4096, 16384, 65536), [])
        self.assertEqual(cdc.fixed_chunk_bytes(b"", 16384), [])
        cmp_report = cdc.compare_dedup(b"", b"", 4096, 16384, 65536)
        self.assertEqual(cmp_report["fixed"]["old_bytes"], 0)
        self.assertEqual(cmp_report["fixed"]["new_bytes"], 0)
        self.assertEqual(cmp_report["fixed"]["dedup_ratio"], 0.0)
        self.assertEqual(cmp_report["fastcdc"]["dedup_ratio"], 0.0)
        self.assertEqual(cmp_report["delta_reduction_bytes"], 0)

    def test_chunk_continuity_hashes_and_determinism(self) -> None:
        c1 = cdc.chunk_bytes(self.blob, 4096, 16384, 65536)
        c2 = cdc.chunk_bytes(self.blob, 4096, 16384, 65536)
        self.assertEqual(c1, c2)
        cursor = 0
        for chunk in c1:
            self.assertEqual(chunk["offset"], cursor)
            self.assertGreater(chunk["length"], 0)
            self.assertLessEqual(chunk["length"], 65536)
            self.assertEqual(len(chunk["hash"]), 64)
            int(chunk["hash"], 16)
            cursor += chunk["length"]
        self.assertEqual(cursor, len(self.blob))

        fixed = cdc.fixed_chunk_bytes(self.blob, 16384)
        self.assertEqual(sum(c["length"] for c in fixed), len(self.blob))
        self.assertEqual(len(fixed), (len(self.blob) + 16383) // 16384)

    def test_byte_shift_dedup_advantage(self) -> None:
        report = cdc.compare_dedup(self.blob, self.shifted, 4096, 16384, 65536)
        self.assertEqual(
            report["fixed"]["shared_bytes"] + report["fixed"]["delta_bytes"],
            len(self.shifted),
        )
        self.assertEqual(
            report["fastcdc"]["shared_bytes"] + report["fastcdc"]["delta_bytes"],
            len(self.shifted),
        )
        self.assertGreater(report["fastcdc"]["dedup_ratio"], 0.80)
        self.assertGreater(
            report["fastcdc"]["dedup_ratio"],
            report["fixed"]["dedup_ratio"] + 0.50,
        )
        self.assertGreater(report["delta_reduction_bytes"], 0)

    def test_chunk_file_and_error_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "layer.bin"
            p.write_bytes(self.blob[:262144])
            mem = cdc.chunk_bytes(self.blob[:262144], 4096, 16384, 65536)
            disk = cdc.chunk_file(str(p), 4096, 16384, 65536)
            self.assertEqual(mem, disk)

            with self.assertRaises(FileNotFoundError):
                cdc.chunk_file(str(Path(tmp) / "does_not_exist.bin"))
            with self.assertRaises(ValueError):
                cdc.chunk_file(tmp)
            with self.assertRaises(ValueError):
                cdc.chunk_file(str(p), 4096, 16384, 65536, max_file_bytes=1024)

    def test_invalid_parameters(self) -> None:
        with self.assertRaises(ValueError):
            cdc.chunk_bytes(b"x" * 1024, 32, 256, 1024)
        with self.assertRaises(ValueError):
            cdc.chunk_bytes(b"x" * 1024, 65, 256, 1024)
        with self.assertRaises(ValueError):
            cdc.chunk_bytes(b"x" * 1024, 4096, 2048, 8192)
        with self.assertRaises(ValueError):
            cdc.chunk_bytes(b"x" * 1024, 4096, 16384, 8192)
        with self.assertRaises(ValueError):
            cdc.fixed_chunk_bytes(b"x" * 1024, 0)
        with self.assertRaises(ValueError):
            cdc.fixed_chunk_bytes(b"x" * 1024, 63)

    def test_audit_files_and_cli_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1 = root / "a_v1.bin"
            v2 = root / "b_v2.bin"
            v1.write_bytes(self.blob[:262144])
            v2.write_bytes(
                self.blob[:17] + self.prefix + self.blob[17:262144]
            )
            # Sensitive files that must be skipped without opening
            (root / ".env").write_text("SECRET_PLACEHOLDER=1\n", encoding="utf-8")
            (root / ".env.local").write_text("LOCAL_PLACEHOLDER=1\n", encoding="utf-8")
            (root / "secret.pem").write_text("NOT_A_KEY\n", encoding="utf-8")
            (root / "priv.key").write_text("NOT_A_KEY\n", encoding="utf-8")
            (root / "id_rsa").write_text("NOT_A_KEY\n", encoding="utf-8")
            git_dir = root / ".git"
            git_dir.mkdir()
            (git_dir / "ignored.bin").write_bytes(self.blob[:4096])

            # Symlink test (skip cleanly if OS forbids unprivileged symlinks)
            symlink_created = False
            try:
                os.symlink(v1, root / "linked.bin")
                symlink_created = True
            except OSError:
                pass

            direct = cdc.audit_files([str(v1), str(v2)], 4096, 16384, 65536)
            self.assertEqual(direct["file_count"], 2)
            self.assertGreater(direct["cdc_extra_savings_bytes"], 0)

            res_chunk = _run_cli("chunk", str(v1), "--min", "4096", "--avg", "16384", "--max", "65536")
            self.assertEqual(res_chunk.returncode, 0, res_chunk.stderr)
            chunk_payload = json.loads(res_chunk.stdout)
            self.assertEqual(chunk_payload["total_bytes"], 262144)

            res_cmp_ok = _run_cli(
                "compare",
                str(v1),
                str(v2),
                "--min",
                "4096",
                "--avg",
                "16384",
                "--max",
                "65536",
                "--fail-below-ratio",
                "0.70",
            )
            self.assertEqual(res_cmp_ok.returncode, 0, res_cmp_ok.stderr)
            cmp_payload = json.loads(res_cmp_ok.stdout)
            self.assertTrue(cmp_payload["threshold_passed"])

            res_cmp_fail = _run_cli(
                "compare",
                str(v1),
                str(v2),
                "--min",
                "4096",
                "--avg",
                "16384",
                "--max",
                "65536",
                "--fail-below-ratio",
                "0.999",
            )
            self.assertEqual(res_cmp_fail.returncode, 2, res_cmp_fail.stderr)
            cmp_fail_payload = json.loads(res_cmp_fail.stdout)
            self.assertFalse(cmp_fail_payload["threshold_passed"])

            res_dir = _run_cli(
                "audit-dir", str(root), "--min", "4096", "--avg", "16384", "--max", "65536"
            )
            self.assertEqual(res_dir.returncode, 0, res_dir.stderr)
            dir_payload = json.loads(res_dir.stdout)
            self.assertEqual(dir_payload["file_count"], 2)
            self.assertEqual([f["path"] for f in dir_payload["per_file"]], ["a_v1.bin", "b_v2.bin"])
            self.assertEqual(dir_payload["skipped"]["sensitive_files"], 5)
            self.assertEqual(dir_payload["skipped"]["dirs"], 1)
            if symlink_created:
                self.assertEqual(dir_payload["skipped"]["symlinks"], 1)

            res_bad_arg = _run_cli("chunk", str(v1), "--min", "32")
            self.assertEqual(res_bad_arg.returncode, 1)

    def test_cli_demo(self) -> None:
        res = _run_cli("demo")
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["synthetic"])
        self.assertGreater(payload["compare"]["fastcdc"]["dedup_ratio"], 0.80)
        self.assertGreater(
            payload["timing_single_shot"]["pyo3_fastcdc_blake3_chunks"], 0
        )


if __name__ == "__main__":
    unittest.main()
