from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import stat
import sys
import time
from pathlib import Path
from typing import Any, Sequence

from . import audit_files, chunk_bytes, chunk_file, compare_dedup

SKIP_DIRS = frozenset({".git", ".venv", "node_modules", "target", "__pycache__"})
DEFAULT_MIN_SIZE = 16384
DEFAULT_AVG_SIZE = 65536
DEFAULT_MAX_SIZE = 262144
DEFAULT_MAX_FILE_BYTES = 256 * 1024 * 1024


class _CliArgumentError(Exception):
    pass


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _CliArgumentError(message)


def _is_sensitive_filename(name: str) -> bool:
    lower = name.lower()
    return (
        lower == ".env"
        or lower.startswith(".env.")
        or lower.endswith(".pem")
        or lower.endswith(".key")
        or lower.startswith("id_rsa")
    )


def _read_regular_file(path: str, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> bytes:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"refusing to open symlink: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"path is not a regular file: {path}")
    if st.st_size > max_file_bytes:
        raise ValueError(
            f"file '{path}' size ({st.st_size} bytes) exceeds limit ({max_file_bytes} bytes)"
        )
    with open(path, "rb") as fh:
        data = fh.read(max_file_bytes + 1)
    if len(data) > max_file_bytes:
        raise ValueError(
            f"file '{path}' grew beyond limit ({max_file_bytes} bytes) while reading"
        )
    return data


def _collect_dir_files(
    root_dir: Path,
    max_files: int,
    max_total_bytes: int,
) -> tuple[list[tuple[str, str]], dict[str, int]]:
    if max_files < 0:
        raise ValueError("--max-files must be >= 0")
    if max_total_bytes < 0:
        raise ValueError("--max-total-mb must be >= 0")
    st_root = os.lstat(root_dir)
    if stat.S_ISLNK(st_root.st_mode):
        raise ValueError(f"refusing to traverse symlink directory: {root_dir}")
    if not stat.S_ISDIR(st_root.st_mode):
        raise ValueError(f"path is not a directory: {root_dir}")

    collected: list[tuple[str, str]] = []
    skipped = {
        "dirs": 0,
        "symlinks": 0,
        "sensitive_files": 0,
        "non_regular": 0,
    }
    total_bytes = 0

    for current, dirnames, filenames in os.walk(
        root_dir, topdown=True, followlinks=False
    ):
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            dpath = os.path.join(current, dname)
            if dname in SKIP_DIRS:
                skipped["dirs"] += 1
                continue
            try:
                dst = os.lstat(dpath)
            except OSError:
                skipped["non_regular"] += 1
                continue
            if stat.S_ISLNK(dst.st_mode):
                skipped["symlinks"] += 1
                continue
            if stat.S_ISDIR(dst.st_mode):
                kept_dirs.append(dname)
            else:
                skipped["non_regular"] += 1
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if _is_sensitive_filename(fname):
                skipped["sensitive_files"] += 1
                continue
            fpath = os.path.join(current, fname)
            fst = os.lstat(fpath)
            if stat.S_ISLNK(fst.st_mode):
                skipped["symlinks"] += 1
                continue
            if not stat.S_ISREG(fst.st_mode):
                skipped["non_regular"] += 1
                continue
            if len(collected) + 1 > max_files:
                raise ValueError(
                    f"directory exceeds --max-files limit ({max_files})"
                )
            total_bytes += fst.st_size
            if total_bytes > max_total_bytes:
                raise ValueError(
                    f"directory exceeds --max-total-mb limit ({max_total_bytes} bytes)"
                )
            rel_posix = Path(os.path.relpath(fpath, root_dir)).as_posix()
            collected.append((fpath, rel_posix))

    collected.sort(key=lambda item: item[1])
    return collected, skipped


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def _print_error(message: str) -> None:
    print(json.dumps({"error": message}, ensure_ascii=False), file=sys.stderr)


def _cmd_chunk(args: argparse.Namespace) -> int:
    chunks = chunk_file(args.file, args.min_size, args.avg_size, args.max_size)
    total_bytes = sum(c["length"] for c in chunks)
    _print_json(
        {
            "file": Path(args.file).name,
            "total_bytes": total_bytes,
            "chunk_count": len(chunks),
            "min_size": args.min_size,
            "avg_size": args.avg_size,
            "max_size": args.max_size,
            "chunks": chunks,
        }
    )
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    if args.fail_below_ratio is not None and not (0.0 <= args.fail_below_ratio <= 1.0):
        raise ValueError("--fail-below-ratio must be in [0.0, 1.0]")
    old_data = _read_regular_file(args.old_file)
    new_data = _read_regular_file(args.new_file)
    report = compare_dedup(old_data, new_data, args.min_size, args.avg_size, args.max_size)
    threshold_passed: bool | None = None
    exit_code = 0
    if args.fail_below_ratio is not None:
        threshold_passed = report["fastcdc"]["dedup_ratio"] >= args.fail_below_ratio
        if not threshold_passed:
            exit_code = 2
    _print_json(
        {
            "old_file": Path(args.old_file).name,
            "new_file": Path(args.new_file).name,
            **report,
            "fail_below_ratio": args.fail_below_ratio,
            "threshold_passed": threshold_passed,
        }
    )
    return exit_code


def _cmd_audit_dir(args: argparse.Namespace) -> int:
    max_total_bytes = args.max_total_mb * 1024 * 1024
    root = Path(args.dir)
    collected, skipped = _collect_dir_files(root, args.max_files, max_total_bytes)
    full_paths = [full for full, _ in collected]
    rel_paths = [rel for _, rel in collected]
    report = audit_files(
        full_paths,
        args.min_size,
        args.avg_size,
        args.max_size,
        max_file_bytes=max_total_bytes,
    )
    for item, rel in zip(report["per_file"], rel_paths):
        item["path"] = rel
    _print_json(
        {
            "dir_name": root.name or str(root),
            "skipped": skipped,
            **report,
        }
    )
    return 0


def _python_fixed_sha256(data: bytes, chunk_size: int) -> int:
    count = 0
    for offset in range(0, len(data), chunk_size):
        hashlib.sha256(data[offset : offset + chunk_size]).hexdigest()
        count += 1
    return count


def _cmd_demo(args: argparse.Namespace) -> int:
    if args.size_kb <= 0:
        raise ValueError("--size-kb must be > 0")
    if args.insert_bytes < 0:
        raise ValueError("--insert-bytes must be >= 0")
    total_size = args.size_kb * 1024
    if not (0 <= args.insert_at <= total_size):
        raise ValueError(f"--insert-at must be in [0, {total_size}]")

    rng = random.Random(20261219)
    old_data = rng.randbytes(total_size)
    prefix = rng.randbytes(args.insert_bytes)
    new_data = old_data[: args.insert_at] + prefix + old_data[args.insert_at :]

    comparison = compare_dedup(
        old_data, new_data, args.min_size, args.avg_size, args.max_size
    )

    t0 = time.perf_counter()
    rust_chunks = chunk_bytes(new_data, args.min_size, args.avg_size, args.max_size)
    rust_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    py_count = _python_fixed_sha256(new_data, args.avg_size)
    py_ms = (time.perf_counter() - t1) * 1000.0

    new_mib = len(new_data) / (1024.0 * 1024.0)
    rust_mib_s = (new_mib / (rust_ms / 1000.0)) if rust_ms > 0 else None
    py_mib_s = (new_mib / (py_ms / 1000.0)) if py_ms > 0 else None
    speedup = (py_ms / rust_ms) if rust_ms > 0 else None

    _print_json(
        {
            "synthetic": True,
            "seed": 20261219,
            "size_kb": args.size_kb,
            "insert_bytes": args.insert_bytes,
            "insert_at": args.insert_at,
            "compare": comparison,
            "timing_single_shot": {
                "target_bytes": len(new_data),
                "pyo3_fastcdc_blake3_ms": round(rust_ms, 3),
                "pyo3_fastcdc_blake3_chunks": len(rust_chunks),
                "pyo3_fastcdc_blake3_mib_per_s": (
                    round(rust_mib_s, 2) if rust_mib_s is not None else None
                ),
                "python_fixed_sha256_ms": round(py_ms, 3),
                "python_fixed_sha256_chunks": py_count,
                "python_fixed_sha256_mib_per_s": (
                    round(py_mib_s, 2) if py_mib_s is not None else None
                ),
                "wall_clock_speedup": (
                    round(speedup, 2) if speedup is not None else None
                ),
                "note": (
                    "Single-shot wall-clock measurement on synthetic seeded bytes; "
                    "affected by CPU cache, frequency scaling, and OS scheduling. "
                    "Not a general cross-platform benchmark."
                ),
            },
        }
    )
    return 0


def _add_cdc_args(parser: argparse.ArgumentParser, default_min: int, default_avg: int, default_max: int) -> None:
    parser.add_argument("--min", dest="min_size", type=int, default=default_min)
    parser.add_argument("--avg", dest="avg_size", type=int, default=default_avg)
    parser.add_argument("--max", dest="max_size", type=int, default=default_max)


def build_parser() -> argparse.ArgumentParser:
    parser = _StrictArgumentParser(
        prog="xet-cdc-audit",
        description="Offline FastCDC v2020 + BLAKE3 deduplication auditor (Rust + PyO3).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_chunk = sub.add_parser("chunk", help="Chunk a single regular file with FastCDC + BLAKE3.")
    p_chunk.add_argument("file")
    _add_cdc_args(p_chunk, DEFAULT_MIN_SIZE, DEFAULT_AVG_SIZE, DEFAULT_MAX_SIZE)
    p_chunk.set_defaults(handler=_cmd_chunk)

    p_cmp = sub.add_parser("compare", help="Compare fixed-size vs FastCDC dedup between two files.")
    p_cmp.add_argument("old_file")
    p_cmp.add_argument("new_file")
    _add_cdc_args(p_cmp, DEFAULT_MIN_SIZE, DEFAULT_AVG_SIZE, DEFAULT_MAX_SIZE)
    p_cmp.add_argument("--fail-below-ratio", type=float, default=None)
    p_cmp.set_defaults(handler=_cmd_compare)

    p_dir = sub.add_parser("audit-dir", help="Read-only cross-file dedup audit on a directory.")
    p_dir.add_argument("dir")
    _add_cdc_args(p_dir, DEFAULT_MIN_SIZE, DEFAULT_AVG_SIZE, DEFAULT_MAX_SIZE)
    p_dir.add_argument("--max-files", type=int, default=200)
    p_dir.add_argument("--max-total-mb", type=int, default=256)
    p_dir.set_defaults(handler=_cmd_audit_dir)

    p_demo = sub.add_parser("demo", help="Run synthetic byte-shift dedup demo and single-shot timing.")
    p_demo.add_argument("--size-kb", type=int, default=1024)
    p_demo.add_argument("--insert-bytes", type=int, default=137)
    p_demo.add_argument("--insert-at", type=int, default=17)
    _add_cdc_args(p_demo, 4096, 16384, 65536)
    p_demo.set_defaults(handler=_cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.handler(args))
    except _CliArgumentError as exc:
        _print_error(str(exc))
        return 1
    except (FileNotFoundError, ValueError, OSError) as exc:
        _print_error(str(exc))
        return 1
