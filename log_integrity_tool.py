#!/usr/bin/env python3
"""
Log Integrity Verification Tool

Features:
- Accepts a directory or single log file as input.
- Computes SHA-256 hashes for each log file.
- On first use (or when explicitly initialized), stores hashes as a baseline.
- On subsequent runs, compares against the stored baseline to detect tampering.
- Clearly reports discrepancies (modified, missing, new files).
- Allows manual re-initialization of the baseline.
"""

import argparse
import hashlib
import json
import os
import stat
import sys
from typing import Dict, List, Tuple


DEFAULT_DB_FILENAME = ".log_integrity_db.json"


def compute_sha256(path: str, chunk_size: int = 65536) -> str:
    """Compute SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def collect_files(target: str) -> List[str]:
    """
    Collect files under the given target.

    - If target is a file, return [target].
    - If target is a directory, walk recursively and return all regular files.
    """
    target = os.path.abspath(target)
    if os.path.isfile(target):
        return [target]
    if os.path.isdir(target):
        files: List[str] = []
        for root, _, filenames in os.walk(target):
            for name in filenames:
                full_path = os.path.join(root, name)
                if os.path.isfile(full_path):
                    files.append(os.path.abspath(full_path))
        return files
    raise FileNotFoundError(f"Target path does not exist or is not a file/directory: {target}")


def secure_write_json(path: str, data: Dict) -> None:
    """
    Write JSON data to a file with restrictive permissions where possible.

    On POSIX systems, the file will be created with mode 0o600 (rw-------).
    """
    # Ensure directory exists
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    # Create or truncate file with secure permissions on POSIX systems
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    mode = stat.S_IRUSR | stat.S_IWUSR  # 0o600
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")
    finally:
        # On some platforms, fdopen owns the descriptor and will close it.
        # This is just defensive.
        try:
            os.close(fd)
        except OSError:
            pass


def load_db(db_path: str) -> Dict[str, Dict]:
    """Load the integrity database if it exists; otherwise return empty dict."""
    if not os.path.exists(db_path):
        return {}
    with open(db_path, "r", encoding="utf-8") as f:
        return json.load(f)


def build_baseline(file_paths: List[str]) -> Dict[str, Dict]:
    """Build a baseline mapping file path -> metadata (hash, size, mtime)."""
    baseline: Dict[str, Dict] = {}
    for path in sorted(file_paths):
        try:
            stat_result = os.stat(path)
            file_hash = compute_sha256(path)
        except (OSError, IOError) as e:
            print(f"[WARN] Skipping {path}: {e}", file=sys.stderr)
            continue

        baseline[path] = {
            "hash": file_hash,
            "size": stat_result.st_size,
            "mtime": stat_result.st_mtime,
        }
    return baseline


def is_under_root(path: str, root: str) -> bool:
    """Return True if path is under root (or equal), based on absolute paths."""
    path = os.path.abspath(path)
    root = os.path.abspath(root)
    if path == root:
        return True
    # Ensure trailing separator for safe prefix check
    root_with_sep = root if root.endswith(os.sep) else root + os.sep
    return path.startswith(root_with_sep)


def verify_against_baseline(
    root: str, file_paths: List[str], baseline: Dict[str, Dict]
) -> Tuple[bool, Dict[str, List[str]]]:
    """
    Verify current files against an existing baseline.

    Returns (ok, details) where:
    - ok is True if no modifications or missing files are detected.
    - details is a dict with keys: "modified", "missing", "new", "unchanged".
    """
    current_paths = set(file_paths)
    baseline_paths_under_root = {p for p in baseline.keys() if is_under_root(p, root)}

    modified: List[str] = []
    missing: List[str] = []
    new_files: List[str] = []
    unchanged: List[str] = []

    # Check current files
    for path in sorted(current_paths):
        try:
            current_hash = compute_sha256(path)
        except (OSError, IOError) as e:
            print(f"[WARN] Could not read {path}: {e}", file=sys.stderr)
            continue

        record = baseline.get(path)
        if record is None:
            new_files.append(path)
        else:
            if record.get("hash") == current_hash:
                unchanged.append(path)
            else:
                modified.append(path)

    # Check for missing files (in baseline but not present now)
    for path in sorted(baseline_paths_under_root - current_paths):
        missing.append(path)

    ok = not modified and not missing
    details = {
        "modified": modified,
        "missing": missing,
        "new": new_files,
        "unchanged": unchanged,
    }
    return ok, details


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify integrity of log files using SHA-256 hashes.",
    )
    parser.add_argument(
        "target",
        help="Path to a log file or directory containing log files.",
    )
    parser.add_argument(
        "--db-path",
        default=DEFAULT_DB_FILENAME,
        help=f"Path to the integrity database file (default: {DEFAULT_DB_FILENAME}).",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--init",
        action="store_true",
        help="Initialize baseline hashes. Fails if the database already exists.",
    )
    mode_group.add_argument(
        "--verify",
        action="store_true",
        help="Verify current files against existing baseline. Fails if no database exists.",
    )
    mode_group.add_argument(
        "--reinit",
        action="store_true",
        help="Re-initialize baseline hashes, overwriting any existing database.",
    )
    return parser.parse_args(argv)


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    target = args.target
    db_path = os.path.abspath(args.db_path)

    try:
        file_paths = collect_files(target)
    except FileNotFoundError as e:
        print(str(e), file=sys.stderr)
        return 2

    db_exists = os.path.exists(db_path)

    # Determine mode
    if args.init:
        if db_exists:
            print(f"[ERROR] Database already exists at {db_path}. Use --reinit to overwrite.", file=sys.stderr)
            return 2
        mode = "init"
    elif args.verify:
        if not db_exists:
            print(f"[ERROR] No database found at {db_path}. Use --init or run without flags to create one.", file=sys.stderr)
            return 2
        mode = "verify"
    elif args.reinit:
        mode = "reinit"
    else:
        # Auto mode: if DB exists, verify; otherwise initialize
        mode = "verify" if db_exists else "init"

    if mode in ("init", "reinit"):
        print(f"[INFO] Building baseline for {len(file_paths)} file(s).")
        baseline = build_baseline(file_paths)
        secure_write_json(db_path, baseline)
        if mode == "init":
            print(f"[INFO] Baseline initialized and stored at {db_path}.")
        else:
            print(f"[INFO] Baseline re-initialized and stored at {db_path}.")
        return 0

    # Verify mode
    baseline = load_db(db_path)
    if not baseline:
        print(
            f"[ERROR] Database at {db_path} is empty or invalid. "
            f"Use --reinit to rebuild the baseline.",
            file=sys.stderr,
        )
        return 2

    print(f"[INFO] Verifying integrity for {len(file_paths)} file(s) using baseline at {db_path}.")
    ok, details = verify_against_baseline(target, file_paths, baseline)

    modified = details["modified"]
    missing = details["missing"]
    new_files = details["new"]

    if modified:
        print("\n[ALERT] Modified files detected (hash mismatch):")
        for path in modified:
            old_hash = baseline.get(path, {}).get("hash", "<unknown>")
            try:
                new_hash = compute_sha256(path)
            except (OSError, IOError):
                new_hash = "<unreadable>"
            print(f"  - {path}")
            print(f"    previous hash: {old_hash}")
            print(f"    current  hash: {new_hash}")

    if missing:
        print("\n[ALERT] Files missing since last baseline:")
        for path in missing:
            print(f"  - {path}")

    if new_files:
        print("\n[INFO] New files not present in baseline:")
        for path in new_files:
            print(f"  - {path}")

    if ok:
        print("\n[OK] All tracked log files match the baseline. No tampering detected.")
        return 0

    print("\n[WARNING] Potential tampering detected. See details above.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

