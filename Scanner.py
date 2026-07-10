#!/usr/bin/env python3
"""Cross-platform Bitcoin WIF private-key scanner."""
from __future__ import annotations

import argparse
import mmap
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Iterable

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_INDEX = {char: index for index, char in enumerate(BASE58_ALPHABET)}
# WIF strings are Base58Check values that start with 5, K, or L.
WIF_CANDIDATE_REGEX = re.compile(rb"(?<![1-9A-HJ-NP-Za-km-z])[5KL][1-9A-HJ-NP-Za-km-z]{50,51}(?![1-9A-HJ-NP-Za-km-z])")
DEFAULT_WORKERS = max(4, (os.cpu_count() or 4) * 2)


@dataclass(frozen=True, order=True)
class WifKey:
    """A validated Wallet Import Format private key."""

    value: str
    compressed: bool


def validate_path(path: Path) -> bool:
    """Return True when *path* exists and is a directory."""
    return path.is_dir()


def _base58_decode(value: str) -> bytes:
    """Decode a Base58 string into bytes."""
    number = 0
    for char in value:
        try:
            number = number * 58 + BASE58_INDEX[char]
        except KeyError as exc:
            raise ValueError(f"invalid Base58 character: {char!r}") from exc

    decoded = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading_zeroes = len(value) - len(value.lstrip("1"))
    return (b"\x00" * leading_zeroes) + decoded


def _base58check_payload(value: str) -> bytes:
    """Return the Base58Check payload or raise ValueError when invalid."""
    decoded = _base58_decode(value)
    if len(decoded) < 5:
        raise ValueError("Base58Check value is too short")
    payload, checksum = decoded[:-4], decoded[-4:]
    expected = sha256(sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        raise ValueError("Base58Check checksum mismatch")
    return payload


def parse_wif(value: str) -> WifKey:
    """Validate and parse a Bitcoin mainnet WIF private key."""
    payload = _base58check_payload(value)
    if not payload or payload[0] != 0x80:
        raise ValueError("not a Bitcoin mainnet WIF key")

    key_payload = payload[1:]
    if len(key_payload) == 32:
        compressed = False
    elif len(key_payload) == 33 and key_payload[-1] == 0x01:
        compressed = True
    else:
        raise ValueError("WIF payload must contain a 32-byte private key")

    return WifKey(value=value, compressed=compressed)


def _scan_file(file_path: Path, *, quiet: bool, max_bytes: int | None) -> set[WifKey]:
    """Scan one file and return validated WIF keys found in it."""
    keys: set[WifKey] = set()

    try:
        file_size = file_path.stat().st_size
        if max_bytes is not None and file_size > max_bytes:
            if not quiet:
                print(f"  ! Skipped (>{max_bytes} B): {file_path}")
            return keys

        with file_path.open("rb") as file_handle:
            try:
                with mmap.mmap(file_handle.fileno(), 0, access=mmap.ACCESS_READ) as mapped_file:
                    candidates = WIF_CANDIDATE_REGEX.findall(mapped_file)
            except ValueError:
                candidates = ()

        for candidate in candidates:
            try:
                keys.add(parse_wif(candidate.decode("ascii")))
            except ValueError:
                continue

        if keys and not quiet:
            print(f"  + {len(keys)} validated WIF key(s) in {file_path}")
    except (OSError, PermissionError) as err:
        if not quiet:
            print(f"  ! Skipping {file_path}: {err}")

    return keys


def _iter_files(start_path: Path, *, quiet: bool) -> Iterable[Path]:
    """Yield regular files below *start_path* without following symlinks."""
    stack = [start_path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            yield Path(entry.path)
                    except OSError as err:
                        if not quiet:
                            print(f"  ! Skipping {entry.path}: {err}")
        except OSError as err:
            if not quiet:
                print(f"! Cannot access {current}: {err}")


def scan_directory_for_private_keys(start_path: Path, *, quiet: bool, workers: int, max_size_mb: float | None) -> list[WifKey]:
    """Recursively scan *start_path* and return sorted, unique validated WIF keys."""
    if max_size_mb is not None and max_size_mb < 0:
        raise ValueError("max_size_mb cannot be negative")

    max_bytes = int(max_size_mb * 1024 * 1024) if max_size_mb is not None else None
    found: set[WifKey] = set()
    file_paths = list(_iter_files(start_path, quiet=quiet))

    if not quiet:
        print(f"Scanning directory: {start_path} with {workers} worker(s); {len(file_paths)} file(s) queued")

    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = [executor.submit(_scan_file, path, quiet=quiet, max_bytes=max_bytes) for path in file_paths]
        for future in as_completed(futures):
            found.update(future.result())

    return sorted(found)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Recursively scan a directory tree for validated Bitcoin WIF private keys.")
    parser.add_argument("path", nargs="?", default=".", help="Directory to scan (default: current working directory).")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress progress output.")
    parser.add_argument("-o", "--output", metavar="FILE", help="Write WIF keys to FILE (one per line).")
    parser.add_argument("--show-wif", action="store_true", help="Print WIF metadata for each detected key.")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help=f"Number of worker threads (default: {DEFAULT_WORKERS}).")
    parser.add_argument("--max-size", type=float, metavar="MB", help="Skip files larger than MB megabytes (for example: 10.5).")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    start_dir = Path(args.path).expanduser()

    if not validate_path(start_dir):
        print(f"Error: '{start_dir}' is not a valid directory.", file=sys.stderr)
        sys.exit(1)
    if args.max_size is not None and args.max_size < 0:
        print("Error: --max-size cannot be negative.", file=sys.stderr)
        sys.exit(1)

    keys = scan_directory_for_private_keys(start_dir, quiet=args.quiet, workers=args.workers, max_size_mb=args.max_size)

    if not keys:
        print("No private keys found.")
        return

    print(f"\nTotal keys found: {len(keys)}")
    for key in keys:
        print(f"Key: {key.value}")
        if args.show_wif:
            print(f"  WIF: valid mainnet {'compressed' if key.compressed else 'uncompressed'} private key")

    if args.output:
        try:
            Path(args.output).write_text("\n".join(key.value for key in keys) + "\n", encoding="utf-8")
            print(f"\nKeys saved to: {args.output}")
        except OSError as err:
            print(f"Unable to write to '{args.output}': {err}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
