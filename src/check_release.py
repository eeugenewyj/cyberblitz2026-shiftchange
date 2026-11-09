#!/usr/bin/env python3
"""Check player packaging, evidence integrity, solver behavior, and reproducibility."""

from __future__ import annotations

import argparse
import base64
from bisect import bisect_right
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import zipfile
import zlib

from scapy.all import DNS, DNSQR, IP, UDP, rdpcap, wrpcap


ROOT = Path(__file__).resolve().parents[1]
PLAYER_FILES = {"CHALLENGE.md", "controller-boot.log", "traffic.pcap"}
DEFAULT_FLAG = "CYBLTZ2026{5HiF75HiF75HiF75HiF75HiF7CCC}"


class CheckError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckError(message)


def run_cli(script: str, arguments: list[str], *, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / ("sol" if script == "solve.py" else "src") / script), *arguments],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=45,
    )


def expect_success(result: subprocess.CompletedProcess, context: str) -> None:
    require(result.returncode == 0, f"{context} failed: {result.stderr.strip() or result.stdout.strip()}")


def solver(pcap: Path, log: Path) -> subprocess.CompletedProcess:
    return run_cli("solve.py", ["--pcap", str(pcap), "--log", str(log)])


def decode_complete_stream(data: bytes) -> bytes:
    decoder = zlib.decompressobj()
    recovered = decoder.decompress(data) + decoder.flush()
    require(decoder.eof, "compressed record is incomplete")
    require(not decoder.unused_data and not decoder.unconsumed_tail, "unexpected compressed trailing data")
    return recovered


def contains_value(value, expected: str) -> bool:
    if isinstance(value, dict):
        return any(contains_value(item, expected) for item in value.values())
    if isinstance(value, list):
        return any(contains_value(item, expected) for item in value)
    return value == expected


@dataclass
class Query:
    packet_index: int
    session: int
    sequence: int
    data: bytes
    name: str


def inspect_evidence(output: Path, expected: str) -> tuple[list, list[Query], str]:
    public = output / "distrib"
    files = {str(path.relative_to(public)).replace("\\", "/") for path in public.rglob("*") if path.is_file()}
    require(files == PLAYER_FILES, f"distrib/ must contain exactly {sorted(PLAYER_FILES)}; found {sorted(files)}")
    flag_bytes = expected.encode("utf-8")
    for name in PLAYER_FILES:
        require(flag_bytes not in (public / name).read_bytes(), f"plaintext flag is visible in distrib/{name}")
    package = output / "release" / "shiftchange-player.zip"
    with zipfile.ZipFile(package) as archive:
        require(len(archive.namelist()) == len(PLAYER_FILES), "player ZIP has extra or repeated entries")
        require(set(archive.namelist()) == PLAYER_FILES, "player ZIP violates its exact file allowlist")
        require(archive.testzip() is None, "player ZIP has a CRC error")
        for name in PLAYER_FILES:
            require(archive.read(name) == (public / name).read_bytes(), f"ZIP entry differs from distrib/{name}")

    events = []
    for line in (public / "controller-boot.log").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        timestamp, event, fields = line.split(maxsplit=2)
        require(timestamp.endswith("Z"), "all boot-log times must explicitly be UTC")
        when = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()
        values = dict(item.split("=", 1) for item in shlex.split(fields) if "=" in item)
        events.append((when, event, values))
    openings = [fields for _, event, fields in events if event == "SPOOL_OPEN"]
    require(len(openings) == 1, "expected a single spool-open event")
    opening = openings[0]
    controller, route = opening["controller"], opening["route"].lower().rstrip(".")
    require(opening["codec"] == "base32+zlib" and opening["counter_scope"] == "boot", "unexpected telemetry contract")
    boots = sorted((when, fields) for when, event, fields in events if event == "BOOT" and fields.get("controller") == controller)
    require(len(boots) == 2, "expected two boots for the target controller")
    require(len({fields["boot_id"] for _, fields in boots}) == 2, "boot IDs must differ")
    require(boots[0][0] < boots[1][0], "boot times must be distinct")
    digests = [fields for _, event, fields in events if event == "SPOOL_DIGEST" and fields.get("record") == opening["record"]]
    require(len(digests) == 1, "expected a single target record digest")
    digest = digests[0]
    require(any(event == "SPOOL_RESUME" and fields.get("record") == opening["record"] for _, event, fields in events), "missing record continuation evidence")

    packets = list(rdpcap(str(public / "traffic.pcap")))
    require(bool(packets), "empty capture")
    require(all(float(left.time) <= float(right.time) for left, right in zip(packets, packets[1:])), "capture timestamps run backwards")
    queries = []
    sessions = [{}, {}]
    duplicates = [0, 0]
    observed = [[], []]
    other_controller_archive = False
    target_ips = {fields["ip"] for _, fields in boots}
    pattern = re.compile(r"^([0-9a-f]{4})\.([a-z2-7]+)\." + re.escape(route) + r"\.$")
    for index, packet in enumerate(packets):
        if not all(layer in packet for layer in (IP, UDP, DNS, DNSQR)):
            continue
        if int(packet[DNS].qr) != 0 or int(packet[UDP].dport) != 53:
            continue
        name = packet[DNSQR].qname.decode("ascii").lower()
        match = pattern.fullmatch(name)
        if not match:
            continue
        if packet[IP].src not in target_ips:
            other_controller_archive = True
            continue
        session = bisect_right([when for when, _ in boots], float(packet.time)) - 1
        require(session >= 0, "target query predates both boots")
        require(packet[IP].src == boots[session][1]["ip"], "target query IP disagrees with boot log")
        sequence = int(match[1], 16)
        encoded = match[2]
        data = base64.b32decode(encoded.upper() + "=" * (-len(encoded) % 8))
        require(1 <= len(data) <= int(opening["chunk_bytes"]), "invalid telemetry chunk size")
        queries.append(Query(index, session, sequence, data, name))
        if sequence in sessions[session]:
            require(sessions[session][sequence] == data, "conflicting same-session fragments")
            duplicates[session] += 1
        else:
            sessions[session][sequence] = data
            observed[session].append(sequence)
    require(other_controller_archive, "missing same-route traffic from another controller")
    for session in range(2):
        require(bool(sessions[session]), f"boot {session + 1} has no fragments")
        require(set(sessions[session]) == set(range(max(sessions[session]) + 1)), f"boot {session + 1} has sequence gaps")
        require(duplicates[session] >= 2, f"boot {session + 1} needs two retry queries")
        require(observed[session] != sorted(observed[session]), f"boot {session + 1} lacks out-of-order fragments")
    require(bool(sessions[0].keys() & sessions[1].keys()), "boot sessions do not reuse sequence numbers")
    stream = b"".join(session[index] for session in sessions for index in sorted(session))
    raw = decode_complete_stream(stream)
    require(len(raw) == int(digest["bytes"]), "independent record length verification failed")
    require(hashlib.sha256(raw).hexdigest() == digest["sha256"], "independent record digest verification failed")
    require(contains_value(json.loads(raw), expected), "reconstructed record does not contain the expected flag")
    globally_merged = {query.sequence: query.data for query in queries}
    wrong_stream = b"".join(globally_merged[index] for index in sorted(globally_merged))
    try:
        wrong_raw = decode_complete_stream(wrong_stream)
    except (zlib.error, CheckError):
        pass
    else:
        require(hashlib.sha256(wrong_raw).hexdigest() != digest["sha256"], "global counter merge unexpectedly reconstructs the target")
    return packets, queries, str(len(raw))


def check(output: Path, expected: str) -> None:
    packets, queries, record_size = inspect_evidence(output, expected)
    pcap, log = output / "distrib" / "traffic.pcap", output / "distrib" / "controller-boot.log"
    result = solver(pcap, log)
    expect_success(result, "reference solver on released artifacts")
    require(expected in result.stdout, "reference solver did not print the expected flag")
    print(f"PASS release allowlist, independent {record_size}-byte record verification, and reference solver")
    with tempfile.TemporaryDirectory(prefix="shiftchange-check-") as temporary:
        temp = Path(temporary)
        # Delete every retry of one chunk; leave DNS responses in place intentionally.
        victim = next(query for query in queries if query.session == 0 and query.sequence == 1)
        removed = {query.packet_index for query in queries if query.session == victim.session and query.name == victim.name}
        missing = temp / "missing-fragment.pcap"
        wrpcap(str(missing), [packet for index, packet in enumerate(packets) if index not in removed], endianness="<")
        result = solver(missing, log)
        require(result.returncode != 0, "solver accepted a missing unique fragment")
        require(bool(result.stderr.strip()) and "Traceback" not in result.stderr, "missing-fragment failure is not an explanatory CLI error")

        duplicate_index = next(query.packet_index for query in queries if query.session == 1)
        duplicated = temp / "extra-duplicate.pcap"
        altered = packets[:duplicate_index + 1] + [packets[duplicate_index].copy()] + packets[duplicate_index + 1:]
        wrpcap(str(duplicated), altered, endianness="<")
        result = solver(duplicated, log)
        expect_success(result, "reference solver with an additional duplicate query")
        require(expected in result.stdout, "duplicate-query recovery produced the wrong flag")
        print("PASS missing-fragment rejection, duplicate acceptance, and cross-boot counter collision")

        env = os.environ.copy()
        env["SHIFTCHANGE_CHECK_FLAG"] = expected
        builds = [temp / "build-a", temp / "build-b"]
        for destination in builds:
            result = run_cli("generate.py", ["--output-dir", str(destination), "--seed", "94731", "--noise-count", "37", "--flag-env", "SHIFTCHANGE_CHECK_FLAG"], env=env)
            expect_success(result, "temporary reproducibility generation")
        for name in PLAYER_FILES:
            require((builds[0] / "distrib" / name).read_bytes() == (builds[1] / "distrib" / name).read_bytes(), f"non-reproducible distrib/{name}")
        require((builds[0] / "release" / "shiftchange-player.zip").read_bytes() == (builds[1] / "release" / "shiftchange-player.zip").read_bytes(), "non-reproducible player ZIP")
        inspect_evidence(builds[0], expected)
        result = solver(builds[0] / "distrib" / "traffic.pcap", builds[0] / "distrib" / "controller-boot.log")
        expect_success(result, "reference solver with nondefault generation settings")
        require(expected in result.stdout, "nondefault build produced the wrong flag")
        print("PASS byte-identical temporary builds and nondefault seed/noise settings")
    print("All release checks passed. Existing evidence files were not modified.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT, help="existing generated output directory")
    parser.add_argument("--expected-flag", default=DEFAULT_FLAG)
    args = parser.parse_args()
    try:
        check(args.output_dir.resolve(), args.expected_flag)
    except (CheckError, OSError, ValueError, KeyError, zipfile.BadZipFile, zlib.error, subprocess.TimeoutExpired) as error:
        print(f"Release check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
