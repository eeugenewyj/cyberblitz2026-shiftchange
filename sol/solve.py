#!/usr/bin/env python3
"""Reference solver for Shift Change; reads only the released evidence files."""

from __future__ import annotations

import argparse
import base64
import binascii
from bisect import bisect_right
from dataclasses import dataclass
from datetime import datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shlex
import sys
import zlib

from scapy.all import DNS, DNSQR, IP, UDP, PcapReader
from scapy.error import Scapy_Exception


class EvidenceError(ValueError):
    """The released evidence is incomplete or internally inconsistent."""


@dataclass(frozen=True)
class Boot:
    timestamp: float
    boot_id: str
    ip: str


@dataclass(frozen=True)
class Spool:
    controller: str
    record: str
    route: str
    chunk_bytes: int
    expected_bytes: int
    expected_sha256: str
    boots: tuple[Boot, ...]


def read_log(path: Path) -> Spool:
    events: list[tuple[float, str, dict[str, str]]] = []
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(maxsplit=2)
        if len(parts) != 3:
            raise EvidenceError(f"log line {line_number}: expected timestamp, event and fields")
        timestamp_text, event, fields_text = parts
        if not timestamp_text.endswith("Z"):
            raise EvidenceError(f"log line {line_number}: timestamp must be UTC with a Z suffix")
        try:
            timestamp = datetime.fromisoformat(timestamp_text[:-1] + "+00:00").timestamp()
            fields: dict[str, str] = {}
            for item in shlex.split(fields_text):
                if "=" not in item:
                    continue
                key, value = item.split("=", 1)
                if key in fields:
                    raise ValueError(f"duplicate field {key}")
                fields[key] = value
        except ValueError as exc:
            raise EvidenceError(f"log line {line_number}: {exc}") from exc
        events.append((timestamp, event, fields))

    openings = [fields for _, event, fields in events if event == "SPOOL_OPEN"]
    if len(openings) != 1:
        raise EvidenceError(f"expected one SPOOL_OPEN event, found {len(openings)}")
    opening = openings[0]
    try:
        controller, record = opening["controller"], opening["record"]
        route = opening["route"].lower().rstrip(".")
        chunk_bytes = int(opening["chunk_bytes"])
        if opening["codec"] != "base32+zlib" or opening["counter_scope"] != "boot":
            raise EvidenceError("unsupported spool codec or counter scope")
        if not 1 <= chunk_bytes <= 39:
            raise EvidenceError("chunk size does not fit one Base32 DNS label")
        if not route or any(not label for label in route.split(".")):
            raise EvidenceError("invalid spool route")
        digests = [
            fields for _, event, fields in events
            if event == "SPOOL_DIGEST"
            and fields.get("controller") == controller
            and fields.get("record") == record
        ]
        if len(digests) != 1:
            raise EvidenceError(f"expected one matching SPOOL_DIGEST event, found {len(digests)}")
        expected_bytes = int(digests[0]["bytes"])
        expected_sha256 = digests[0]["sha256"].lower()
        if not 1 <= expected_bytes <= 16 * 1024 * 1024:
            raise EvidenceError("unreasonable expected record size")
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
            raise EvidenceError("invalid record SHA-256 in log")
        boots = []
        for timestamp, event, fields in events:
            if event == "BOOT" and fields.get("controller") == controller:
                boots.append(Boot(timestamp, fields["boot_id"], str(ipaddress.IPv4Address(fields["ip"]))))
    except (KeyError, ValueError) as exc:
        if isinstance(exc, EvidenceError):
            raise
        raise EvidenceError(f"invalid or missing spool metadata: {exc}") from exc

    boots.sort(key=lambda boot: boot.timestamp)
    if len(boots) != 2:
        raise EvidenceError(f"expected two boot sessions for {controller}, found {len(boots)}")
    if len({boot.timestamp for boot in boots}) != len(boots):
        raise EvidenceError("boot timestamps overlap")
    if len({boot.boot_id for boot in boots}) != len(boots):
        raise EvidenceError("boot identifiers are not unique")
    return Spool(controller, record, route, chunk_bytes, expected_bytes, expected_sha256, tuple(boots))


def recover(pcap_path: Path, log_path: Path) -> tuple[bytes, dict, dict]:
    spool = read_log(log_path)
    boot_times = [boot.timestamp for boot in spool.boots]
    controller_ips = {boot.ip for boot in spool.boots}
    chunks: list[dict[int, bytes]] = [{} for _ in spool.boots]
    duplicates = 0
    matching_queries = 0
    packet_count = 0
    suffix = "." + spool.route
    with PcapReader(str(pcap_path)) as capture:
        for packet in capture:
            packet_count += 1
            if IP not in packet or UDP not in packet or DNS not in packet or DNSQR not in packet:
                continue
            if packet[IP].src not in controller_ips or int(packet[UDP].dport) != 53 or int(packet[DNS].qr) != 0:
                continue
            try:
                qname = packet[DNSQR].qname.decode("ascii").lower().rstrip(".")
            except UnicodeDecodeError:
                continue
            if not qname.endswith(suffix):
                continue
            labels = qname[:-len(suffix)].split(".")
            if len(labels) != 2 or not re.fullmatch(r"[0-9a-f]{4}", labels[0]):
                raise EvidenceError(f"packet {packet_count}: malformed archive query")
            sequence = int(labels[0], 16)
            encoded = labels[1]
            if not re.fullmatch(r"[a-z2-7]+", encoded):
                raise EvidenceError(f"packet {packet_count}: invalid Base32 label")
            try:
                data = base64.b32decode(encoded.upper() + "=" * (-len(encoded) % 8))
            except binascii.Error as exc:
                raise EvidenceError(f"packet {packet_count}: invalid Base32 data") from exc
            if not 1 <= len(data) <= spool.chunk_bytes:
                raise EvidenceError(f"packet {packet_count}: invalid chunk size {len(data)}")
            boot_index = bisect_right(boot_times, float(packet.time)) - 1
            if boot_index < 0:
                raise EvidenceError(f"packet {packet_count}: archive query precedes the first boot")
            boot = spool.boots[boot_index]
            if packet[IP].src != boot.ip:
                raise EvidenceError(f"packet {packet_count}: source IP does not match its boot session")
            matching_queries += 1
            previous = chunks[boot_index].get(sequence)
            if previous is not None:
                if previous != data:
                    raise EvidenceError(f"conflicting fragment {sequence:04x} in boot {boot.boot_id}")
                duplicates += 1
            else:
                chunks[boot_index][sequence] = data

    compressed_parts = []
    for boot, session in zip(spool.boots, chunks):
        if not session:
            raise EvidenceError(f"no archive fragments for boot {boot.boot_id}")
        missing = set(range(max(session) + 1)) - session.keys()
        if missing:
            examples = ", ".join(f"{value:04x}" for value in sorted(missing)[:8])
            raise EvidenceError(f"missing fragments in boot {boot.boot_id}: {examples}")
        compressed_parts.extend(session[index] for index in range(max(session) + 1))
    compressed = b"".join(compressed_parts)
    decoder = zlib.decompressobj()
    try:
        recovered = decoder.decompress(compressed, spool.expected_bytes + 1)
    except zlib.error as exc:
        raise EvidenceError(f"invalid compressed record: {exc}") from exc
    if not decoder.eof or decoder.unconsumed_tail:
        raise EvidenceError("compressed record is incomplete or exceeds the logged length")
    if decoder.unused_data:
        raise EvidenceError("unexpected data follows the compressed record")
    if len(recovered) != spool.expected_bytes:
        raise EvidenceError(f"record length mismatch: expected {spool.expected_bytes}, recovered {len(recovered)}")
    actual_sha256 = hashlib.sha256(recovered).hexdigest()
    if actual_sha256 != spool.expected_sha256:
        raise EvidenceError("record SHA-256 does not match the boot log")
    try:
        record = json.loads(recovered)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"recovered record is not valid JSON: {exc}") from exc
    if not isinstance(record, dict) or not isinstance(record.get("service_credential"), str):
        raise EvidenceError("recovered JSON record has no string service_credential field")
    stats = {
        "packets": packet_count,
        "archive_queries": matching_queries,
        "duplicate_queries": duplicates,
        "sessions": [{"boot_id": boot.boot_id, "chunks": len(session)} for boot, session in zip(spool.boots, chunks)],
        "compressed_bytes": len(compressed),
        "recovered_bytes": len(recovered),
        "sha256": actual_sha256,
    }
    return recovered, record, stats


def main() -> int:
    public_dir = Path(__file__).resolve().parents[1] / "distrib"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, default=public_dir / "traffic.pcap")
    parser.add_argument("--log", type=Path, default=public_dir / "controller-boot.log")
    parser.add_argument("--output", type=Path, help="write the verified maintenance record as JSON")
    args = parser.parse_args()
    try:
        raw, record, stats = recover(args.pcap, args.log)
        if args.output:
            args.output.write_bytes(raw)
    except (EvidenceError, OSError, Scapy_Exception) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Verified SHA-256: {stats['sha256']}")
    print(f"Read {stats['packets']} packets; recovered {stats['recovered_bytes']} bytes "
          f"from {stats['archive_queries']} archive queries ({stats['duplicate_queries']} duplicates).")
    for session in stats["sessions"]:
        print(f"Boot {session['boot_id']}: {session['chunks']} unique chunks")
    print(record["service_credential"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
