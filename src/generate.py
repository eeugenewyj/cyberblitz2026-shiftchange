"""Generate Shift Change evidence entirely offline; no network traffic is sent."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import random
import sys
import zipfile
import zlib

from scapy.all import DNS, DNSQR, DNSRR, Ether, ICMP, IP, Raw, UDP, wrpcap


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FLAG = "CYBLTZ2026{5HiF75HiF75HiF75HiF75HiF7CCC}"
CONTROLLER = "10.24.8.42"
RESOLVER = "10.24.8.53"
OTHER_CONTROLLER = "10.24.8.77"
ROUTE = "archive.sync.facility.test"
CHUNK_BYTES = 12
MACS = {
    CONTROLLER: "02:00:00:24:08:42",
    RESOLVER: "02:00:00:24:08:53",
    OTHER_CONTROLLER: "02:00:00:24:08:77",
    "10.24.8.1": "02:00:00:24:08:01",
    "10.24.8.19": "02:00:00:24:08:19",
}


def timestamp(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


CAPTURE_START = timestamp("2026-11-08T03:59:10Z")
BOOT_ONE = timestamp("2026-11-08T03:59:00Z")
BOOT_TWO = timestamp("2026-11-08T04:01:00Z")
SESSION_STARTS = [timestamp("2026-11-08T04:00:00Z"), BOOT_TWO + 10]


class Capture:
    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.packets: list = []
        self.ip_id = 1

    def add(self, source: str, destination: str, body, when: float) -> None:
        packet = (
            Ether(src=MACS[source], dst=MACS[destination])
            / IP(src=source, dst=destination, id=self.ip_id, ttl=64)
            / body
        )
        self.ip_id += 1
        packet.time = when
        self.packets.append(packet)

    def dns(self, source: str, name: str, when: float, *, answer: str = "192.0.2.80") -> None:
        query_id = self.rng.randrange(65536)
        source_port = self.rng.randrange(40000, 60000)
        question = DNSQR(qname=name, qtype="A")
        self.add(
            source, RESOLVER,
            UDP(sport=source_port, dport=53) / DNS(id=query_id, rd=1, qd=question),
            when,
        )
        self.add(
            RESOLVER, source,
            UDP(sport=53, dport=source_port)
            / DNS(id=query_id, qr=1, rd=1, ra=1, qd=question.copy(),
                  an=DNSRR(rrname=name, type="A", ttl=30, rdata=answer)),
            when + 0.012,
        )

    def ping(self, source: str, when: float, sequence: int) -> None:
        payload = bytes(range(16, 48))
        self.add(source, "10.24.8.1", ICMP(type=8, id=0x482, seq=sequence) / Raw(payload), when)
        self.add("10.24.8.1", source, ICMP(type=0, id=0x482, seq=sequence) / Raw(payload), when + 0.003)


def encode_chunk(sequence: int, payload: bytes, route: str = ROUTE) -> str:
    label = base64.b32encode(payload).decode("ascii").rstrip("=").lower()
    return f"{sequence:04x}.{label}.{route}."


def maintenance_record(flag: str) -> bytes:
    record = {
        "record_id": "mnt-482",
        "controller": "ctrl-07",
        "classification": "maintenance-private",
        "shift": "2026-11-08/night",
        "cabinet": "C4",
        "work_orders": [
            {"id": "WO-1872", "action": "inspect chilled-water actuator", "status": "complete"},
            {"id": "WO-1875", "action": "replace loading-bay position sensor", "status": "pending"},
            {"id": "WO-1881", "action": "verify watchdog after power transfer", "status": "complete"},
        ],
        "handover": "Rotate the service credential after the morning inspection.",
        "service_credential": flag,
    }
    return (json.dumps(record, indent=2, ensure_ascii=True) + "\n").encode("utf-8")


def add_target(capture: Capture, chunks: list[bytes]) -> list[dict]:
    split = (len(chunks) + 1) // 2
    sessions = [chunks[:split], chunks[split:]]
    details = []
    for boot_index, session in enumerate(sessions):
        # UDP observations are deliberately out of order within small windows.
        order = []
        for offset in range(0, len(session), 4):
            block = list(range(offset, min(offset + 4, len(session))))
            if len(block) > 1:
                block = block[1:] + block[:1]
            order.extend(block)
        start = SESSION_STARTS[boot_index]
        for slot, sequence in enumerate(order):
            capture.dns(CONTROLLER, encode_chunk(sequence, session[sequence]), start + slot * 0.65)
        # Application retries use fresh DNS transaction IDs; the chunk identity is unchanged.
        for retry, sequence in enumerate([0, len(session) // 2]):
            capture.dns(CONTROLLER, encode_chunk(sequence, session[sequence]),
                        start + len(session) * 0.65 + 1 + retry * 0.4)
        details.append({
            "boot_id": f"8ac1000{boot_index + 1}",
            "chunks": len(session),
            "retries": 2,
            "first_query_utc": datetime.fromtimestamp(start, timezone.utc).isoformat(),
        })
    return details


def add_noise(capture: Capture, count: int) -> None:
    rng = capture.rng
    names = ["ntp.facility.test", "inventory.facility.test", "updates.facility.test",
             "portal.facility.test", "sensor-hub.facility.test"]
    sources = [CONTROLLER, OTHER_CONTROLLER, "10.24.8.19"]
    for index in range(count):
        when = CAPTURE_START + rng.uniform(0, 195)
        capture.dns(rng.choice(sources), rng.choice(names) + ".", when)
        if index % 3 == 0:
            capture.ping(rng.choice(sources), when + 0.1, index)
    for boot_index, start in enumerate(SESSION_STARTS):
        for sequence in range(12):
            health = json.dumps({"temp": 21 + sequence % 3, "fan": "ok"}, separators=(",", ":")).encode()
            capture.dns(CONTROLLER, encode_chunk(sequence, health, "health.sync.facility.test"),
                        start - 4 + sequence * 0.9)
        # A second controller uses the same archive route and overlapping counters.
        decoy = zlib.compress(json.dumps({
            "controller": "ctrl-12", "kind": "routine-status", "boot": boot_index,
            "doors": "closed", "battery": 97,
        }, separators=(",", ":")).encode())
        for sequence, offset in enumerate(range(0, len(decoy), CHUNK_BYTES)):
            capture.dns(OTHER_CONTROLLER, encode_chunk(sequence, decoy[offset:offset + CHUNK_BYTES]),
                        start + 0.15 + sequence * 0.8)


def make_log(record: bytes) -> str:
    digest = hashlib.sha256(record).hexdigest()
    return "\n".join([
        "# Recovered controller supervisor log. All timestamps are UTC.",
        "2026-11-08T03:58:55Z BOOT controller=ctrl-12 ip=10.24.8.77 boot_id=99120001 reason=scheduled",
        "2026-11-08T03:59:00Z BOOT controller=ctrl-07 ip=10.24.8.42 boot_id=8ac10001 reason=scheduled",
        "2026-11-08T03:59:02Z NETWORK controller=ctrl-07 resolver=10.24.8.53",
        "2026-11-08T03:59:04Z SPOOL_OPEN controller=ctrl-07 record=mnt-482 route=archive.sync.facility.test codec=base32+zlib chunk_bytes=12 counter_scope=boot",
        f"2026-11-08T03:59:05Z SPOOL_DIGEST controller=ctrl-07 record=mnt-482 bytes={len(record)} sha256={digest}",
        "2026-11-08T04:00:00Z SPOOL_TX controller=ctrl-07 record=mnt-482 counter=0000",
        "2026-11-08T04:00:48Z WATCHDOG controller=ctrl-07 event=unexpected-restart spool=persistent",
        "2026-11-08T04:01:00Z BOOT controller=ctrl-07 ip=10.24.8.42 boot_id=8ac10002 reason=watchdog",
        "2026-11-08T04:01:02Z NETWORK controller=ctrl-07 resolver=10.24.8.53",
        "2026-11-08T04:01:04Z SPOOL_RESUME controller=ctrl-07 record=mnt-482 counter=0000 spool_cursor=retained compressor=resume",
        "2026-11-08T04:02:00Z SPOOL_CLOSE controller=ctrl-07 record=mnt-482 status=acknowledged",
        "",
    ])


def player_zip(public: Path, destination: Path) -> None:
    # Explicit allowlist prevents author solutions and manifests entering the release.
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name in ["CHALLENGE.md", "controller-boot.log", "traffic.pcap"]:
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 8, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, (public / name).read_bytes(), compresslevel=9)


def build(output: Path, seed: int, flag: str, noise_count: int) -> dict:
    if not 1 <= len(flag) <= 256 or not flag.isascii() or any(ord(c) < 32 or ord(c) > 126 for c in flag):
        raise ValueError("flag must contain 1-256 printable ASCII characters")
    if not 0 <= noise_count <= 10000:
        raise ValueError("noise-count must be between 0 and 10000")
    public, private, release = [output / name for name in ("distrib", "private", "release")]
    for directory in (public, private, release):
        directory.mkdir(parents=True, exist_ok=True)
    record = maintenance_record(flag)
    compressed = zlib.compress(record, level=9)
    chunks = [compressed[i:i + CHUNK_BYTES] for i in range(0, len(compressed), CHUNK_BYTES)]
    capture = Capture(random.Random(seed))
    sessions = add_target(capture, chunks)
    add_noise(capture, noise_count)
    capture.packets.sort(key=lambda packet: float(packet.time))
    wrpcap(str(public / "traffic.pcap"), capture.packets, endianness="<")
    (public / "controller-boot.log").write_bytes(make_log(record).encode("utf-8"))
    (public / "CHALLENGE.md").write_bytes((ROOT / "src" / "CHALLENGE.md").read_bytes())
    manifest = {
        "title": "Shift Change", "seed": seed, "flag": flag,
        "record_sha256": hashlib.sha256(record).hexdigest(),
        "record_bytes": len(record), "compressed_bytes": len(compressed),
        "packet_count": len(capture.packets), "noise_count": noise_count,
        "sessions": sessions,
        "distrib_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in sorted(public.iterdir()) if path.is_file()},
    }
    (private / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    player_zip(public, release / "shiftchange-player.zip")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT)
    parser.add_argument("--seed", type=int, default=482)
    parser.add_argument("--flag-env", default="SHIFTCHANGE_FLAG", help="environment variable containing the flag")
    parser.add_argument("--noise-count", type=int, default=180)
    args = parser.parse_args()
    try:
        manifest = build(args.output_dir.resolve(), args.seed, os.environ.get(args.flag_env, DEFAULT_FLAG), args.noise_count)
    except (OSError, ValueError) as error:
        print(f"Generation failed: {error}", file=sys.stderr)
        return 1
    print(f"Generated {manifest['packet_count']} packets across 2 boot sessions.")
    print(f"Player package: {args.output_dir.resolve() / 'release' / 'shiftchange-player.zip'}")
    print("Author-only answers and hashes: private/manifest.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
