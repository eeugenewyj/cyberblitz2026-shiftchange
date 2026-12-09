# Shift Change

**Category:** Forensics

**Difficulty:** Medium

**Author:** @eeugenewyj

**Video Link:** https://youtu.be/sIJ82Y8rxd8

## Challenge description

The night shift insists the building controller did nothing unusual. The maintenance team disagrees: a confidential record disappeared from its queue, and an unscheduled reboot interrupted the only export they can account for.

The SOC preserved traffic from the controller network and recovered its boot log. Work out what left the building and reconstruct the missing maintenance record.

Players receive `traffic.pcap` and `controller-boot.log`. All timestamps are UTC. The challenge is solvable entirely offline; no hosted service or Docker deployment is required.

## Build and verify

Use Python 3.10 or newer. From the repository root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r .\src\requirements.txt
.\.venv\Scripts\python.exe .\src\generate.py
.\.venv\Scripts\python.exe .\sol\solve.py
.\.venv\Scripts\python.exe .\src\check_release.py
```

The configured default flag is:

```text
CYBLTZ2026{5HiF75HiF75HiF75HiF75HiF7CCC}
```

The generator embeds that value in the maintenance record before compression. To create an optional separate build with another flag, override it through an environment variable, regenerate the evidence, and verify the exact expected value:

```powershell
$env:SHIFTCHANGE_FLAG = 'CYBLTZ2026{alternative_flag}'
.\.venv\Scripts\python.exe .\src\generate.py --output-dir .\build\event --seed 482 --noise-count 180
.\.venv\Scripts\python.exe .\src\check_release.py --output-dir .\build\event --expected-flag $env:SHIFTCHANGE_FLAG
Remove-Item Env:\SHIFTCHANGE_FLAG
```

Keep alternative builds separate from the repository artifacts. An unset flag variable restores the configured default on the next build. `--flag-env NAME` selects another environment variable; `--output-dir PATH` writes an independent build under that directory.

## Repository layout

```text
src/
  generate.py            Offline evidence generator
  check_release.py       Packaging and reconstruction checks
  requirements.txt       Pinned Python dependency
  CHALLENGE.md           Source for the player briefing
distrib/
  CHALLENGE.md           Player briefing
  controller-boot.log    Player evidence
  traffic.pcap           Player evidence
sol/
  solve.py               Independent reference solver
  README.md              Solution writeup
private/
  manifest.json          Generated author-only answer and metadata; ignored
release/
  shiftchange-player.zip Generated player archive; ignored
```

Distribute only `release/shiftchange-player.zip`, or the three files in `distrib/`. The ZIP is built from an explicit three-file allowlist. Author scripts, solution files, and private metadata are excluded.

For the separate event build above, distribute `build/event/release/shiftchange-player.zip` or its `build/event/distrib/` files.

## Construction and checks

One zlib-compressed maintenance JSON record is divided into 12-byte chunks and encoded as Base32 DNS query labels. The export spans two controller boots. The compressed spool survives the reboot, while its local sequence counter resets to zero. Players must identify the controller, separate the boot sessions, remove repeated queries, and order fragments within each session before decompressing the complete record.

The capture includes unrelated DNS queries, health telemetry, another controller using the same archive domain, reordered fragments, and retries. The boot log supplies the session boundaries, codec, record length, and SHA-256 for verification.

The checker verifies packaging, independent record recovery, missing-fragment rejection, duplicate handling, counter collisions, and reproducible temporary builds. Use the same seed, flag, Python environment, and dependency versions to reproduce the evidence. Packet generation and solving are offline; [Scapy's PCAP tools](https://scapy.readthedocs.io/en/stable/usage.html#importing-and-exporting-data) write and read the capture.

Before an event, have someone solve the player ZIP without the author files to calibrate difficulty. This blind playtest is separate from the automated checks.

## Hints

1. The maintenance export and reboot refer to the same controller. Compare the log timestamps with the capture.
2. A sequence number identifies a fragment only within one boot. The same number can refer to different bytes after a reboot.
3. Extract archive queries, deduplicate and sort within each boot, decode each Base32 label, join both sessions, then decompress once with zlib. Check the recovered record against the logged digest.
