# Shift Change — solution writeup

The controller exported one compressed record across a reboot. Its persistent spool continued from the saved position, but the DNS fragment sequence counter restarted at zero. Treating a sequence number as globally unique loses data.

## 1. Identify the controller and sessions

Read `distrib/controller-boot.log`. The target spool is `mnt-482` on controller `ctrl-07`, whose address is `10.24.8.42`. Its archive route is `archive.sync.facility.test`.

The target controller has two boots on **2026-11-08**, with UTC boundaries:

| Boot ID | Start |
|---|---|
| `8ac10001` | `03:59:00Z` |
| `8ac10002` | `04:01:00Z` |

`SPOOL_OPEN` identifies the `base32+zlib` codec, 12-byte chunk size, and boot-scoped counter. `SPOOL_RESUME` confirms that the same record continues after the reboot. `SPOOL_DIGEST` gives the uncompressed byte length and SHA-256 needed to verify recovery.

The log also mentions another controller. Filter by the target address as well as the domain.

## 2. Extract archive queries

Open `distrib/traffic.pcap` in Wireshark and apply:

```text
ip.src == 10.24.8.42 && udp.dstport == 53 && dns.flags.response == 0 && dns.qry.name contains ".archive.sync.facility.test"
```

The query names have this format:

```text
<four-hex-digit-sequence>.<unpadded-base32-chunk>.archive.sync.facility.test
```

Keep queries rather than responses; DNS replies repeat the original question. Other hosts and the `health.sync.facility.test` route carry unrelated data.

Assign each query to the most recent target `BOOT` event preceding its capture timestamp. The first session ends when the second begins. Wireshark can display packet times in UTC to make this comparison easier.

## 3. Reconstruct the compressed stream

Within each boot session:

1. Parse the first label as a hexadecimal sequence number.
2. Decode the second label separately as Base32, restoring `=` padding to a multiple of eight characters as needed. DNS names are case-insensitive, so uppercase the label before decoding if the decoder requires it.
3. Deduplicate by `(boot ID, sequence number)`. Repeated payloads are retries; conflicting payloads within one boot indicate an error.
4. Check that the sequence numbers are contiguous from zero, then sort numerically.

Concatenate the decoded bytes from boot `8ac10001`, followed by those from `8ac10002`. Decompress the joined stream **once** with zlib. The second session is a continuation, not a separate compressed file.

Sorting by packet order fails because some observations are reordered. Globally merging sequence numbers also fails because the two boots reuse the same numbers for different chunks.

## 4. Verify the record and recover the flag

Compare the decompressed byte length and SHA-256 with `SPOOL_DIGEST`. Parse the verified JSON record and read its `service_credential` field.

The configured repository build recovers:

```text
CYBLTZ2026{5HiF75HiF75HiF75HiF75HiF7CCC}
```

Alternative builds can contain a different flag; the reconstruction method is unchanged.

## Run the reference solver

From the repository root after installing `src/requirements.txt`:

```powershell
.\.venv\Scripts\python.exe .\sol\solve.py
```

The solver reads only the distributed evidence. It prints the digest, fragment statistics, and verified credential. To write the reconstructed JSON into the ignored author directory:

```powershell
.\.venv\Scripts\python.exe .\sol\solve.py --output .\private\recovered-record.json
```

For evidence extracted elsewhere, supply `--pcap PATH` and `--log PATH`. The solver rejects conflicting or missing fragments, incomplete or trailing compressed data, and failed record integrity checks.
