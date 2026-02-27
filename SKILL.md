---
name: pcap-deep-analysis
description: Deep packet capture forensics for IoT/NVR/DVR devices — temporal boot sequence analysis, DNS response code deep-dive, multi-device comparison, and root cause determination from frame-level timing. Use when analyzing pcapng files beyond basic statistics, when comparing normal vs abnormal device behavior, when investigating why a device fails to connect to specific services (P2P, TUTK, cloud), when the user mentions boot sequence, DNS failures, SERVFAIL, timing analysis, or device comparison. Also use when the user has already run analyze_nvr.py and needs deeper investigation, or when basic DNS query lists don't explain the problem.
---

# Deep Packet Capture Analysis

## Prerequisites

- TShark (`tshark` CLI)
- Python 3.7+ with `openpyxl` (`pip install openpyxl`)
- Input: `.pcapng` capture files
- Device IP address known

## Scripts

All scripts at `~/.claude/skills/pcap-deep-analysis/scripts/`.

| Script | Layer | Purpose |
|--------|-------|---------|
| `analyze_nvr.py` | L1 | Main CLI — filtering + analysis → CSVs + text report |
| `nvr_packet_analyzer.py` | L1 | Core analysis engine (imported by analyze_nvr.py) |
| `filter_packets.py` | L1 | Device-specific traffic extraction (90%+ size reduction) |
| `extract_device_data.py` | L2 | 7 tshark passes → structured JSON |
| `generate_single_report.py` | L2 | JSON → single-device Excel report |
| `generate_comparison.py` | L2 | 2× JSON → comparison Excel report |
| `excel_styles.py` | L2 | Shared styling module |

## Workflows

### Workflow 1: L1 Basic Analysis

Run when the user provides a pcapng file and wants initial triage.

```bash
python3 ~/.claude/skills/pcap-deep-analysis/scripts/analyze_nvr.py \
  -i <capture.pcapng> -d <device_ip> -m <model> --bidirectional
```

Add `-w whitelist.csv` if the user provides a whitelist.

Read the generated text report and CSVs. If the problem is obvious, stop here. Escalate to Workflow 2 when the report shows:
- Far fewer DNS domains than expected
- No TUTK/P2P connections despite valid device UID
- Hundreds of repeated DNS queries to a single domain

### Workflow 2: L2 Single-Device Deep Analysis

Run when L1 raised unanswered questions, or the user requests deep/temporal analysis.

```bash
# Step 1: Extract data from pcapng -> JSON
python3 ~/.claude/skills/pcap-deep-analysis/scripts/extract_device_data.py \
  --pcapng <capture.pcapng> \
  --device-ip <device_ip> \
  --model <model> \
  --output <output_dir>/device_data.json

# Step 2: Generate Excel report from JSON
python3 ~/.claude/skills/pcap-deep-analysis/scripts/generate_single_report.py \
  --data <output_dir>/device_data.json \
  --output <output_dir>/<model>_analysis_report.xlsx
```

Multiple capture files: pass `--pcapng file1.pcapng --pcapng file2.pcapng`.

After generating, open and analyze the Excel report. Apply Layer 2-5 analysis methods below as needed.

### Workflow 3: L2 Two-Device Comparison

Run when the user has captures from both a working and broken device.

```bash
# Extract both devices
python3 ~/.claude/skills/pcap-deep-analysis/scripts/extract_device_data.py \
  --pcapng <normal.pcapng> --device-ip <normal_ip> --model <normal_model> --output <normal_dir>/device_data.json

python3 ~/.claude/skills/pcap-deep-analysis/scripts/extract_device_data.py \
  --pcapng <broken.pcapng> --device-ip <broken_ip> --model <broken_model> --output <broken_dir>/device_data.json

# Generate comparison report
python3 ~/.claude/skills/pcap-deep-analysis/scripts/generate_comparison.py \
  --normal <normal_dir>/device_data.json \
  --broken <broken_dir>/device_data.json \
  --output <broken_dir>/comparison_report.xlsx
```

After generating, analyze the comparison Excel. Focus on domains queried by the normal device but absent from the broken device — these indicate entire firmware code paths that never execute.

## Analysis Layers (Reference)

### Layer 1: Basic Analysis

```bash
python3 ~/.claude/skills/pcap-deep-analysis/scripts/analyze_nvr.py \
  -i <capture.pcapng> -d <device_ip> -m <model> --bidirectional
```

Read the generated text report and CSVs. Proceed to Layer 2+ when basic analysis shows anomalies that need deeper investigation.

### Layer 2: Temporal Boot Sequence Reconstruction

Extract the complete chronological timeline of the device's first actions after boot.

**Step 1**: Extract ALL device packets ordered by time:
```bash
tshark -r <file> \
  -Y "ip.src==<device_ip> or ip.dst==<device_ip>" \
  -T fields \
  -e frame.time_relative -e frame.time -e ip.src -e ip.dst \
  -e _ws.col.Protocol -e dns.qry.name -e dns.flags.response \
  -e dns.flags.rcode -e dns.a -e icmp.type -e tcp.dstport -e udp.dstport
```

**Step 2**: Identify phases by timing gaps:
- **Phase A** (0~5s): First DNS queries — service initialization order
- **Phase B** (5~30s): UDP/TCP connections — which services connected
- **Phase C** (30s+): Steady-state — keepalive intervals and retry cycles

**Step 3**: Look for "dead silence" gaps (periods with ZERO packets):
- Synchronous blocking (firmware waiting for a response)
- Sleep/retry loops
- Failed initialization causing code path to stall

A gap of >1 second between a DNS response and the next outbound packet is a strong indicator of synchronous blocking logic.

### Layer 3: DNS Response Code Deep-Dive

Extract and classify every DNS response:

```bash
tshark -r <file> \
  -Y "dns.flags.response==1 and ip.dst==<device_ip>" \
  -T fields -e dns.qry.name -e dns.flags.rcode -e dns.a -e dns.count.answers
```

Rcode classification:

| Rcode | Name | Meaning | Implication |
|-------|------|---------|-------------|
| 0 | NOERROR | Success | Check answer count. If 0 answers: domain exists but no A record configured |
| 1 | FORMERR | Format error | Client sent malformed query |
| 2 | SERVFAIL | Server failure | DNS server cannot resolve — NS records broken or domain not properly delegated |
| 3 | NXDOMAIN | Domain doesn't exist | Domain not registered or typo in config |
| 5 | REFUSED | Query refused | DNS server policy rejection |

Critical distinction: NOERROR with 0 answers vs SERVFAIL — both result in "no IP" but causes differ completely. NOERROR+empty = domain zone exists but A record removed. SERVFAIL = DNS infrastructure itself is broken.

### Layer 4: Multi-Device Comparison

Compare captures from a working device and a broken device (same firmware baseline).

**Step 1**: Extract unique DNS domains from each:
```bash
tshark -r <file> \
  -Y "dns.qry.name and (ip.src==<device_ip> or ip.dst==<device_ip>)" \
  -T fields -e dns.qry.name | sort -u
```

**Step 2**: Build a comparison table:
- Which domains each device queries
- DNS response codes for shared domains
- Which domains are MISSING from the broken device

**Step 3**: Compare boot timing:
- Extract the first N outbound packets from each device
- Align by event type (first DNS query, first TCP SYN, etc.)
- Look for timing differences indicating different code paths

### Layer 5: Frame-Level Root Cause Determination

Use precise inter-frame timing to distinguish:

1. **Async/parallel init**: Multiple DNS queries sent within <10ms of each other without waiting for responses.
2. **Synchronous sequential init**: DNS queries spaced by the response time of the previous query. Pattern: Query A → Response A (Xms) → Query B.
3. **Blocking-on-failure**: Query → Error Response → LONG GAP (seconds) → Retry same query. The gap with NO other activity proves the code bails out of the init function.

Key measurements:
- Time between sending Query A and sending Query B (inter-query gap)
- Time between receiving Response A and sending Query B (post-response gap)
- Time between receiving an error response and ANY next packet (dead-silence duration)

Timing pattern → pseudocode inference:

| Pattern | Likely Code |
|---------|-------------|
| Query A, Query B sent <10ms apart | `dns_query_async(A); dns_query_async(B);` |
| Query A, Response A (50ms), Query B | `ip = dns_resolve(A); /* proceeds */ dns_resolve(B);` |
| Query A, Error Response (500ms), 5s silence, Query A retry | `if (dns_resolve(A) != OK) { sleep(5); goto retry; }` |

## TUTK/P2P Specific Checks

For devices using ThroughTek TUTK P2P platform:

```bash
# DNS queries for TUTK infrastructure
tshark -r <file> -Y 'dns.qry.name contains "tutk" or dns.qry.name contains "iotc" or dns.qry.name contains "kalay" or dns.qry.name contains "p2p"' -T fields -e dns.qry.name | sort -u

# TUTK master server connections (UDP 10240)
tshark -r <file> -Y "udp.dstport==10240 and ip.src==<device_ip>" -T fields -e ip.dst | sort -u

# STUN/TURN NAT traversal (UDP 3478)
tshark -r <file> -Y "udp.dstport==3478 and ip.src==<device_ip>" -T fields -e ip.dst | sort -u
```

Common TUTK domains:
- `gm.iotcplatform.com` — global P2P master
- `cm.kalay.net.cn` — China/Kalay P2P master
- `m*.iotcplatform.com` — regional masters

## Excel Report Generation

Read `references/excel_report_guide.md` for template structure and openpyxl patterns.

**Single-device sheets:**
1. Summary (device info + key findings with PASS/FAIL/WARN status)
2. Chronological Timeline (phased: boot, steady-state, cycles)
3. DNS Queries (domain, count, rcode, resolved IPs, purpose, risk)
4. External Connections (IP, protocol, port, domain, service, direction)

**Comparison sheets (additional):**
5. Boot Sequence Comparison (side-by-side timing)
6. DNS Domain Comparison (queried-by-A vs queried-by-B matrix)
7. Root Cause Analysis (evidence table + hypothesis ranking + recommended actions)

## Common Root Cause Patterns

1. **Synchronous DNS blocking**: One failed DNS query blocks all subsequent service initialization. Fix: make each service init independent.
2. **Domain migration incomplete**: Server config changed but DNS records not updated. Shows as SERVFAIL or NOERROR with empty A records.
3. **Config overwrite**: Changing one service domain accidentally removes other domain entries. Shows as domains present in working device but absent from broken device.
4. **DNS cache poisoning / NXDOMAIN caching**: Device caches a negative DNS result and never retries. Shows as initial failure followed by permanent absence of queries.
5. **Firewall/NAT blocking**: DNS resolves but TCP/UDP connections fail silently. Shows as successful DNS followed by repeated SYN with no SYN-ACK.

---

For human-readable usage examples and workflow guidance, see [README.md](README.md).
