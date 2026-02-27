# Deep Packet Capture Analysis — pcap-deep-analysis

A Claude Code skill for multi-layer network forensics on IoT/NVR/DVR device packet captures. It identifies root causes of connectivity failures by going beyond basic packet statistics into temporal analysis, DNS response code interpretation, and cross-device behavioral comparison.

## What Problems This Solves

- **"Why won't my NVR connect to P2P?"** — Traces the boot sequence frame-by-frame to find where initialization stalls (e.g., a blocking DNS failure that prevents all downstream services from starting).
- **"This device used to work, now it doesn't"** — Compares captures from a working device and a broken device to pinpoint missing DNS queries, absent code paths, or changed server infrastructure.
- **"The basic analysis shows DNS failures but doesn't explain the impact"** — Classifies DNS response codes (SERVFAIL vs NOERROR-with-no-answers) to distinguish broken DNS infrastructure from decommissioned servers.

## Prerequisites

| Requirement | Install |
|-------------|---------|
| TShark (Wireshark CLI) | `brew install wireshark` (macOS) / `sudo apt-get install tshark` (Linux) |
| Python 3.7+ | System default or `brew install python3` |
| openpyxl | `pip install openpyxl` |

## Scripts

All scripts live in `~/.claude/skills/pcap-deep-analysis/scripts/`.

| Script | Layer | Purpose | Input | Output |
|--------|-------|---------|-------|--------|
| `analyze_nvr.py` | L1 | Main CLI — orchestrates filtering + analysis | `.pcapng`, device IP, model | CSVs + text report |
| `nvr_packet_analyzer.py` | L1 | Core analysis engine (imported by above) | — | — |
| `filter_packets.py` | L1 | Extracts device-specific traffic (90%+ size reduction) | `.pcapng`, device IP | Filtered `.pcapng` |
| `extract_device_data.py` | L2 | Runs 7 tshark passes for deep extraction | `.pcapng`, device IP, model | Structured JSON |
| `generate_single_report.py` | L2 | Single-device Excel report from JSON | JSON | `.xlsx` |
| `generate_comparison.py` | L2 | Two-device comparison Excel report | 2× JSON | `.xlsx` |
| `excel_styles.py` | L2 | Shared styling module (colors, fonts, helpers) | — | — |

## Workflow 1: Triage → Deep-Dive (Layer 1 → Layer 2)

Use this when you have a single device capture and don't yet know what's wrong. Start with a quick scan; escalate only if the basic report raises questions it can't answer.

### Step 1 — Layer 1 quick scan (seconds)

```bash
SCRIPTS=~/.claude/skills/pcap-deep-analysis/scripts

python3 $SCRIPTS/analyze_nvr.py \
  -i BTN8-8_capture.pcapng \
  -d 192.168.8.109 \
  -m BTN8-8 \
  --bidirectional
```

This outputs CSVs and a text report to `output/BTN8-8/`. Read `BTN8-8_192_168_8_109_analysis_report.txt`. Typical findings that warrant escalation to Layer 2:

- Far fewer DNS domains than expected (e.g., 3 instead of 7)
- No TUTK/P2P connections despite a valid device UID
- Hundreds of repeated DNS queries to a single domain

### Step 2 — Layer 2 deep analysis (structured JSON + Excel)

```bash
# Extract data (runs 7 tshark passes)
python3 $SCRIPTS/extract_device_data.py \
  --pcapng BTN8-8_capture.pcapng \
  --device-ip 192.168.8.109 \
  --model BTN8-8 \
  --output output/BTN8-8/device_data.json

# Generate Excel report
python3 $SCRIPTS/generate_single_report.py \
  --data output/BTN8-8/device_data.json \
  --output output/BTN8-8/BTN8-8_analysis_report.xlsx
```

The Excel report adds what the text report cannot:

- **DNS response codes** — SERVFAIL vs NOERROR with 0 answers look identical in basic output but have completely different root causes
- **Boot sequence timeline** with millisecond-level inter-frame timing
- **TUTK/P2P keyword verification** across the entire capture
- **Color-coded PASS/FAIL/WARN** status per finding

## Workflow 2: Two-Device Comparison (Layer 2 direct)

Use this when you already have captures from a working device and a broken device (same firmware baseline). Skip Layer 1 — go straight to structured extraction and comparison.

```bash
SCRIPTS=~/.claude/skills/pcap-deep-analysis/scripts

# ---- Extract both devices ----
# Normal device (supports multiple capture files merged)
python3 $SCRIPTS/extract_device_data.py \
  --pcapng WNVR_outbound_1230.pcapng \
  --pcapng WNVR_inbound_1305.pcapng \
  --pcapng WNVR_outbound_1320.pcapng \
  --device-ip 192.168.0.125 \
  --model WNVR-C20-8 \
  --output output/WNVR-C20-8/device_data.json

# Broken device
python3 $SCRIPTS/extract_device_data.py \
  --pcapng NVR_Internet_OutInBound.pcapng \
  --device-ip 192.168.50.116 \
  --model NVR-IC8-8 \
  --output output/NVR-IC8-8/device_data.json

# ---- Generate comparison report ----
python3 $SCRIPTS/generate_comparison.py \
  --normal output/WNVR-C20-8/device_data.json \
  --broken output/NVR-IC8-8/device_data.json \
  --output output/NVR-IC8-8/comparison_report.xlsx
```

### Comparison Excel Sheets

| Sheet | What it shows |
|-------|---------------|
| Executive Summary | All metrics side-by-side (DNS domains, TUTK servers, STUN, TCP) |
| DNS Domain Comparison | Domain matrix — who queried what, with rcode results and color coding |
| Boot Sequence Comparison | Init steps aligned side-by-side with timing |
| TUTK P2P Verification | Keyword + port checks for both devices |
| Normal Device Connections | Full connection map of the reference device |
| Broken Device Timeline | Chronological activity log of the broken device |
| Root Cause Analysis | Evidence chain, ranked hypotheses, recommended actions |

**Key insight**: The strongest signal in comparison analysis is domains queried by the normal device but completely absent from the broken device. These indicate entire firmware code paths that never execute.

## Output Files

### Layer 1 (CSVs + Text)

All outputs go to `output/<model>/`:

| File | Contents |
|------|----------|
| `filtered_<ip>.pcapng` | Cached filtered packets (reused on subsequent runs) |
| `<model>_<ip>_ip_conversations.csv` | IP traffic summary |
| `<model>_<ip>_dns_requests.csv` | DNS queries |
| `<model>_<ip>_ip_domain_mapping.csv` | IP-to-domain mappings |
| `<model>_<ip>_whitelist_matches.csv` | Whitelist compliance (if `-w` provided) |
| `<model>_<ip>_analysis_report.txt` | Comprehensive text report |

### Layer 2 (JSON + Excel)

| File | Contents |
|------|----------|
| `device_data.json` | Structured extraction (timeline, DNS, TUTK, TCP) |
| `*_analysis_report.xlsx` | Single-device Excel report |
| `comparison_report.xlsx` | Two-device comparison Excel report |

## Analysis Layers

- **Layer 1 — Basic Analysis**: Quick triage via CSV + text report. Identifies cloud services, DNS queries, suspicious connections, and whitelist compliance.
- **Layer 2 — Temporal Boot Sequence**: Reconstructs the device's chronological startup timeline with millisecond precision to reveal initialization dependencies.
- **Layer 3 — DNS Response Code Deep-Dive**: Classifies every DNS response by rcode to distinguish infrastructure failures (SERVFAIL) from decommissioned records (NOERROR + 0 answers).
- **Layer 4 — Multi-Device Comparison**: Side-by-side analysis of working vs broken devices to identify missing code paths and divergent behavior.
- **Layer 5 — Frame-Level Root Cause**: Uses inter-frame timing patterns to infer firmware code structure (async vs synchronous vs blocking-on-failure).
