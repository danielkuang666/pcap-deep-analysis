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

## Workflow 1: Single-Device Analysis

Use when someone provides a pcapng file and wants to understand what a device is doing or why it's failing.

### Step 1: L1 Triage

```bash
python3 ~/.claude/skills/pcap-deep-analysis/scripts/analyze_nvr.py \
  -i <capture.pcapng> -d <device_ip> -m <model> --bidirectional
```

Use `--bidirectional` because you need both the device's outbound queries AND the responses it receives — without responses you can't distinguish "DNS query sent but never answered" from "DNS resolved successfully."

Add `-w whitelist.csv` if the user provides a whitelist.

Read the generated text report and CSVs. If the problem is clear from L1 alone, synthesize your findings and stop — no need to go deeper when the answer is already obvious.

### When to escalate to L2

Escalate when L1 results raise questions they can't answer:

- **Far fewer DNS domains than expected** — suggests entire firmware modules aren't initializing, but L1 can't tell you why
- **No TUTK/P2P connections despite valid device UID** — the device should be reaching P2P servers but isn't; need a timeline to see where init stalls
- **Hundreds of repeated DNS queries to one domain** — indicates a retry loop, but L1 can't show the timing pattern or what's blocking
- **DNS failures visible but impact unclear** — L1 shows a query failed but can't tell you whether it blocked other services downstream

### Step 2: L2 Deep Analysis

```bash
# Extract structured data (runs 7 tshark passes — each targets a different
# protocol layer using display filters that can't be combined into one pass)
python3 ~/.claude/skills/pcap-deep-analysis/scripts/extract_device_data.py \
  --pcapng <capture.pcapng> \
  --device-ip <device_ip> \
  --model <model> \
  --output <output_dir>/device_data.json

# Generate Excel report with timeline, DNS analysis, and connection map
python3 ~/.claude/skills/pcap-deep-analysis/scripts/generate_single_report.py \
  --data <output_dir>/device_data.json \
  --output <output_dir>/<model>_analysis_report.xlsx
```

Multiple capture files: pass `--pcapng file1.pcapng --pcapng file2.pcapng`.

After generating, open and analyze the Excel report. L2 reveals things L1 cannot:

- **DNS response codes** — SERVFAIL and NOERROR-with-0-answers both result in "no IP resolved" in L1, but the causes are completely different. SERVFAIL means the DNS server itself can't resolve the domain (broken NS delegation or the domain isn't properly wired up). NOERROR with 0 answers means the domain zone exists but someone removed the A record. The fix is different for each, so distinguishing them matters.
- **Boot sequence timeline** with millisecond precision — shows the exact initialization order and where delays occur.
- **Inter-frame timing patterns** that reveal how firmware is structured internally:

  | Pattern | What it means | Likely firmware code |
  |---------|---------------|---------------------|
  | Queries A and B sent <10ms apart | Async/parallel init — services start independently | `dns_query_async(A); dns_query_async(B);` |
  | Query A → Response A (50ms) → Query B | Sequential init — each service waits for the previous | `ip = dns_resolve(A); dns_resolve(B);` |
  | Query A → Error (500ms) → 5s silence → retry A | Blocking on failure — error handler stalls everything | `if (dns_resolve(A) != OK) { sleep(5); retry; }` |

  A gap of >1 second between a DNS response and the next outbound packet almost always indicates the firmware hit an error handler or sleep loop. Normal response processing takes <100ms, so multi-second silence after a response is a strong signal of blocking behavior.

### When to go deeper with manual tshark

If the Excel report still doesn't fully explain the problem — for example, you see a suspicious timing gap but need frame-level detail, or you need to inspect a protocol the scripts don't extract — read `references/manual_tshark_commands.md` for ad-hoc tshark commands covering temporal boot reconstruction, DNS response classification, and frame-level timing analysis.

### TUTK/P2P devices

If DNS queries show domains containing `tutk`, `iotc`, `kalay`, or `p2p`, the device uses ThroughTek's P2P platform. Read `references/tutk_checks.md` for TUTK-specific verification steps, common domains, and port checks.

## Workflow 2: Two-Device Comparison

Use when the user has captures from both a working and broken device (ideally same firmware baseline). Skip L1 and go straight to structured extraction — the comparison itself is the most powerful analysis because the working device serves as ground truth.

```bash
# Extract both devices
python3 ~/.claude/skills/pcap-deep-analysis/scripts/extract_device_data.py \
  --pcapng <normal.pcapng> --device-ip <normal_ip> --model <normal_model> \
  --output <normal_dir>/device_data.json

python3 ~/.claude/skills/pcap-deep-analysis/scripts/extract_device_data.py \
  --pcapng <broken.pcapng> --device-ip <broken_ip> --model <broken_model> \
  --output <broken_dir>/device_data.json

# Generate comparison report
python3 ~/.claude/skills/pcap-deep-analysis/scripts/generate_comparison.py \
  --normal <normal_dir>/device_data.json \
  --broken <broken_dir>/device_data.json \
  --output <broken_dir>/comparison_report.xlsx
```

After generating, focus the comparison analysis on these signals (in priority order):

1. **Domains queried by normal but absent from broken** — These aren't failed queries; they're entire firmware code paths that never executed. This usually points to an initialization dependency: something early in boot failed, and everything downstream never started.
2. **Same domain, different response codes** — Normal gets NOERROR, broken gets SERVFAIL. Indicates DNS infrastructure differences or server-side changes.
3. **Boot timing divergence** — Align by event type (first DNS query, first TCP SYN) and look for where the two devices' timelines diverge. The point of divergence is usually close to the root cause.

## Presenting Your Findings

After analysis, synthesize what you found into a clear narrative. Don't dump raw data — the user needs actionable understanding.

**Structure findings as:**

1. **One-sentence summary** — State the core problem up front. Example: "The device's P2P service never initializes because a blocking DNS failure for `gm.iotcplatform.com` stalls the entire boot sequence at T+3.2s."

2. **Evidence chain** — Walk through the specific data points that support the conclusion, in logical order. Reference Excel sheets, specific domains, timing values, and response codes. Connect each piece of evidence to the next so the reader can follow the causal reasoning.

3. **Root cause classification** — Name the specific failure mechanism (see Common Root Cause Patterns below). Be explicit about confidence: say "confirmed" when the data shows the complete causal chain, and "hypothesis" when the data is consistent but doesn't prove causation.

4. **Recommended actions** — Be specific enough for someone to act on. "Add an A record for `gm.iotcplatform.com` pointing to the current master server IP" rather than "fix DNS configuration."

### When to stop

- **Stop at L1** if the problem is obvious (e.g., device is querying a clearly wrong domain, or firewall is blocking everything)
- **Stop at L2** if you can trace a complete causal chain from the initial failure through to the observed symptoms
- **Go to manual tshark** only if the scripts' output has specific gaps you need to fill
- **Don't keep digging for completeness** — if you have a confident root cause with supporting evidence, that's enough

## Common Root Cause Patterns

1. **Synchronous DNS blocking** — One failed DNS query blocks all subsequent service initialization because the firmware resolves domains sequentially and bails on first error. Evidence: boot timeline shows Query A fails → long silence → retry A, with services B/C/D never attempted. Fix: make each service init independent.

2. **Domain migration incomplete** — Server infrastructure changed but DNS records weren't updated. Shows as SERVFAIL (NS delegation broken) or NOERROR with empty A records (zone exists, record removed). Fix: update DNS records or firmware config to match current infrastructure.

3. **Config overwrite** — Changing one service domain accidentally removes other domain entries from device config. Shows as domains present in working device but completely absent from broken device — no queries at all, not even failed ones. Fix: verify config write logic preserves unrelated entries.

4. **Negative DNS caching** — Device caches a failed DNS result and never retries for the session lifetime. Shows as initial burst of queries → permanent silence for that domain. Fix: implement cache TTL or retry-on-failure logic.

5. **Firewall/NAT blocking** — DNS resolves successfully but TCP/UDP connections fail silently. Shows as successful DNS followed by repeated SYN packets with no SYN-ACK. Fix: check firewall rules for the resolved IP and port.

## Excel Report Generation

Read `references/excel_report_guide.md` for template structure, openpyxl patterns, and color-coding conventions.

---

For human-readable usage examples, see [README.md](README.md).
