# Manual TShark Commands

Use these when the bundled scripts (`extract_device_data.py`, `generate_single_report.py`, `generate_comparison.py`) don't cover a specific protocol or when you need frame-level detail beyond what the Excel reports show.

## Temporal Boot Sequence Reconstruction

Extract the complete chronological timeline of a device's first actions after boot. Useful when you see suspicious gaps in the Excel timeline and need the raw packet flow.

```bash
tshark -r <file> \
  -Y "ip.src==<device_ip> or ip.dst==<device_ip>" \
  -T fields \
  -e frame.time_relative -e frame.time -e ip.src -e ip.dst \
  -e _ws.col.Protocol -e dns.qry.name -e dns.flags.response \
  -e dns.flags.rcode -e dns.a -e icmp.type -e tcp.dstport -e udp.dstport
```

### Reading the timeline

Identify phases by timing gaps:

- **Phase A (0~5s)**: First DNS queries — reveals service initialization order
- **Phase B (5~30s)**: UDP/TCP connections — which services actually connected
- **Phase C (30s+)**: Steady-state — keepalive intervals and retry cycles

Look for "dead silence" gaps (periods with ZERO packets). These indicate:
- Synchronous blocking (firmware waiting for a response that stalled)
- Sleep/retry loops in error handlers
- Failed initialization causing the code path to stop entirely

## DNS Response Code Classification

Extract and classify every DNS response the device received. The L2 scripts do this, but this command is useful for quick spot-checks or when investigating a specific domain.

```bash
tshark -r <file> \
  -Y "dns.flags.response==1 and ip.dst==<device_ip>" \
  -T fields -e dns.qry.name -e dns.flags.rcode -e dns.a -e dns.count.answers
```

### Rcode reference

| Rcode | Name | Meaning | Implication |
|-------|------|---------|-------------|
| 0 | NOERROR | Success | Check answer count — if 0 answers, the domain zone exists but no A record is configured |
| 1 | FORMERR | Format error | Client sent a malformed query (rare, usually firmware bug) |
| 2 | SERVFAIL | Server failure | DNS server cannot resolve — NS records broken or domain not properly delegated |
| 3 | NXDOMAIN | Domain doesn't exist | Domain not registered or typo in firmware config |
| 5 | REFUSED | Query refused | DNS server policy rejection |

The critical distinction: NOERROR with 0 answers vs SERVFAIL. Both result in "no IP address," but NOERROR+empty means someone deliberately removed the A record (the domain zone still works). SERVFAIL means the DNS infrastructure itself is broken for that domain.

## Multi-Device Domain Comparison

When doing manual comparison instead of using `generate_comparison.py`:

```bash
# Extract unique domains queried by a device
tshark -r <file> \
  -Y "dns.qry.name and (ip.src==<device_ip> or ip.dst==<device_ip>)" \
  -T fields -e dns.qry.name | sort -u
```

Run for both devices, then diff the domain lists. Domains present in the working device but absent from the broken device are the highest-priority signals — they represent code paths that never executed.

## Frame-Level Timing Analysis

For measuring precise inter-frame gaps when you need to determine whether firmware uses async or synchronous initialization.

Key measurements:
- **Inter-query gap**: Time between sending Query A and sending Query B
- **Post-response gap**: Time between receiving Response A and sending Query B
- **Dead-silence duration**: Time between receiving an error response and ANY next packet

```bash
# Extract timestamps for all DNS transactions involving the device
tshark -r <file> \
  -Y "(dns.qry.name) and (ip.src==<device_ip> or ip.dst==<device_ip>)" \
  -T fields \
  -e frame.time_relative -e ip.src -e ip.dst \
  -e dns.qry.name -e dns.flags.response -e dns.flags.rcode -e dns.a
```

Then calculate the gaps between consecutive frames to classify the behavior pattern.
