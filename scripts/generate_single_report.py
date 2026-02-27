#!/usr/bin/env python3
"""Generate a single-device Excel report from extracted JSON data.

Usage:
    python3 generate_single_report.py --data device_data.json --output report.xlsx
"""

import argparse
import json
import sys
import os
from datetime import datetime

# Add script directory to path for shared imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from excel_styles import (
    HEADER_FILL, GREEN_FILL, YELLOW_FILL, RED_FILL, ORANGE_FILL, GRAY_FILL,
    LIGHT_BLUE_FILL, LIGHT_GREEN_FILL, CONFIRMED_FILL,
    HEADER_FONT, TITLE_FONT, SUBTITLE_FONT, SECTION_FONT, BOLD_FONT,
    RED_BOLD_FONT, GREEN_BOLD_FONT, ITALIC_GRAY_FONT,
    PHASE_RED_FONT, PHASE_BLUE_FONT, PHASE_GREEN_FONT,
    THIN_BORDER, WRAP_ALIGN, CENTER_WRAP, RCODE_NAMES,
    style_header, style_data_rows, auto_width, set_col_widths,
    write_section_header, write_table, apply_status_color, apply_dns_color,
    apply_service_color,
)

try:
    import openpyxl
    from openpyxl.styles import Font, Alignment
    from openpyxl.utils import get_column_letter
except ImportError:
    print("ERROR: openpyxl required. Install with: pip install openpyxl", file=sys.stderr)
    sys.exit(1)


def classify_finding(domain, dns_info, tutk_servers, stun_servers, tcp_connections):
    """Generate a finding for a DNS domain."""
    rcodes = dns_info.get("rcodes", {})
    resolved_ips = dns_info.get("resolved_ips", [])
    max_answers = dns_info.get("max_answers", 0)
    category = dns_info.get("category", "Unknown")

    # Determine status
    if "SERVFAIL" in rcodes:
        status = "FAIL"
        detail = f"DNS SERVFAIL (rcode=2) — DNS server cannot resolve this domain"
    elif "NXDOMAIN" in rcodes:
        status = "FAIL"
        detail = f"DNS NXDOMAIN — domain does not exist"
    elif "REFUSED" in rcodes:
        status = "FAIL"
        detail = f"DNS REFUSED — query blocked by DNS server"
    elif max_answers == 0 and "NOERROR" in rcodes:
        status = "WARN"
        detail = f"DNS NOERROR but no A record — domain exists but no IP configured"
    elif resolved_ips:
        status = "PASS"
        detail = f"Resolved to: {', '.join(resolved_ips)}"
    else:
        status = "INFO"
        detail = f"Query count: {dns_info.get('query_count', 0)}"

    return category, detail, status


def build_summary_sheet(wb, data):
    """Sheet 1: Device Summary + Key Findings."""
    ws = wb.active
    ws.title = "Summary"

    meta = data["metadata"]
    ws.cell(row=1, column=1, value=f"{meta['model']} Network Behavior Analysis Report").font = TITLE_FONT
    ws.merge_cells('A1:D1')

    info = [
        ("Device Model", meta["model"]),
        ("Device IP", meta["device_ip"]),
        ("Capture Files", "\n".join(meta["capture_files"])),
        ("Capture Period", f"{meta.get('capture_start', 'N/A')} ~ {meta.get('capture_end', 'N/A')}"),
        ("Duration", f"{meta.get('capture_duration_seconds', 0):.1f} seconds"),
        ("Total Packets", str(meta.get("total_device_packets", 0))),
        ("Analysis Date", datetime.now().strftime("%Y-%m-%d")),
    ]
    for i, (k, v) in enumerate(info, start=3):
        ws.cell(row=i, column=1, value=k).font = SUBTITLE_FONT
        ws.cell(row=i, column=2, value=v)
        ws.row_dimensions[i].height = 30 if "\n" not in str(v) else 60

    # Key Findings
    dns = data["dns_summary"]
    tutk_servers = data.get("tutk_servers", [])
    stun_servers = data.get("stun_servers", [])
    tcp_conns = data.get("tcp_connections", [])

    findings = []
    num = 1

    # TUTK P2P finding
    tutk_domains = [d for d, info in dns.items() if "TUTK" in info.get("category", "")]
    if tutk_servers:
        findings.append((str(num), "TUTK P2P operational",
                         f"Domains: {', '.join(tutk_domains)}. "
                         f"Connected to {len(tutk_servers)} master servers on UDP 10240.",
                         "PASS"))
    elif tutk_domains:
        findings.append((str(num), "TUTK P2P DNS resolved but no connections",
                         f"Domains: {', '.join(tutk_domains)}. No UDP 10240 connections observed.",
                         "WARN"))
    else:
        findings.append((str(num), "TUTK P2P not queried",
                         "No TUTK/IOTC/Kalay DNS queries found. P2P is not initializing.",
                         "FAIL"))
    num += 1

    # STUN finding
    if stun_servers:
        findings.append((str(num), "STUN/TURN NAT traversal active",
                         f"{len(stun_servers)} STUN servers on UDP 3478: {', '.join(stun_servers)}",
                         "PASS"))
    else:
        findings.append((str(num), "STUN/TURN not detected",
                         "No UDP 3478 traffic found.",
                         "FAIL" if tutk_domains else "INFO"))
    num += 1

    # Per-domain findings
    for domain, info in sorted(dns.items(), key=lambda x: x[1].get("first_query_epoch", 0) or 0):
        cat = info.get("category", "Unknown")
        if "TUTK" in cat:
            continue  # Already covered above
        category, detail, status = classify_finding(domain, info, tutk_servers, stun_servers, tcp_conns)
        finding_text = f"{category}: {domain}"
        findings.append((str(num), finding_text, detail, status))
        num += 1

    row_start = len(info) + 5 + 3  # after info rows
    ws.cell(row=row_start, column=1, value="Key Findings").font = SECTION_FONT
    headers = ["#", "Finding", "Details", "Status"]
    r = row_start + 1
    for c, h in enumerate(headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(headers))

    for i, (fnum, finding, details, status) in enumerate(findings, start=r + 1):
        ws.cell(row=i, column=1, value=fnum)
        ws.cell(row=i, column=2, value=finding)
        ws.cell(row=i, column=3, value=details)
        ws.cell(row=i, column=4, value=status)
        apply_status_color(ws.cell(row=i, column=4))

    if findings:
        style_data_rows(ws, r + 1, r + len(findings), len(headers))

    set_col_widths(ws, {'A': 5, 'B': 42, 'C': 75, 'D': 12})


def build_timeline_sheet(wb, data):
    """Sheet 2: Chronological Boot/Activity Timeline."""
    ws = wb.create_sheet("Boot Sequence Timeline")
    meta = data["metadata"]

    ws.cell(row=1, column=1,
            value=f"{meta['model']} Activity Timeline").font = TITLE_FONT
    ws.merge_cells('A1:G1')

    timeline = data.get("timeline_sample", [])
    dns = data["dns_summary"]
    device_ip = meta["device_ip"]

    if not timeline:
        ws.cell(row=3, column=1, value="No timeline data available.")
        return

    # Build domain lookup from DNS summary
    ip_to_domain = {}
    for domain, info in dns.items():
        for ip in info.get("resolved_ips", []):
            ip_to_domain[ip] = domain

    # Group timeline into phases using gap detection
    base_epoch = timeline[0]["epoch"]
    headers = ["Time (relative)", "Timestamp", "Event Type", "Domain / Target",
               "Port", "Result / IPs", "Interpretation"]
    r = 3

    # Find phase boundaries (outbound gaps > 10s)
    outbound_events = [e for e in timeline if e["direction"] == "outbound"]
    phase_breaks = []
    for i in range(1, len(outbound_events)):
        gap = outbound_events[i]["epoch"] - outbound_events[i - 1]["epoch"]
        if gap > 10:
            phase_breaks.append(outbound_events[i]["epoch"])

    phase_idx = 0
    current_phase_label_written = False
    events_written = 0

    # Write first 200 timeline events (enough for boot + early steady state)
    for event in timeline[:200]:
        rel = event["epoch"] - base_epoch
        ts = datetime.fromtimestamp(event["epoch"]).strftime("%H:%M:%S.%f")[:-3]
        src = event["src"]
        dst = event["dst"]
        proto = event["protocol"]
        direction = event["direction"]

        # Determine target and interpret
        if direction == "outbound":
            target_ip = dst
        else:
            target_ip = src

        domain = ip_to_domain.get(target_ip, "")
        port = event.get("tcp_dst") or event.get("udp_dst") or ""
        if direction == "inbound":
            port = event.get("tcp_src") or event.get("udp_src") or ""

        # Determine event type description
        if proto == "DNS":
            if direction == "outbound":
                event_type = "DNS Query"
            else:
                event_type = "DNS Response"
        elif proto in ("ICMP", "ICMPv6"):
            event_type = "ICMP Ping" if direction == "outbound" else "ICMP Reply"
        elif proto == "NTP":
            event_type = "NTP Sync"
        elif proto in ("TCP", "HTTP"):
            if event.get("tcp_dst"):
                event_type = f"TCP -> port {event['tcp_dst']}"
            else:
                event_type = f"TCP <- port {event.get('tcp_src', '')}"
        elif proto == "UDP":
            udp_port = event.get("udp_dst") or event.get("udp_src") or ""
            event_type = f"UDP {udp_port}"
        else:
            event_type = proto

        # Build target description
        if domain:
            target = f"{domain} ({target_ip})"
        else:
            target = target_ip

        # Build interpretation
        interp = ""
        for d, info in dns.items():
            for ip in info.get("resolved_ips", []):
                if ip == target_ip:
                    interp = info.get("category", "")
                    break
        if "10240" in str(port):
            interp = "TUTK Master Server"
        elif "3478" in str(port):
            interp = "STUN/TURN NAT Traversal"
        elif proto == "DNS" and not interp:
            interp = "DNS"

        # Check for phase boundary
        if phase_breaks and phase_idx < len(phase_breaks) and event["epoch"] >= phase_breaks[phase_idx]:
            phase_idx += 1
            r += 1  # blank row before new phase

        ws.cell(row=r, column=1, value=f"T+{rel:.1f}s")
        ws.cell(row=r, column=2, value=ts)
        ws.cell(row=r, column=3, value=event_type)
        ws.cell(row=r, column=4, value=target)
        ws.cell(row=r, column=5, value=str(port) if port else "")
        ws.cell(row=r, column=6, value=", ".join(dns.get(domain, {}).get("resolved_ips", [])) if proto == "DNS" and direction == "inbound" else "")
        ws.cell(row=r, column=7, value=interp)

        # Apply cell colors
        if "TUTK" in interp or "10240" in str(port):
            ws.cell(row=r, column=3).fill = LIGHT_BLUE_FILL
        elif "STUN" in interp or "3478" in str(port):
            ws.cell(row=r, column=3).fill = LIGHT_BLUE_FILL
        elif "Push" in interp:
            ws.cell(row=r, column=3).fill = LIGHT_GREEN_FILL

        ws.cell(row=r, column=1).border = THIN_BORDER
        ws.cell(row=r, column=1).alignment = WRAP_ALIGN
        for c in range(1, 8):
            ws.cell(row=r, column=c).border = THIN_BORDER
            ws.cell(row=r, column=c).alignment = WRAP_ALIGN

        r += 1
        events_written += 1

    # Write header at top (after counting events, write header at row 3)
    # Rewrite headers
    header_row = 3
    for c, h in enumerate(headers, 1):
        ws.cell(row=header_row, column=c, value=h)
    style_header(ws, header_row, len(headers))

    set_col_widths(ws, [16, 18, 18, 38, 10, 45, 40])

    # Add truncation notice if timeline was cut
    if len(timeline) > 200:
        ws.cell(row=r + 1, column=1,
                value=f"... showing first 200 of {len(timeline)} events. Use extract_device_data.py JSON for full data."
                ).font = ITALIC_GRAY_FONT
        ws.merge_cells(f'A{r+1}:G{r+1}')


def build_dns_sheet(wb, data):
    """Sheet 3: DNS Query Summary."""
    ws = wb.create_sheet("DNS Queries")
    meta = data["metadata"]

    ws.cell(row=1, column=1,
            value=f"{meta['model']} — All DNS Queries").font = TITLE_FONT
    ws.merge_cells('A1:G1')

    headers = ["Domain", "Category", "Query Count", "Response Count",
               "DNS Result", "Resolved IPs", "Risk Assessment"]
    r = 3
    for c, h in enumerate(headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(headers))

    dns = data["dns_summary"]
    sorted_domains = sorted(dns.items(), key=lambda x: x[1].get("first_query_epoch", 0) or 0)

    for i, (domain, info) in enumerate(sorted_domains, start=r + 1):
        rcodes = info.get("rcodes", {})
        resolved_ips = info.get("resolved_ips", [])
        max_answers = info.get("max_answers", 0)
        category = info.get("category", "Unknown")

        # Build result string
        rcode_parts = []
        for rname, count in rcodes.items():
            rcode_parts.append(f"{rname} ({count}x)")
        result_str = ", ".join(rcode_parts)

        # Build IPs string
        if resolved_ips:
            ips_str = ", ".join(resolved_ips)
        elif max_answers == 0 and "NOERROR" in rcodes:
            ips_str = "no A record (0 answers)"
        else:
            ips_str = "N/A"

        # Risk assessment
        if "SERVFAIL" in rcodes or "NXDOMAIN" in rcodes or "REFUSED" in rcodes:
            risk = "CRITICAL — DNS resolution failure"
        elif max_answers == 0 and "NOERROR" in rcodes:
            risk = "Warn — domain exists but no IP configured"
        elif "China" in category or "Aliyun" in str(resolved_ips):
            risk = "Note — connects to China-based servers"
        else:
            risk = "Normal"

        ws.cell(row=i, column=1, value=domain)
        ws.cell(row=i, column=2, value=category)
        ws.cell(row=i, column=3, value=info.get("query_count", 0))
        ws.cell(row=i, column=4, value=info.get("response_count", 0))
        ws.cell(row=i, column=5, value=result_str)
        ws.cell(row=i, column=6, value=ips_str)
        ws.cell(row=i, column=7, value=risk)

        # Color the result cell
        result_cell = ws.cell(row=i, column=5)
        ips_cell = ws.cell(row=i, column=6)
        if "SERVFAIL" in rcodes or "NXDOMAIN" in rcodes or "REFUSED" in rcodes:
            result_cell.fill = RED_FILL
            ips_cell.fill = RED_FILL
        elif max_answers == 0 and "NOERROR" in rcodes:
            ips_cell.fill = YELLOW_FILL
        else:
            result_cell.fill = GREEN_FILL

        # Color service category
        apply_service_color(ws.cell(row=i, column=2), category)

    end_row = r + len(sorted_domains)
    if sorted_domains:
        style_data_rows(ws, r + 1, end_row, len(headers))

    set_col_widths(ws, [38, 22, 14, 16, 22, 45, 42])


def build_connections_sheet(wb, data):
    """Sheet 4: External Connections."""
    ws = wb.create_sheet("External Connections")
    meta = data["metadata"]

    ws.cell(row=1, column=1,
            value=f"{meta['model']} — All External Connections").font = TITLE_FONT
    ws.merge_cells('A1:H1')

    headers = ["Destination IP", "Protocol", "Ports", "Domain",
               "Service Category", "Direction", "Packets", "Bytes"]
    r = 3
    for c, h in enumerate(headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(headers))

    connections = data.get("connections", [])
    dns = data["dns_summary"]
    device_ip = meta["device_ip"]

    # Build IP -> domain from DNS
    ip_to_domain = {}
    for domain, info in dns.items():
        for ip in info.get("resolved_ips", []):
            ip_to_domain[ip] = domain

    # Build IP -> service category
    ip_to_category = {}
    for domain, info in dns.items():
        for ip in info.get("resolved_ips", []):
            ip_to_category[ip] = info.get("category", "Unknown")

    # Filter out gateway/local
    external_conns = [c for c in connections
                      if not c["ip"].startswith("192.168.") or c["ip"] in ip_to_domain
                      or any(p in ["10240", "3478", "10000"] for p in c.get("ports", []))]

    # Also include all connections that aren't the gateway
    for conn in connections:
        ip = conn["ip"]
        if ip not in [c["ip"] for c in external_conns] and not ip.endswith(".1") and "," not in ip:
            external_conns.append(conn)

    for i, conn in enumerate(external_conns, start=r + 1):
        ip = conn["ip"]
        domain = conn.get("domain") or ip_to_domain.get(ip, "")
        category = ip_to_category.get(ip, "")

        # Detect service from port
        ports = conn.get("ports", [])
        if "10240" in ports:
            category = category or "TUTK P2P Master"
        elif "3478" in ports:
            category = category or "STUN/TURN"
        elif "10000" in ports:
            category = category or "P2P Local Discovery"
        elif "123" in ports:
            category = category or "NTP"

        ws.cell(row=i, column=1, value=ip)
        ws.cell(row=i, column=2, value=", ".join(conn.get("protocols", [])))
        ws.cell(row=i, column=3, value=", ".join(ports) if ports else "N/A")
        ws.cell(row=i, column=4, value=domain)
        ws.cell(row=i, column=5, value=category)
        ws.cell(row=i, column=6, value=conn.get("direction", ""))
        ws.cell(row=i, column=7, value=conn.get("packets", 0))
        ws.cell(row=i, column=8, value=conn.get("bytes", 0))

        apply_service_color(ws.cell(row=i, column=5), category)

    end_row = r + len(external_conns)
    if external_conns:
        style_data_rows(ws, r + 1, end_row, len(headers))

    # Connection summary table
    sr = end_row + 3
    ws.cell(row=sr, column=1, value="Connection Summary").font = SECTION_FONT
    sr += 1

    tutk_servers = data.get("tutk_servers", [])
    stun_servers = data.get("stun_servers", [])
    tcp_conns = data.get("tcp_connections", [])

    summary_headers = ["Service Category", "Unique IPs", "Protocol", "Ports", "Status"]
    for c, h in enumerate(summary_headers, 1):
        ws.cell(row=sr, column=c, value=h)
    style_header(ws, sr, len(summary_headers))

    summary_rows = []
    if tutk_servers:
        summary_rows.append(("TUTK P2P Master Servers", str(len(tutk_servers)), "UDP", "10240", "ACTIVE"))
    else:
        summary_rows.append(("TUTK P2P Master Servers", "0", "N/A", "N/A", "NOT DETECTED"))
    if stun_servers:
        summary_rows.append(("STUN/TURN NAT Traversal", str(len(stun_servers)), "UDP", "3478", "ACTIVE"))
    else:
        summary_rows.append(("STUN/TURN NAT Traversal", "0", "N/A", "N/A", "NOT DETECTED"))

    # Check for push, NTP, internet check from DNS
    for domain, info in dns.items():
        cat = info.get("category", "")
        ips = info.get("resolved_ips", [])
        if "Push" in cat:
            if ips:
                summary_rows.append(("Push Notification", str(len(ips)), "TCP", "80", "ACTIVE"))
            else:
                summary_rows.append(("Push Notification", "0", "N/A", "N/A", "DNS FAILED"))
        elif "Internet" in cat:
            summary_rows.append(("Internet Connectivity", str(len(ips)), "ICMP", "N/A", "ACTIVE" if ips else "UNKNOWN"))
        elif "NTP" in cat:
            summary_rows.append(("NTP Time Sync", str(len(ips)), "NTP/UDP", "123", "ACTIVE" if ips else "DNS FAILED"))
        elif "OTA" in cat:
            if ips:
                summary_rows.append(("OTA Update", str(len(ips)), "TCP", "443", "ACTIVE"))
            else:
                summary_rows.append(("OTA Update", "0", "N/A", "N/A", "INACTIVE — no A record"))
        elif "Cloud" in cat:
            if ips:
                summary_rows.append(("Cloud Storage", str(len(ips)), "TCP", "443", "ACTIVE"))
            else:
                summary_rows.append(("Cloud Storage", "0", "N/A", "N/A", "INACTIVE — no A record"))

    for i, row_data in enumerate(summary_rows, start=sr + 1):
        for c, val in enumerate(row_data, 1):
            ws.cell(row=i, column=c, value=val)
        status_cell = ws.cell(row=i, column=5)
        if "ACTIVE" in str(status_cell.value):
            status_cell.fill = GREEN_FILL
        elif "NOT DETECTED" in str(status_cell.value) or "FAILED" in str(status_cell.value):
            status_cell.fill = RED_FILL
        else:
            status_cell.fill = YELLOW_FILL

    if summary_rows:
        style_data_rows(ws, sr + 1, sr + len(summary_rows), len(summary_headers))

    auto_width(ws, len(headers))


def build_tutk_sheet(wb, data):
    """Sheet 5: TUTK P2P Details."""
    ws = wb.create_sheet("TUTK P2P Details")
    meta = data["metadata"]

    ws.cell(row=1, column=1,
            value=f"{meta['model']} — TUTK P2P Infrastructure Details").font = TITLE_FONT
    ws.merge_cells('A1:F1')

    tutk_servers = data.get("tutk_servers", [])
    stun_servers = data.get("stun_servers", [])
    dns = data["dns_summary"]
    tutk_dns_all = data.get("tutk_dns_all_devices", [])

    # TUTK P2P keyword search verification
    r = 3
    ws.cell(row=r, column=1, value="TUTK / P2P DNS Keyword Verification").font = SECTION_FONT
    ws.merge_cells(f'A{r}:E{r}')
    r += 1

    kw_headers = ["Keyword", "Scope", "Domains Found", "Match Count", "Verdict"]
    for c, h in enumerate(kw_headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(kw_headers))

    keywords = ["iotcplatform", "kalay", "tutk", "p2p"]
    for kw in keywords:
        r += 1
        matches = [d for d in tutk_dns_all if kw in d.lower()]
        device_matches = [d for d, info in dns.items() if kw in d.lower()]
        ws.cell(row=r, column=1, value=kw)
        ws.cell(row=r, column=2, value="All DNS in capture")
        ws.cell(row=r, column=3, value=", ".join(matches) if matches else "None")
        ws.cell(row=r, column=4, value=str(len(matches)))
        if matches:
            ws.cell(row=r, column=5, value="FOUND")
            ws.cell(row=r, column=5).fill = GREEN_FILL
        else:
            ws.cell(row=r, column=5, value="NOT FOUND")
            ws.cell(row=r, column=5).fill = RED_FILL
        ws.cell(row=r, column=3).fill = GREEN_FILL if matches else GRAY_FILL

    style_data_rows(ws, r - len(keywords) + 1, r, len(kw_headers))

    # TUTK Master Servers
    r += 2
    ws.cell(row=r, column=1, value="TUTK P2P Master Servers (UDP 10240)").font = SECTION_FONT
    ws.merge_cells(f'A{r}:F{r}')
    r += 1

    ms_headers = ["IP Address", "Domain", "Platform", "Port", "Status"]
    for c, h in enumerate(ms_headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(ms_headers))

    if tutk_servers:
        # Match IPs to domains from DNS
        ip_to_domain = {}
        for domain, info in dns.items():
            for ip in info.get("resolved_ips", []):
                ip_to_domain[ip] = domain

        for ip in sorted(tutk_servers):
            r += 1
            domain = ip_to_domain.get(ip, "(unknown)")
            cat = dns.get(domain, {}).get("category", "TUTK P2P")
            ws.cell(row=r, column=1, value=ip)
            ws.cell(row=r, column=2, value=domain)
            ws.cell(row=r, column=3, value=cat)
            ws.cell(row=r, column=4, value="10240")
            ws.cell(row=r, column=5, value="CONNECTED")
            ws.cell(row=r, column=3).fill = LIGHT_BLUE_FILL
            ws.cell(row=r, column=5).fill = GREEN_FILL
    else:
        r += 1
        ws.cell(row=r, column=1, value="No TUTK master server connections detected.")
        ws.cell(row=r, column=1).fill = RED_FILL
        ws.cell(row=r, column=1).font = Font(bold=True, color="C00000")

    # STUN Servers
    r += 2
    ws.cell(row=r, column=1, value="STUN/TURN NAT Traversal Servers (UDP 3478)").font = SECTION_FONT
    ws.merge_cells(f'A{r}:E{r}')
    r += 1

    stun_headers = ["IP Address", "Protocol", "Port", "Status"]
    for c, h in enumerate(stun_headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(stun_headers))

    if stun_servers:
        for ip in sorted(stun_servers):
            r += 1
            ws.cell(row=r, column=1, value=ip)
            ws.cell(row=r, column=2, value="STUN/TURN")
            ws.cell(row=r, column=3, value="3478")
            ws.cell(row=r, column=4, value="ACTIVE")
            ws.cell(row=r, column=2).fill = LIGHT_BLUE_FILL
            ws.cell(row=r, column=4).fill = GREEN_FILL
    else:
        r += 1
        ws.cell(row=r, column=1, value="No STUN/TURN server connections detected.")
        ws.cell(row=r, column=1).fill = RED_FILL

    auto_width(ws, 6)


def main():
    parser = argparse.ArgumentParser(description="Generate single-device Excel report from JSON")
    parser.add_argument("--data", required=True, help="Input JSON file from extract_device_data.py")
    parser.add_argument("--output", required=True, help="Output Excel file path")
    args = parser.parse_args()

    with open(args.data) as f:
        data = json.load(f)

    print(f"Generating report for {data['metadata']['model']} ({data['metadata']['device_ip']})...")

    wb = openpyxl.Workbook()

    build_summary_sheet(wb, data)
    build_timeline_sheet(wb, data)
    build_dns_sheet(wb, data)
    build_connections_sheet(wb, data)
    build_tutk_sheet(wb, data)

    # Ensure output directory exists
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    wb.save(args.output)
    print(f"Report saved to: {args.output}")


if __name__ == "__main__":
    main()
