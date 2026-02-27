#!/usr/bin/env python3
"""Generate a two-device comparison Excel report from two extracted JSON files.

Usage:
    python3 generate_comparison.py --normal normal.json --broken broken.json --output comparison.xlsx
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


def dns_result_str(info):
    """Build a human-readable DNS result string."""
    rcodes = info.get("rcodes", {})
    ips = info.get("resolved_ips", [])
    max_answers = info.get("max_answers", 0)

    if "SERVFAIL" in rcodes:
        return f"SERVFAIL (rcode=2) x{rcodes['SERVFAIL']}"
    elif "NXDOMAIN" in rcodes:
        return f"NXDOMAIN (rcode=3) x{rcodes['NXDOMAIN']}"
    elif "REFUSED" in rcodes:
        return f"REFUSED (rcode=5) x{rcodes['REFUSED']}"
    elif ips:
        return f"NOERROR -> {', '.join(ips)}"
    elif max_answers == 0 and "NOERROR" in rcodes:
        return "NOERROR -> no A record"
    else:
        parts = [f"{k} ({v}x)" for k, v in rcodes.items()]
        return ", ".join(parts) if parts else "N/A"


def build_executive_summary(wb, normal, broken):
    """Sheet 1: Executive Summary — side-by-side device overview."""
    ws = wb.active
    ws.title = "Executive Summary"

    n_meta = normal["metadata"]
    b_meta = broken["metadata"]
    n_dns = normal["dns_summary"]
    b_dns = broken["dns_summary"]

    ws.cell(row=1, column=1,
            value=f"{b_meta['model']} vs {n_meta['model']} Comparative Network Analysis").font = TITLE_FONT
    ws.merge_cells('A1:C1')
    ws.cell(row=2, column=1,
            value="Same baseline firmware code. Comparison to identify behavioral differences.").font = ITALIC_GRAY_FONT
    ws.merge_cells('A2:C2')

    # Device info table
    r = 4
    info_headers = ["", f"{n_meta['model']} (Normal / Reference)", f"{b_meta['model']} (Under Investigation)"]
    for c, h in enumerate(info_headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(info_headers))

    # Build info rows dynamically
    info_rows = [
        ("Device IP", n_meta["device_ip"], b_meta["device_ip"]),
        ("Capture Files", ", ".join(n_meta["capture_files"]), ", ".join(b_meta["capture_files"])),
        ("Capture Duration", f"{n_meta.get('capture_duration_seconds', 0):.0f}s", f"{b_meta.get('capture_duration_seconds', 0):.0f}s"),
        ("Total Packets", str(n_meta.get("total_device_packets", 0)), str(b_meta.get("total_device_packets", 0))),
        ("Unique DNS Domains", str(len(n_dns)), str(len(b_dns))),
        ("TUTK P2P Servers", str(len(normal.get("tutk_servers", []))), str(len(broken.get("tutk_servers", [])))),
        ("STUN Servers", str(len(normal.get("stun_servers", []))), str(len(broken.get("stun_servers", [])))),
        ("TCP Connections", str(len(normal.get("tcp_connections", []))), str(len(broken.get("tcp_connections", [])))),
    ]

    # Add DNS domain comparison rows
    all_domains = sorted(set(list(n_dns.keys()) + list(b_dns.keys())),
                         key=lambda d: (n_dns.get(d, {}).get("first_query_epoch", 0) or
                                        b_dns.get(d, {}).get("first_query_epoch", 0) or 0))

    for domain in all_domains:
        n_info = n_dns.get(domain, {})
        b_info = b_dns.get(domain, {})
        category = n_info.get("category", "") or b_info.get("category", "")
        n_result = dns_result_str(n_info) if n_info else "NOT QUERIED"
        b_result = dns_result_str(b_info) if b_info else "*** NOT QUERIED ***"
        info_rows.append((f"DNS: {domain}", n_result, b_result))

    for i, (label, n_val, b_val) in enumerate(info_rows, start=r + 1):
        ws.cell(row=i, column=1, value=label).font = BOLD_FONT
        ws.cell(row=i, column=2, value=n_val)
        ws.cell(row=i, column=3, value=b_val)

        # Color broken column
        b_cell = ws.cell(row=i, column=3)
        n_cell = ws.cell(row=i, column=2)
        b_text = str(b_val)
        n_text = str(n_val)

        if "NOT QUERIED" in b_text or "SERVFAIL" in b_text or "NXDOMAIN" in b_text:
            b_cell.fill = RED_FILL
            b_cell.font = Font(bold=True, color="C00000")
        elif "no A record" in b_text:
            b_cell.fill = YELLOW_FILL
        elif "NOERROR" in b_text and "no A record" not in b_text:
            b_cell.fill = GREEN_FILL

        if "NOT QUERIED" in n_text:
            n_cell.fill = GRAY_FILL
        elif "NOERROR" in n_text and "no A record" not in n_text:
            n_cell.fill = GREEN_FILL
        elif "no A record" in n_text:
            n_cell.fill = YELLOW_FILL

    end = r + len(info_rows)
    style_data_rows(ws, r + 1, end, len(info_headers))
    set_col_widths(ws, {'A': 35, 'B': 55, 'C': 55})


def build_dns_comparison(wb, normal, broken):
    """Sheet 2: DNS Domain Comparison Matrix."""
    ws = wb.create_sheet("DNS Domain Comparison")

    n_meta = normal["metadata"]
    b_meta = broken["metadata"]
    n_dns = normal["dns_summary"]
    b_dns = broken["dns_summary"]

    ws.cell(row=1, column=1, value="DNS Query Domain Comparison — All Unique Domains").font = TITLE_FONT
    ws.merge_cells('A1:F1')

    headers = ["Domain", "Category",
               f"{n_meta['model']} Queried?", f"{n_meta['model']} DNS Result",
               f"{b_meta['model']} Queried?", f"{b_meta['model']} DNS Result"]
    r = 3
    for c, h in enumerate(headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(headers))

    all_domains = sorted(set(list(n_dns.keys()) + list(b_dns.keys())),
                         key=lambda d: (n_dns.get(d, {}).get("first_query_epoch", 0) or
                                        b_dns.get(d, {}).get("first_query_epoch", 0) or 0))

    for i, domain in enumerate(all_domains, start=r + 1):
        n_info = n_dns.get(domain, {})
        b_info = b_dns.get(domain, {})
        category = n_info.get("category", "") or b_info.get("category", "")

        n_queried = f"YES ({n_info.get('query_count', 0)}x)" if n_info else "NO"
        b_queried = f"YES ({b_info.get('query_count', 0)}x)" if b_info else "NO"
        n_result = dns_result_str(n_info) if n_info else "N/A"
        b_result = dns_result_str(b_info) if b_info else "*** NEVER QUERIED ***"

        ws.cell(row=i, column=1, value=domain)
        ws.cell(row=i, column=2, value=category)
        ws.cell(row=i, column=3, value=n_queried)
        ws.cell(row=i, column=4, value=n_result)
        ws.cell(row=i, column=5, value=b_queried)
        ws.cell(row=i, column=6, value=b_result)

        # Color normal columns
        n_q_cell = ws.cell(row=i, column=3)
        n_r_cell = ws.cell(row=i, column=4)
        if "YES" in n_queried:
            if "no A record" in n_result:
                n_q_cell.fill = YELLOW_FILL
                n_r_cell.fill = YELLOW_FILL
            elif "N/A" not in n_result:
                n_q_cell.fill = GREEN_FILL
                n_r_cell.fill = GREEN_FILL
        else:
            n_q_cell.fill = GRAY_FILL
            n_r_cell.fill = GRAY_FILL

        # Color broken columns
        b_q_cell = ws.cell(row=i, column=5)
        b_r_cell = ws.cell(row=i, column=6)
        if "NO" == b_queried:
            b_q_cell.fill = RED_FILL
            b_r_cell.fill = RED_FILL
        elif "SERVFAIL" in b_result or "NXDOMAIN" in b_result or "REFUSED" in b_result:
            b_q_cell.fill = RED_FILL
            b_r_cell.fill = RED_FILL
        elif "no A record" in b_result:
            b_q_cell.fill = YELLOW_FILL
            b_r_cell.fill = YELLOW_FILL
        else:
            b_q_cell.fill = GREEN_FILL
            b_r_cell.fill = GREEN_FILL

    end = r + len(all_domains)
    if all_domains:
        style_data_rows(ws, r + 1, end, len(headers))

    set_col_widths(ws, [38, 25, 18, 45, 18, 45])

    # Summary note
    missing_in_broken = [d for d in n_dns if d not in b_dns]
    missing_in_normal = [d for d in b_dns if d not in n_dns]
    nr = end + 2
    if missing_in_broken:
        ws.cell(row=nr, column=1,
                value=f"MISSING in {b_meta['model']}: {', '.join(missing_in_broken)}").font = RED_BOLD_FONT
        ws.merge_cells(f'A{nr}:F{nr}')
        nr += 1
    if missing_in_normal:
        ws.cell(row=nr, column=1,
                value=f"Only in {b_meta['model']} (not in {n_meta['model']}): {', '.join(missing_in_normal)}").font = Font(bold=True, size=11, color="4472C4")
        ws.merge_cells(f'A{nr}:F{nr}')


def build_boot_comparison(wb, normal, broken):
    """Sheet 3: Boot Sequence Comparison — first N events side by side."""
    ws = wb.create_sheet("Boot Sequence Comparison")

    n_meta = normal["metadata"]
    b_meta = broken["metadata"]

    ws.cell(row=1, column=1,
            value="Firmware Boot Initialization Sequence — Side by Side").font = TITLE_FONT
    ws.merge_cells('A1:F1')

    headers = ["Step", "Boot Action",
               f"{n_meta['model']} (Normal)", "Time",
               f"{b_meta['model']} (Broken)", "Time"]
    r = 3
    for c, h in enumerate(headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(headers))

    # Build boot event lists from DNS + connections
    def build_boot_events(data):
        """Extract first boot events in order."""
        dns = data["dns_summary"]
        events = []
        for domain, info in sorted(dns.items(), key=lambda x: x[1].get("first_query_epoch", 0) or 0):
            category = info.get("category", "Unknown")
            rcodes = info.get("rcodes", {})
            ips = info.get("resolved_ips", [])
            max_answers = info.get("max_answers", 0)

            if "SERVFAIL" in rcodes:
                result = "SERVFAIL (rcode=2)"
            elif "NXDOMAIN" in rcodes:
                result = "NXDOMAIN"
            elif ips:
                result = f"NOERROR -> {', '.join(ips)}"
            elif max_answers == 0 and "NOERROR" in rcodes:
                result = "NOERROR, no A record"
            else:
                result = "N/A"

            epoch = info.get("first_query_epoch", 0) or 0
            events.append({
                "type": "DNS",
                "domain": domain,
                "category": category,
                "result": result,
                "epoch": epoch,
                "ok": bool(ips),
                "fail": "SERVFAIL" in rcodes or "NXDOMAIN" in rcodes or "REFUSED" in rcodes,
            })

        # Add TUTK connections
        tutk = data.get("tutk_servers", [])
        if tutk:
            events.append({
                "type": "TUTK UDP 10240",
                "domain": f"{len(tutk)} master servers",
                "category": "TUTK P2P",
                "result": f"Connected to {', '.join(tutk[:3])}{'...' if len(tutk) > 3 else ''}",
                "epoch": 0,
                "ok": True,
                "fail": False,
            })

        # Add STUN connections
        stun = data.get("stun_servers", [])
        if stun:
            events.append({
                "type": "STUN UDP 3478",
                "domain": f"{len(stun)} STUN servers",
                "category": "STUN/TURN",
                "result": f"Connected to {', '.join(stun[:3])}",
                "epoch": 0,
                "ok": True,
                "fail": False,
            })

        return events

    n_events = build_boot_events(normal)
    b_events = build_boot_events(broken)

    # Build matched step list — use normal as baseline
    # Get first epoch for relative time
    n_timeline = normal.get("timeline_sample", [])
    b_timeline = broken.get("timeline_sample", [])
    n_base = n_timeline[0]["epoch"] if n_timeline else 0
    b_base = b_timeline[0]["epoch"] if b_timeline else 0

    # Match by category + domain
    b_by_domain = {e["domain"]: e for e in b_events}
    b_by_category = {}
    for e in b_events:
        b_by_category.setdefault(e["category"], []).append(e)

    step = 1
    written_b_domains = set()

    for n_ev in n_events:
        row = r + step
        action = f"{n_ev['type']}: {n_ev['category']}"
        n_detail = f"{n_ev['domain']}\n-> {n_ev['result']}"
        n_time = f"T+{n_ev['epoch'] - n_base:.1f}s" if n_ev['epoch'] > 0 else ""

        # Find matching broken event
        b_ev = b_by_domain.get(n_ev["domain"])
        if not b_ev:
            # Try by category
            cat_matches = b_by_category.get(n_ev["category"], [])
            for m in cat_matches:
                if m["domain"] not in written_b_domains:
                    b_ev = m
                    break

        if b_ev:
            b_detail = f"{b_ev['domain']}\n-> {b_ev['result']}"
            b_time = f"T+{b_ev['epoch'] - b_base:.1f}s" if b_ev['epoch'] > 0 else ""
            written_b_domains.add(b_ev["domain"])
            fill = GREEN_FILL if b_ev["ok"] else (RED_FILL if b_ev["fail"] else YELLOW_FILL)
        else:
            b_detail = "*** NEVER QUERIED ***"
            b_time = "N/A"
            fill = RED_FILL

        ws.cell(row=row, column=1, value=str(step))
        ws.cell(row=row, column=2, value=action)
        ws.cell(row=row, column=3, value=n_detail)
        ws.cell(row=row, column=4, value=n_time)
        ws.cell(row=row, column=5, value=b_detail)
        ws.cell(row=row, column=6, value=b_time)
        ws.cell(row=row, column=5).fill = fill
        if "NEVER" in b_detail:
            ws.cell(row=row, column=5).font = Font(bold=True, color="C00000")
        ws.row_dimensions[row].height = 45

        step += 1

    # Add broken-only events
    for b_ev in b_events:
        if b_ev["domain"] not in written_b_domains:
            row = r + step
            action = f"{b_ev['type']}: {b_ev['category']}"
            ws.cell(row=row, column=1, value=str(step))
            ws.cell(row=row, column=2, value=action)
            ws.cell(row=row, column=3, value="NOT IN NORMAL DEVICE")
            ws.cell(row=row, column=4, value="N/A")
            ws.cell(row=row, column=5, value=f"{b_ev['domain']}\n-> {b_ev['result']}")
            ws.cell(row=row, column=6, value=f"T+{b_ev['epoch'] - b_base:.1f}s" if b_ev['epoch'] > 0 else "")
            ws.cell(row=row, column=3).fill = GRAY_FILL
            fill = GREEN_FILL if b_ev["ok"] else (RED_FILL if b_ev["fail"] else YELLOW_FILL)
            ws.cell(row=row, column=5).fill = fill
            ws.row_dimensions[row].height = 45
            step += 1

    end = r + step - 1
    if step > 1:
        style_data_rows(ws, r + 1, end, len(headers))

    set_col_widths(ws, [6, 32, 50, 10, 50, 10])


def build_tutk_verification(wb, normal, broken):
    """Sheet 4: TUTK P2P Verification."""
    ws = wb.create_sheet("TUTK P2P Verification")

    n_meta = normal["metadata"]
    b_meta = broken["metadata"]

    ws.cell(row=1, column=1, value="TUTK / P2P Server Verification").font = TITLE_FONT
    ws.merge_cells('A1:E1')

    headers = ["Check", "Scope",
               f"{n_meta['model']} Result", f"{b_meta['model']} Result", "Verdict"]
    r = 3
    for c, h in enumerate(headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(headers))

    n_tutk_dns = normal.get("tutk_dns_all_devices", [])
    b_tutk_dns = broken.get("tutk_dns_all_devices", [])
    n_tutk = normal.get("tutk_servers", [])
    b_tutk = broken.get("tutk_servers", [])
    n_stun = normal.get("stun_servers", [])
    b_stun = broken.get("stun_servers", [])

    checks = [
        ("DNS: iotcplatform",
         "All DNS queries in capture",
         ", ".join([d for d in n_tutk_dns if "iotc" in d]) or "0 matches",
         ", ".join([d for d in b_tutk_dns if "iotc" in d]) or "0 matches"),
        ("DNS: kalay",
         "All DNS queries in capture",
         ", ".join([d for d in n_tutk_dns if "kalay" in d]) or "0 matches",
         ", ".join([d for d in b_tutk_dns if "kalay" in d]) or "0 matches"),
        ("UDP port 10240 (TUTK)",
         "All packets",
         f"{len(n_tutk)} servers: {', '.join(n_tutk[:3])}" if n_tutk else "0 servers",
         f"{len(b_tutk)} servers: {', '.join(b_tutk[:3])}" if b_tutk else "0 servers"),
        ("UDP port 3478 (STUN)",
         "All packets",
         f"{len(n_stun)} servers: {', '.join(n_stun[:3])}" if n_stun else "0 servers",
         f"{len(b_stun)} servers: {', '.join(b_stun[:3])}" if b_stun else "0 servers"),
    ]

    for i, (check, scope, n_result, b_result) in enumerate(checks, start=r + 1):
        ws.cell(row=i, column=1, value=check)
        ws.cell(row=i, column=2, value=scope)
        ws.cell(row=i, column=3, value=n_result)
        ws.cell(row=i, column=4, value=b_result)

        # Color normal
        n_cell = ws.cell(row=i, column=3)
        if "0" not in n_result.split()[0]:
            n_cell.fill = GREEN_FILL
        else:
            n_cell.fill = GRAY_FILL

        # Color broken
        b_cell = ws.cell(row=i, column=4)
        if "0" in b_result.split()[0]:
            b_cell.fill = RED_FILL
            ws.cell(row=i, column=5, value="MISSING on " + b_meta['model'])
            ws.cell(row=i, column=5).fill = RED_FILL
        else:
            b_cell.fill = GREEN_FILL
            ws.cell(row=i, column=5, value="PRESENT")
            ws.cell(row=i, column=5).fill = GREEN_FILL

    end = r + len(checks)
    style_data_rows(ws, r + 1, end, len(headers))
    auto_width(ws, len(headers))


def build_normal_connections(wb, normal):
    """Sheet 5: Normal device connection map."""
    ws = wb.create_sheet(f"{normal['metadata']['model']} Connections")
    meta = normal["metadata"]

    ws.cell(row=1, column=1,
            value=f"{meta['model']} (Normal) — All External Connections").font = TITLE_FONT
    ws.merge_cells('A1:G1')

    headers = ["Destination IP", "Protocol", "Ports", "Domain", "Service", "Direction", "Packets"]
    r = 3
    for c, h in enumerate(headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(headers))

    dns = normal["dns_summary"]
    ip_to_domain = {}
    ip_to_category = {}
    for domain, info in dns.items():
        for ip in info.get("resolved_ips", []):
            ip_to_domain[ip] = domain
            ip_to_category[ip] = info.get("category", "Unknown")

    connections = normal.get("connections", [])
    ext_conns = [c for c in connections if not c["ip"].endswith(".1") and "," not in c["ip"]]

    for i, conn in enumerate(ext_conns, start=r + 1):
        ip = conn["ip"]
        domain = conn.get("domain") or ip_to_domain.get(ip, "")
        category = ip_to_category.get(ip, "")
        ports = conn.get("ports", [])

        if "10240" in ports:
            category = category or "TUTK P2P Master"
        elif "3478" in ports:
            category = category or "STUN/TURN"
        elif "10000" in ports:
            category = category or "P2P Local"
        elif "123" in ports:
            category = category or "NTP"

        ws.cell(row=i, column=1, value=ip)
        ws.cell(row=i, column=2, value=", ".join(conn.get("protocols", [])))
        ws.cell(row=i, column=3, value=", ".join(ports) if ports else "N/A")
        ws.cell(row=i, column=4, value=domain)
        ws.cell(row=i, column=5, value=category)
        ws.cell(row=i, column=6, value=conn.get("direction", ""))
        ws.cell(row=i, column=7, value=conn.get("packets", 0))

        apply_service_color(ws.cell(row=i, column=5), category)

    end = r + len(ext_conns)
    if ext_conns:
        style_data_rows(ws, r + 1, end, len(headers))
    auto_width(ws, len(headers))


def build_broken_timeline(wb, broken):
    """Sheet 6: Broken device activity timeline."""
    ws = wb.create_sheet(f"{broken['metadata']['model']} Timeline")
    meta = broken["metadata"]

    ws.cell(row=1, column=1,
            value=f"{meta['model']} (Under Investigation) — Activity Timeline").font = TITLE_FONT
    ws.merge_cells('A1:G1')

    timeline = broken.get("timeline_sample", [])
    dns = broken["dns_summary"]
    device_ip = meta["device_ip"]

    if not timeline:
        ws.cell(row=3, column=1, value="No timeline data available.")
        return

    # Build lookups
    ip_to_domain = {}
    ip_to_category = {}
    for domain, info in dns.items():
        for ip in info.get("resolved_ips", []):
            ip_to_domain[ip] = domain
            ip_to_category[ip] = info.get("category", "")

    headers = ["Time", "Timestamp", "Event", "Domain / Target",
               "Port", "Result", "Interpretation"]
    r = 3
    for c, h in enumerate(headers, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(headers))

    base_epoch = timeline[0]["epoch"]

    for idx, event in enumerate(timeline[:200]):
        row = r + 1 + idx
        rel = event["epoch"] - base_epoch
        ts = datetime.fromtimestamp(event["epoch"]).strftime("%H:%M:%S.%f")[:-3]
        direction = event["direction"]
        target_ip = event["dst"] if direction == "outbound" else event["src"]
        proto = event["protocol"]
        domain = ip_to_domain.get(target_ip, "")
        category = ip_to_category.get(target_ip, "")
        port = event.get("tcp_dst") or event.get("udp_dst") or ""

        if proto == "DNS":
            event_type = "DNS Query" if direction == "outbound" else "DNS Response"
        elif proto in ("ICMP", "ICMPv6"):
            event_type = "ICMP Ping" if direction == "outbound" else "ICMP Reply"
        elif proto == "NTP":
            event_type = "NTP"
        elif proto in ("TCP", "HTTP"):
            event_type = f"TCP {port}" if port else proto
        elif proto == "UDP":
            event_type = f"UDP {port}" if port else "UDP"
        else:
            event_type = proto

        target_str = f"{domain} ({target_ip})" if domain else target_ip

        # Determine interpretation
        interp = category
        if "10240" in str(port):
            interp = "TUTK Master Server"
        elif "3478" in str(port):
            interp = "STUN/TURN"

        ws.cell(row=row, column=1, value=f"T+{rel:.1f}s")
        ws.cell(row=row, column=2, value=ts)
        ws.cell(row=row, column=3, value=event_type)
        ws.cell(row=row, column=4, value=target_str)
        ws.cell(row=row, column=5, value=str(port) if port else "")
        ws.cell(row=row, column=6, value="")
        ws.cell(row=row, column=7, value=interp)

        for c in range(1, 8):
            ws.cell(row=row, column=c).border = THIN_BORDER
            ws.cell(row=row, column=c).alignment = WRAP_ALIGN

    set_col_widths(ws, [14, 18, 14, 38, 10, 22, 40])

    if len(timeline) > 200:
        notice_row = r + 202
        ws.cell(row=notice_row, column=1,
                value=f"... showing first 200 of {len(timeline)} events."
                ).font = ITALIC_GRAY_FONT


def build_root_cause_sheet(wb, normal, broken):
    """Sheet 7: Root Cause Analysis — evidence-based."""
    ws = wb.create_sheet("Root Cause Analysis")

    b_meta = broken["metadata"]
    n_meta = normal["metadata"]
    n_dns = normal["dns_summary"]
    b_dns = broken["dns_summary"]

    ws.cell(row=1, column=1,
            value=f"Root Cause Analysis: {b_meta['model']} Behavioral Differences").font = TITLE_FONT
    ws.merge_cells('A1:C1')

    # Evidence section
    r = 3
    ws.cell(row=r, column=1, value="Evidence").font = SECTION_FONT
    r += 1
    evi_h = ["#", "Evidence", "Analysis"]
    for c, h in enumerate(evi_h, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(evi_h))

    evidence = []
    evi_num = 1

    # Auto-generate evidence from data differences
    # E1: DNS domain count difference
    n_count = len(n_dns)
    b_count = len(b_dns)
    if n_count != b_count:
        evidence.append((
            f"E{evi_num}",
            f"{n_meta['model']} queries {n_count} unique DNS domains; {b_meta['model']} queries only {b_count}.",
            f"{n_count - b_count} domains are missing from {b_meta['model']}, indicating entire code paths that never execute."
        ))
        evi_num += 1

    # E2: Missing domains
    missing = [d for d in n_dns if d not in b_dns]
    if missing:
        evidence.append((
            f"E{evi_num}",
            f"Domains queried by {n_meta['model']} but NEVER by {b_meta['model']}: {', '.join(missing)}",
            "These services never initialize on the broken device. "
            "Missing domains are the strongest signal — they indicate entire code paths that never execute."
        ))
        evi_num += 1

    # E3: DNS failures in broken device
    for domain, info in b_dns.items():
        rcodes = info.get("rcodes", {})
        if "SERVFAIL" in rcodes or "NXDOMAIN" in rcodes or "REFUSED" in rcodes:
            fail_type = list(set(rcodes.keys()) - {"NOERROR"})[0] if rcodes else "UNKNOWN"
            qcount = info.get("query_count", 0)
            evidence.append((
                f"E{evi_num}",
                f"{b_meta['model']}: {domain} returns {fail_type} (query count: {qcount}x)",
                f"DNS resolution for {domain} consistently fails. "
                f"This could be blocking subsequent initialization if the firmware uses synchronous DNS."
            ))
            evi_num += 1

    # E4: TUTK difference
    n_tutk = normal.get("tutk_servers", [])
    b_tutk = broken.get("tutk_servers", [])
    if n_tutk and not b_tutk:
        evidence.append((
            f"E{evi_num}",
            f"{n_meta['model']} connects to {len(n_tutk)} TUTK servers; {b_meta['model']} connects to NONE.",
            "TUTK P2P infrastructure is completely absent from the broken device. "
            "This is the proximate cause of the P2P connectivity failure."
        ))
        evi_num += 1

    # E5: STUN difference
    n_stun = normal.get("stun_servers", [])
    b_stun = broken.get("stun_servers", [])
    if n_stun and not b_stun:
        evidence.append((
            f"E{evi_num}",
            f"{n_meta['model']} has {len(n_stun)} STUN servers; {b_meta['model']} has NONE.",
            "NAT traversal is not operational on the broken device."
        ))
        evi_num += 1

    # E6: Internet check works on both
    n_google = n_dns.get("www.google.com", {})
    b_google = b_dns.get("www.google.com", {})
    if n_google.get("resolved_ips") and b_google.get("resolved_ips"):
        evidence.append((
            f"E{evi_num}",
            "Internet connectivity check (www.google.com) succeeds on BOTH devices.",
            "The network/internet connection itself is fine. "
            "The issue is specific to certain services not initializing, not a general connectivity problem."
        ))
        evi_num += 1

    for ev in evidence:
        r += 1
        for c, val in enumerate(ev, 1):
            ws.cell(row=r, column=c, value=val)

    if evidence:
        style_data_rows(ws, r - len(evidence) + 1, r, len(evi_h))

    # Root cause hypotheses
    r += 2
    ws.cell(row=r, column=1, value="Root Cause Hypotheses").font = SECTION_FONT
    r += 1
    rc_h = ["Confidence", "Root Cause", "Explanation"]
    for c, h in enumerate(rc_h, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(rc_h))

    hypotheses = []

    # Check for synchronous blocking pattern
    failed_domains = [d for d, info in b_dns.items()
                      if any(k in info.get("rcodes", {}) for k in ("SERVFAIL", "NXDOMAIN", "REFUSED"))]
    if failed_domains and missing:
        hypotheses.append((
            "HIGH",
            "Synchronous DNS blocking in firmware init function",
            f"DNS failure on {', '.join(failed_domains)} may block all subsequent service initialization. "
            f"Missing services ({', '.join(missing[:3])}) suggest the code never proceeds past the failing DNS call. "
            f"Pattern: dns_resolve(failing_domain) -> error -> skip all downstream init -> retry loop.\n\n"
            f"To confirm: Fix the DNS record for {failed_domains[0]} and check if missing services appear."
        ))

    if missing and not failed_domains:
        hypotheses.append((
            "MEDIUM",
            "Configuration difference removes service entries",
            f"Domains missing from {b_meta['model']} may have been removed from the device configuration. "
            f"Check if server config changes inadvertently removed domain entries for: {', '.join(missing)}"
        ))

    if not hypotheses:
        hypotheses.append((
            "LOW",
            "Further investigation needed",
            "The available data does not clearly indicate a single root cause. "
            "Consider capturing more data or testing specific services individually."
        ))

    for hyp in hypotheses:
        r += 1
        for c, val in enumerate(hyp, 1):
            ws.cell(row=r, column=c, value=val)
        conf_cell = ws.cell(row=r, column=1)
        apply_status_color(conf_cell)

    if hypotheses:
        style_data_rows(ws, r - len(hypotheses) + 1, r, len(rc_h))

    # Recommended actions
    r += 2
    ws.cell(row=r, column=1, value="Recommended Actions").font = SECTION_FONT
    r += 1
    act_h = ["Priority", "Action", "Expected Outcome"]
    for c, h in enumerate(act_h, 1):
        ws.cell(row=r, column=c, value=h)
    style_header(ws, r, len(act_h))

    actions = []
    if failed_domains:
        actions.append((
            "1 (Immediate)",
            f"Fix DNS resolution for {', '.join(failed_domains)}. "
            "Add/fix A records so the domain resolves successfully.",
            f"If root cause is synchronous blocking, fixing DNS should immediately restore "
            f"all missing services ({', '.join(missing[:3])})."
        ))

    actions.append((
        "2 (Code Fix)",
        "Review firmware init function. Ensure each service initializes independently. "
        "One DNS failure should not block other services.",
        "Prevents this class of bugs. Future DNS issues affect only the specific failed service."
    ))

    actions.append((
        "3 (Testing)",
        "Add regression test: configure one service domain to unresolvable, "
        "verify other services still initialize.",
        "Catches synchronous blocking regressions."
    ))

    for act in actions:
        r += 1
        for c, val in enumerate(act, 1):
            ws.cell(row=r, column=c, value=val)

    if actions:
        style_data_rows(ws, r - len(actions) + 1, r, len(act_h))

    set_col_widths(ws, {'A': 18, 'B': 70, 'C': 60})


def main():
    parser = argparse.ArgumentParser(description="Generate two-device comparison Excel report")
    parser.add_argument("--normal", required=True, help="JSON file for the normal/reference device")
    parser.add_argument("--broken", required=True, help="JSON file for the broken/under-investigation device")
    parser.add_argument("--output", required=True, help="Output Excel file path")
    args = parser.parse_args()

    with open(args.normal) as f:
        normal = json.load(f)
    with open(args.broken) as f:
        broken = json.load(f)

    n_model = normal["metadata"]["model"]
    b_model = broken["metadata"]["model"]
    print(f"Generating comparison: {n_model} (normal) vs {b_model} (broken)...")

    wb = openpyxl.Workbook()

    build_executive_summary(wb, normal, broken)
    build_dns_comparison(wb, normal, broken)
    build_boot_comparison(wb, normal, broken)
    build_tutk_verification(wb, normal, broken)
    build_normal_connections(wb, normal)
    build_broken_timeline(wb, broken)
    build_root_cause_sheet(wb, normal, broken)

    # Ensure output directory exists
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    wb.save(args.output)
    print(f"Comparison report saved to: {args.output}")


if __name__ == "__main__":
    main()
