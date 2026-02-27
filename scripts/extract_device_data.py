#!/usr/bin/env python3
"""Extract device network data from pcapng files using tshark -> JSON.

Usage:
    python3 extract_device_data.py --pcapng capture.pcapng --device-ip 192.168.50.116 --model NVR-IC8-8 --output data.json
    python3 extract_device_data.py --pcapng a.pcapng --pcapng b.pcapng --device-ip 192.168.0.125 --model WNVR-C20-8 --output data.json
"""

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from datetime import datetime

# Known domain -> category mapping
DOMAIN_CATEGORIES = {
    "iotcplatform": "TUTK P2P Global",
    "kalay": "TUTK P2P Kalay",
    "tutk": "TUTK P2P",
    "nightowlconnect": "Cloud Storage",
    "nightowlsuper": "OTA Update",
    "nightowldvr": "Push Server",
    "no-protect": "Push Server",
    "notification": "Push Server",
    "google.com": "Internet Check",
    "nist.gov": "NTP",
    "ntp.org": "NTP",
    "pool.ntp.org": "NTP",
    "tuya": "Tuya IoT",
    "amazonaws": "AWS Cloud",
}

RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def categorize_domain(domain):
    """Categorize a domain by matching against known patterns."""
    d = domain.lower()
    for pattern, category in DOMAIN_CATEGORIES.items():
        if pattern in d:
            return category
    return "Unknown"


def run_tshark(pcapng, display_filter, fields, timeout=120):
    """Run tshark and return list of tab-separated rows."""
    cmd = ["tshark", "-r", pcapng, "-Y", display_filter, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        lines = [l for l in result.stdout.strip().split("\n") if l.strip()]
        return [l.split("\t") for l in lines]
    except subprocess.TimeoutExpired:
        print(f"  WARNING: tshark timed out on {pcapng}", file=sys.stderr)
        return []
    except FileNotFoundError:
        print("ERROR: tshark not found. Install Wireshark/TShark.", file=sys.stderr)
        sys.exit(1)


def extract_from_file(pcapng, device_ip, bidirectional=True):
    """Extract all data layers from a single pcapng file."""
    ip_filter = f"ip.src=={device_ip} or ip.dst=={device_ip}" if bidirectional else f"ip.src=={device_ip}"

    print(f"  Extracting timeline from {pcapng}...")
    timeline_rows = run_tshark(pcapng, ip_filter, [
        "frame.number", "frame.time_epoch", "frame.time_relative",
        "ip.src", "ip.dst", "_ws.col.Protocol",
        "tcp.dstport", "tcp.srcport", "udp.dstport", "udp.srcport",
        "frame.len", "icmp.type", "icmp.code",
    ])

    print(f"  Extracting DNS queries...")
    dns_query_rows = run_tshark(pcapng, f"ip.src=={device_ip} and dns.flags.response==0", [
        "frame.time_epoch", "dns.qry.name", "dns.qry.type",
    ])

    print(f"  Extracting DNS responses...")
    dns_resp_rows = run_tshark(pcapng, f"ip.dst=={device_ip} and dns.flags.response==1", [
        "frame.time_epoch", "dns.qry.name", "dns.flags.rcode", "dns.a", "dns.count.answers",
    ])

    print(f"  Extracting TUTK/P2P traffic (UDP 10240)...")
    tutk_rows = run_tshark(pcapng, f"udp.port==10240 and ({ip_filter})", [
        "frame.time_epoch", "ip.src", "ip.dst", "udp.dstport",
    ])

    print(f"  Extracting STUN/TURN traffic (UDP 3478)...")
    stun_rows = run_tshark(pcapng, f"udp.port==3478 and ({ip_filter})", [
        "frame.time_epoch", "ip.src", "ip.dst",
    ])

    print(f"  Extracting TCP SYN connections...")
    tcp_rows = run_tshark(pcapng, f"tcp and ip.src=={device_ip} and tcp.flags.syn==1 and tcp.flags.ack==0", [
        "frame.time_epoch", "ip.dst", "tcp.dstport",
    ])

    # Also search for TUTK keywords in ALL DNS (not just device) for verification
    print(f"  Searching entire capture for TUTK keywords...")
    tutk_dns_all = run_tshark(pcapng, 'dns.qry.name contains "tutk" or dns.qry.name contains "iotc" or dns.qry.name contains "kalay" or dns.qry.name contains "p2p"', [
        "dns.qry.name",
    ])

    return {
        "timeline": timeline_rows,
        "dns_queries": dns_query_rows,
        "dns_responses": dns_resp_rows,
        "tutk_traffic": tutk_rows,
        "stun_traffic": stun_rows,
        "tcp_connections": tcp_rows,
        "tutk_dns_all_devices": tutk_dns_all,
    }


def parse_safe_float(val, default=0.0):
    try:
        return float(val) if val else default
    except (ValueError, TypeError):
        return default


def parse_safe_int(val, default=0):
    try:
        return int(val) if val else default
    except (ValueError, TypeError):
        return default


def build_json(raw_data_list, device_ip, model, pcapng_files):
    """Build structured JSON from raw tshark extractions (possibly from multiple files)."""
    # Merge data from all files
    all_timeline = []
    all_dns_queries = []
    all_dns_responses = []
    all_tutk = []
    all_stun = []
    all_tcp = []
    all_tutk_dns_all = []

    for raw in raw_data_list:
        all_timeline.extend(raw["timeline"])
        all_dns_queries.extend(raw["dns_queries"])
        all_dns_responses.extend(raw["dns_responses"])
        all_tutk.extend(raw["tutk_traffic"])
        all_stun.extend(raw["stun_traffic"])
        all_tcp.extend(raw["tcp_connections"])
        all_tutk_dns_all.extend(raw["tutk_dns_all_devices"])

    # Sort timeline by epoch
    all_timeline.sort(key=lambda r: parse_safe_float(r[1] if len(r) > 1 else "0"))

    # Build timeline events
    timeline = []
    min_epoch = None
    max_epoch = None
    for row in all_timeline:
        if len(row) < 6:
            continue
        epoch = parse_safe_float(row[1])
        if min_epoch is None or epoch < min_epoch:
            min_epoch = epoch
        if max_epoch is None or epoch > max_epoch:
            max_epoch = epoch

        event = {
            "frame": parse_safe_int(row[0]),
            "epoch": epoch,
            "relative": parse_safe_float(row[2]),
            "src": row[3],
            "dst": row[4],
            "protocol": row[5],
            "tcp_dst": row[6] if len(row) > 6 and row[6] else None,
            "tcp_src": row[7] if len(row) > 7 and row[7] else None,
            "udp_dst": row[8] if len(row) > 8 and row[8] else None,
            "udp_src": row[9] if len(row) > 9 and row[9] else None,
            "length": parse_safe_int(row[10] if len(row) > 10 else "0"),
            "icmp_type": row[11] if len(row) > 11 and row[11] else None,
            "icmp_code": row[12] if len(row) > 12 and row[12] else None,
            "direction": "outbound" if row[3] == device_ip else "inbound",
        }
        timeline.append(event)

    # Build DNS summary
    dns_summary = defaultdict(lambda: {
        "category": "Unknown",
        "query_count": 0,
        "response_count": 0,
        "rcodes": defaultdict(int),
        "resolved_ips": set(),
        "answer_counts": [],
        "first_query_epoch": None,
        "last_query_epoch": None,
    })

    for row in all_dns_queries:
        if len(row) < 2 or not row[1]:
            continue
        domain = row[1].rstrip(".")
        epoch = parse_safe_float(row[0])
        entry = dns_summary[domain]
        entry["query_count"] += 1
        entry["category"] = categorize_domain(domain)
        if entry["first_query_epoch"] is None or epoch < entry["first_query_epoch"]:
            entry["first_query_epoch"] = epoch
        if entry["last_query_epoch"] is None or epoch > entry["last_query_epoch"]:
            entry["last_query_epoch"] = epoch

    for row in all_dns_responses:
        if len(row) < 3 or not row[1]:
            continue
        domain = row[1].rstrip(".")
        rcode = parse_safe_int(row[2])
        ips_str = row[3] if len(row) > 3 and row[3] else ""
        answers = parse_safe_int(row[4] if len(row) > 4 else "0")
        entry = dns_summary[domain]
        entry["response_count"] += 1
        rcode_name = RCODE_NAMES.get(rcode, f"RCODE_{rcode}")
        entry["rcodes"][rcode_name] += 1
        entry["answer_counts"].append(answers)
        if ips_str:
            for ip in ips_str.split(","):
                ip = ip.strip()
                if ip:
                    entry["resolved_ips"].add(ip)

    # Build connections
    connections = defaultdict(lambda: {"protocol": set(), "ports": set(), "packets": 0, "bytes": 0, "domain": None, "direction": None})
    ip_to_domain = {}

    for domain, info in dns_summary.items():
        for ip in info["resolved_ips"]:
            ip_to_domain[ip] = domain

    for event in timeline:
        if event["src"] == device_ip:
            dst = event["dst"]
            conn = connections[dst]
            conn["protocol"].add(event["protocol"])
            conn["direction"] = "outbound"
            for p in [event["tcp_dst"], event["udp_dst"]]:
                if p:
                    conn["ports"].add(p)
        elif event["dst"] == device_ip:
            src = event["src"]
            conn = connections[src]
            conn["protocol"].add(event["protocol"])
            if conn["direction"] is None:
                conn["direction"] = "inbound"
        key = event["dst"] if event["src"] == device_ip else event["src"]
        connections[key]["packets"] += 1
        connections[key]["bytes"] += event["length"]
        if key in ip_to_domain:
            connections[key]["domain"] = ip_to_domain[key]

    # TUTK servers
    tutk_servers = set()
    for row in all_tutk:
        if len(row) < 3:
            continue
        src, dst = row[1], row[2]
        if src == device_ip:
            tutk_servers.add(dst)
        elif dst == device_ip:
            tutk_servers.add(src)

    # STUN servers
    stun_servers = set()
    for row in all_stun:
        if len(row) < 3:
            continue
        src, dst = row[1], row[2]
        if src == device_ip:
            stun_servers.add(dst)
        elif dst == device_ip:
            stun_servers.add(src)

    # TCP connections (SYN)
    tcp_conns = []
    for row in all_tcp:
        if len(row) < 3:
            continue
        tcp_conns.append({
            "epoch": parse_safe_float(row[0]),
            "dst_ip": row[1],
            "dst_port": parse_safe_int(row[2]),
            "domain": ip_to_domain.get(row[1]),
        })

    # TUTK keyword search results (all devices)
    tutk_keywords_found = set()
    for row in all_tutk_dns_all:
        if row and row[0]:
            tutk_keywords_found.add(row[0].rstrip("."))

    # Detect phases (find gaps > 3s in outbound activity with new domains/ports)
    outbound_events = [e for e in timeline if e["src"] == device_ip]
    phases = []
    if outbound_events:
        current_phase_start = outbound_events[0]["epoch"]
        current_phase_events = [outbound_events[0]]
        for i in range(1, len(outbound_events)):
            gap = outbound_events[i]["epoch"] - outbound_events[i - 1]["epoch"]
            if gap > 10:  # 10 second gap = new phase
                phases.append({
                    "start_epoch": current_phase_start,
                    "end_epoch": outbound_events[i - 1]["epoch"],
                    "event_count": len(current_phase_events),
                })
                current_phase_start = outbound_events[i]["epoch"]
                current_phase_events = [outbound_events[i]]
            else:
                current_phase_events.append(outbound_events[i])
        phases.append({
            "start_epoch": current_phase_start,
            "end_epoch": outbound_events[-1]["epoch"],
            "event_count": len(current_phase_events),
        })

    # Build capture time info
    capture_start = datetime.fromtimestamp(min_epoch).strftime("%Y-%m-%d %H:%M:%S") if min_epoch else None
    capture_end = datetime.fromtimestamp(max_epoch).strftime("%Y-%m-%d %H:%M:%S") if max_epoch else None
    duration = (max_epoch - min_epoch) if min_epoch and max_epoch else 0

    # Serialize
    dns_summary_serializable = {}
    for domain, info in dns_summary.items():
        dns_summary_serializable[domain] = {
            "category": info["category"],
            "query_count": info["query_count"],
            "response_count": info["response_count"],
            "rcodes": dict(info["rcodes"]),
            "resolved_ips": sorted(info["resolved_ips"]),
            "max_answers": max(info["answer_counts"]) if info["answer_counts"] else 0,
            "first_query_epoch": info["first_query_epoch"],
            "last_query_epoch": info["last_query_epoch"],
        }

    conn_serializable = []
    for ip, info in connections.items():
        if ip == device_ip or ip.startswith("224.") or ip.startswith("239.") or ip == "255.255.255.255":
            continue
        conn_serializable.append({
            "ip": ip,
            "protocols": sorted(info["protocol"]),
            "ports": sorted(info["ports"]),
            "packets": info["packets"],
            "bytes": info["bytes"],
            "domain": info["domain"],
            "direction": info["direction"],
        })

    result = {
        "metadata": {
            "model": model,
            "device_ip": device_ip,
            "capture_files": pcapng_files,
            "extraction_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "capture_start": capture_start,
            "capture_end": capture_end,
            "capture_duration_seconds": round(duration, 1),
            "total_device_packets": len(timeline),
        },
        "dns_summary": dns_summary_serializable,
        "connections": conn_serializable,
        "tutk_servers": sorted(tutk_servers),
        "stun_servers": sorted(stun_servers),
        "tcp_connections": tcp_conns,
        "tutk_dns_all_devices": sorted(tutk_keywords_found),
        "phases": phases,
        "timeline_sample": timeline[:500],  # First 500 events for boot sequence
    }
    return result


def main():
    parser = argparse.ArgumentParser(description="Extract device network data from pcapng -> JSON")
    parser.add_argument("--pcapng", action="append", required=True, help="Pcapng file(s) to analyze")
    parser.add_argument("--device-ip", required=True, help="Device IP address")
    parser.add_argument("--model", required=True, help="Device model name")
    parser.add_argument("--output", required=True, help="Output JSON file path")
    parser.add_argument("--bidirectional", action="store_true", default=True, help="Include bidirectional traffic")
    args = parser.parse_args()

    print(f"Extracting data for {args.model} ({args.device_ip})")
    print(f"Capture files: {args.pcapng}")

    raw_data_list = []
    for pcapng in args.pcapng:
        print(f"\nProcessing {pcapng}...")
        raw = extract_from_file(pcapng, args.device_ip, args.bidirectional)
        raw_data_list.append(raw)

    print("\nBuilding structured JSON...")
    result = build_json(raw_data_list, args.device_ip, args.model, args.pcapng)

    with open(args.output, "w") as f:
        json.dump(result, f, indent=2)

    dns_count = len(result["dns_summary"])
    conn_count = len(result["connections"])
    tutk_count = len(result["tutk_servers"])
    stun_count = len(result["stun_servers"])
    print(f"\nExtraction complete:")
    print(f"  DNS domains:      {dns_count}")
    print(f"  Connections:       {conn_count}")
    print(f"  TUTK servers:      {tutk_count}")
    print(f"  STUN servers:      {stun_count}")
    print(f"  Timeline events:   {len(result['timeline_sample'])}")
    print(f"  Output:            {args.output}")


if __name__ == "__main__":
    main()
