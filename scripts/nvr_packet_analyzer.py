#!/usr/bin/env python3
"""
NVR Packet Capture Analyzer
Automates analysis of Wireshark captures, links IPs to domains, flags suspicious patterns
Uses tshark (Wireshark CLI) to parse packets
"""

import socket
import csv
import json
import subprocess
import re
from collections import defaultdict, Counter
from datetime import datetime
from pathlib import Path

# Known suspicious IP ranges and services
SUSPICIOUS_SERVICES = {
    "google": ["8.8.", "34.", "142.250", "35.184", "35.185"],
    "aws": ["3.", "18.", "54."],
    "aliyun": ["47.104", "118.190", "120.27"],
    "liquid_web": ["50.28", "67.43", "67.225"],
    "datadog": ["3.233"],
}

KNOWN_SERVICES = {
    "8.8.4.4": "Google DNS",
    "8.8.8.8": "Google DNS",
    "1.1.1.1": "Cloudflare DNS",
}

class PacketAnalyzer:
    @staticmethod
    def get_device_ip_from_user():
        """Prompt user for device IP address with validation"""
        ip_pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')

        while True:
            ip = input("\nEnter device IP address (e.g., 192.168.8.101): ").strip()

            # Validate format
            if not ip_pattern.match(ip):
                print("❌ Error: Invalid IP format. Use xxx.xxx.xxx.xxx")
                continue

            # Validate octets (0-255)
            octets = ip.split('.')
            try:
                if all(0 <= int(octet) <= 255 for octet in octets):
                    print(f"✓ Using device IP: {ip}")
                    return ip
                else:
                    print("❌ Error: IP octets must be 0-255")
            except ValueError:
                print("❌ Error: IP octets must be numbers")

    def __init__(self, pcapng_path, csv_path, device_ip, output_dir=None, output_prefix=None):
        self.pcapng_path = pcapng_path
        self.csv_path = csv_path
        self.device_ip = device_ip
        # Output directory: use provided dir or same directory as pcapng
        self.output_dir = Path(output_dir) if output_dir else Path(pcapng_path).parent
        # Output prefix: use provided prefix or derive from pcapng filename
        self.output_prefix = output_prefix if output_prefix else Path(pcapng_path).stem
        self.packets_data = defaultdict(lambda: {
            "packets": 0,
            "bytes": 0,
            "protocols": set(),
            "ports": set(),
            "flags": [],
            "payloads": []
        })
        self.dns_cache = {}
        self.dns_queries = []  # List of dicts: {timestamp, query_name, query_type, response_ips}
        self.ip_domain_mapping = {}  # {ip: {"domains": set(), "sources": set()}}
        self.whitelist = []  # List of whitelist entries

    def _get_output_path(self, suffix):
        """Generate output path in configured directory with given suffix"""
        return str(self.output_dir / f"{self.output_prefix}_{suffix}")

    def _add_to_ip_domain_mapping(self, ip, domain, source):
        """Add entry to IP-domain mapping table"""
        if ip not in self.ip_domain_mapping:
            self.ip_domain_mapping[ip] = {"domains": set(), "sources": set()}

        self.ip_domain_mapping[ip]["domains"].add(domain)
        self.ip_domain_mapping[ip]["sources"].add(source)

    def reverse_dns_lookup(self, ip):
        """Perform reverse DNS lookup with caching"""
        if ip in self.dns_cache:
            return self.dns_cache[ip]

        try:
            hostname = socket.gethostbyaddr(ip)[0]
            self.dns_cache[ip] = hostname
            # Add to IP-domain mapping with rDNS source
            if hostname:
                self._add_to_ip_domain_mapping(ip, hostname, "rDNS")
            return hostname
        except (socket.herror, socket.timeout):
            self.dns_cache[ip] = None
            return None

    def identify_service(self, ip):
        """Identify service by IP range"""
        for service, ranges in SUSPICIOUS_SERVICES.items():
            for ip_range in ranges:
                if ip.startswith(ip_range):
                    return service.replace("_", " ").title()
        return None

    def flag_suspicious_patterns(self, ip, protocol, port, payload_size, domain=None):
        """Flag suspicious connections (filtering out whitelisted items)"""
        flags = []

        # Check whitelist FIRST
        is_whitelisted, whitelist_entry = self.check_whitelist(ip, domain, port)

        if is_whitelisted:
            # Add whitelist flag
            service_name = whitelist_entry["service_name"]
            flags.append(f"WHITELISTED: {service_name}")
            # Return early with just whitelist flag for cleaner reporting
            return flags

        # Cloud provider connections
        service = self.identify_service(ip)
        if service:
            flags.append(f"Cloud Service: {service}")

        # Non-standard ports
        if protocol in ["UDP", "TCP"]:
            if port and port > 30000:
                flags.append(f"Non-standard port: {port}")
            if port == 53:
                flags.append("DNS Query")
            if port == 123:
                flags.append("NTP (Time Sync)")

        # China-based services (Aliyun)
        if ip.startswith("120.27") or ip.startswith("47.104"):
            flags.append("⚠ China-based IP (Aliyun)")

        # Encrypted/binary payloads
        if payload_size > 0:
            flags.append(f"Payload: {payload_size} bytes")

        return flags

    def parse_pcapng(self):
        """Parse PCAPNG file using tshark and extract packet information"""
        print(f"Parsing {self.pcapng_path}...")

        try:
            # Use tshark to extract packet details
            cmd = [
                "tshark",
                "-r", str(self.pcapng_path),
                "-T", "fields",
                "-e", "ip.src",
                "-e", "ip.dst",
                "-e", "ip.proto",
                "-e", "tcp.dstport",
                "-e", "udp.dstport",
                "-e", "frame.len",
                "-E", "separator=|",
                "-Y", f"ip.src=={self.device_ip}"
            ]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)

            if result.returncode != 0:
                print(f"tshark error: {result.stderr}")
                return False

            lines = result.stdout.strip().split('\n')
            print(f"Found {len(lines)} packets from NVR")

            for line in lines:
                if not line.strip():
                    continue

                parts = line.split('|')
                if len(parts) < 6:
                    continue

                try:
                    src_ip = parts[0].strip()
                    dst_ip = parts[1].strip()
                    ip_proto = parts[2].strip()
                    tcp_port = parts[3].strip()
                    udp_port = parts[4].strip()
                    frame_len = int(parts[5].strip()) if parts[5].strip() else 0

                    if src_ip != self.device_ip:
                        continue

                    key = f"{src_ip} -> {dst_ip}"
                    protocol = "Unknown"
                    port = None
                    payload_size = 0

                    # Determine protocol
                    if tcp_port:
                        protocol = "TCP"
                        port = int(tcp_port)
                        payload_size = frame_len - 54  # Rough estimate
                    elif udp_port:
                        protocol = "UDP"
                        port = int(udp_port)
                        payload_size = frame_len - 42
                    elif ip_proto == "1":
                        protocol = "ICMP"

                    # Record data
                    self.packets_data[key]["packets"] += 1
                    self.packets_data[key]["bytes"] += frame_len
                    self.packets_data[key]["protocols"].add(protocol)
                    if port:
                        self.packets_data[key]["ports"].add(port)

                    # Get domain from IP mapping if available
                    domain = None
                    if dst_ip in self.ip_domain_mapping:
                        domains = self.ip_domain_mapping[dst_ip]["domains"]
                        domain = list(domains)[0] if domains else None

                    # Flag suspicious patterns
                    flags = self.flag_suspicious_patterns(dst_ip, protocol, port, payload_size, domain)
                    self.packets_data[key]["flags"].extend(flags)

                except (ValueError, IndexError) as e:
                    continue

            return True

        except FileNotFoundError:
            print("Error: tshark not found. Install Wireshark to get tshark")
            return False
        except Exception as e:
            print(f"Error parsing PCAPNG: {e}")
            return False

    def parse_dns_queries(self):
        """Parse DNS queries from the device using tshark"""
        print(f"\nParsing DNS queries from {self.device_ip}...")

        try:
            # Extract DNS queries (requests from device)
            cmd = [
                "tshark",
                "-r", str(self.pcapng_path),
                "-T", "fields",
                "-e", "frame.time_epoch",      # Timestamp
                "-e", "dns.qry.name",           # Query name
                "-e", "dns.qry.type",           # Query type (1=A, 28=AAAA, etc.)
                "-E", "separator=|",
                "-Y", f"ip.src=={self.device_ip} and dns.flags.response==0"  # Queries only
            ]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)

            if result.returncode != 0:
                print(f"⚠ tshark DNS error: {result.stderr}")
                return False

            lines = result.stdout.strip().split('\n')
            print(f"✓ Found {len(lines)} DNS queries from device")

            # Query type translation
            type_map = {"1": "A", "28": "AAAA", "5": "CNAME", "15": "MX", "16": "TXT"}

            for line in lines:
                if not line.strip():
                    continue

                parts = line.split('|')
                if len(parts) < 3:
                    continue

                try:
                    timestamp = parts[0].strip()
                    query_name = parts[1].strip()
                    query_type = parts[2].strip()

                    if not query_name:
                        continue

                    query_type_str = type_map.get(query_type, f"TYPE{query_type}")

                    # Store query
                    self.dns_queries.append({
                        "timestamp": timestamp,
                        "query_name": query_name,
                        "query_type": query_type_str,
                        "response_ips": []
                    })

                except (ValueError, IndexError):
                    continue

            # Now get DNS responses and match them
            self._parse_dns_responses()

            return True

        except Exception as e:
            print(f"❌ Error parsing DNS: {e}")
            return False

    def _parse_dns_responses(self):
        """Parse DNS responses and match to queries"""
        try:
            print("Matching DNS responses...")

            cmd = [
                "tshark",
                "-r", str(self.pcapng_path),
                "-T", "fields",
                "-e", "frame.time_epoch",
                "-e", "dns.qry.name",
                "-e", "dns.a",
                "-e", "dns.aaaa",
                "-E", "separator=|",
                "-Y", f"ip.dst=={self.device_ip} and dns.flags.response==1 and (dns.a or dns.aaaa)"
            ]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)

            lines = result.stdout.strip().split('\n')

            # Build response mapping: {query_name: [ip1, ip2, ...]}
            response_map = defaultdict(set)

            for line in lines:
                if not line.strip():
                    continue

                parts = line.split('|')
                if len(parts) < 3:
                    continue

                try:
                    query_name = parts[1].strip()
                    ips = parts[2].strip()

                    if ips and query_name:
                        # DNS.a can contain multiple IPs separated by comma
                        for ip in ips.split(','):
                            ip = ip.strip()
                            if ip:
                                response_map[query_name].add(ip)
                                # Update IP-to-domain mapping
                                self._add_to_ip_domain_mapping(ip, query_name, "DNS")

                except (ValueError, IndexError):
                    continue

            # Match responses to queries
            for query in self.dns_queries:
                query_name = query["query_name"]
                if query_name in response_map:
                    query["response_ips"] = sorted(list(response_map[query_name]))

            print(f"✓ Matched {len([q for q in self.dns_queries if q['response_ips']])} queries with responses")

        except Exception as e:
            print(f"⚠ Error parsing DNS responses: {e}")

    def load_whitelist(self, whitelist_path=None):
        """Load whitelist from CSV file

        Expected CSV format:
        Service_Name,IP,Domain,Ports,Notes

        IP can be exact match or range (e.g., "8.8." for 8.8.x.x)
        Domain can be exact or wildcard (e.g., "*.google.com")
        Ports can be single (443) or range (80,443) or empty
        """
        if whitelist_path is None:
            # Check for whitelist.csv in same directory as pcapng
            base_dir = Path(self.pcapng_path).parent
            whitelist_path = base_dir / "whitelist.csv"

        if not Path(whitelist_path).exists():
            print(f"⚠ No whitelist file found at {whitelist_path}")
            return False

        print(f"Loading whitelist from {whitelist_path}...")

        try:
            with open(whitelist_path, 'r') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    entry = {
                        "service_name": row.get("Service_Name", "").strip(),
                        "ip": row.get("IP", "").strip(),
                        "domain": row.get("Domain", "").strip(),
                        "ports": row.get("Ports", "").strip(),
                        "notes": row.get("Notes", "").strip()
                    }
                    self.whitelist.append(entry)

            print(f"✓ Loaded {len(self.whitelist)} whitelist entries")
            return True

        except Exception as e:
            print(f"❌ Error loading whitelist: {e}")
            return False

    def check_whitelist(self, ip, domain=None, port=None):
        """Check if IP/domain/port combination matches whitelist

        Returns: (is_whitelisted: bool, matching_entry: dict or None)
        """
        for entry in self.whitelist:
            # Check IP match (exact or prefix)
            ip_match = False
            if entry["ip"]:
                if entry["ip"] == ip:
                    ip_match = True
                elif ip.startswith(entry["ip"]):  # Range match (e.g., "8.8.")
                    ip_match = True

            # Check domain match
            domain_match = False
            if entry["domain"] and domain:
                if entry["domain"] == domain:
                    domain_match = True
                elif entry["domain"].startswith("*."):
                    # Wildcard match: *.google.com matches dns.google.com
                    suffix = entry["domain"][1:]  # Remove *
                    if domain.endswith(suffix):
                        domain_match = True

            # Check port match
            port_match = False
            if entry["ports"]:
                if port:
                    # Handle multiple ports: "80,443"
                    allowed_ports = [p.strip() for p in entry["ports"].split(',')]
                    if str(port) in allowed_ports:
                        port_match = True
            else:
                # No port restriction in whitelist
                port_match = True

            # Match if IP or Domain matches, AND port matches (if specified)
            if (ip_match or domain_match) and port_match:
                return (True, entry)

        return (False, None)

    def enrich_csv(self):
        """Enrich existing CSV with packet details"""
        print(f"\nEnriching CSV: {self.csv_path}")

        rows = []
        with open(self.csv_path, 'r') as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        # Add new columns if they don't exist
        fieldnames = reader.fieldnames if hasattr(reader, 'fieldnames') else list(rows[0].keys()) if rows else []
        new_fields = ["Protocol", "Ports", "Flags", "Hostname"]
        for field in new_fields:
            if field not in fieldnames:
                fieldnames.append(field)

        # Enrich rows
        for row in rows:
            src = row.get("Address A", "")
            dst = row.get("Address B", "")
            key = f"{src} -> {dst}"

            if key in self.packets_data:
                data = self.packets_data[key]
                row["Protocol"] = ", ".join(sorted(data["protocols"]))
                row["Ports"] = ", ".join(map(str, sorted(data["ports"])))
                row["Flags"] = "; ".join(set(data["flags"])) if data["flags"] else ""

                # Get hostname
                hostname = self.reverse_dns_lookup(dst)
                row["Hostname"] = hostname if hostname else ""

        # Write enriched CSV
        output_path = self._get_output_path("enriched.csv")
        with open(output_path, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

        print(f"✓ Enriched CSV saved to: {output_path}")
        return output_path

    def generate_report(self):
        """Generate enhanced analysis report with whitelist status and DNS summary"""
        report_path = self._get_output_path("analysis_report.txt")

        print(f"\nGenerating enhanced report: {report_path}")

        with open(report_path, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("NVR NETWORK ANALYSIS REPORT (ENHANCED)\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Device IP: {self.device_ip}\n")
            f.write("=" * 80 + "\n\n")

            # SUMMARY (enhanced)
            f.write("SUMMARY\n")
            f.write("-" * 80 + "\n")
            f.write(f"Total packet flows: {len(self.packets_data)}\n")
            f.write(f"DNS queries captured: {len(self.dns_queries)}\n")
            f.write(f"IP-domain mappings: {len(self.ip_domain_mapping)}\n")
            f.write(f"Whitelist entries loaded: {len(self.whitelist)}\n")
            f.write(f"DNS lookups cached: {len([v for v in self.dns_cache.values() if v])}\n\n")

            # WHITELIST STATISTICS
            whitelisted_count = sum(1 for data in self.packets_data.values()
                                  if any("WHITELISTED:" in flag for flag in data["flags"]))
            non_whitelisted_count = len(self.packets_data) - whitelisted_count

            f.write("WHITELIST STATISTICS\n")
            f.write("-" * 80 + "\n")
            f.write(f"Whitelisted connections: {whitelisted_count}\n")
            f.write(f"Non-whitelisted connections: {non_whitelisted_count}\n\n")

            # WHITELISTED CONNECTIONS
            if whitelisted_count > 0:
                f.write("WHITELISTED CONNECTIONS\n")
                f.write("-" * 80 + "\n")
                for key, data in sorted(self.packets_data.items()):
                    if any("WHITELISTED:" in flag for flag in data["flags"]):
                        src, dst = key.split(" -> ")
                        f.write(f"\n{key}\n")
                        f.write(f"  Protocol(s): {', '.join(sorted(data['protocols']))}\n")
                        f.write(f"  Ports: {', '.join(map(str, sorted(data['ports']))) if data['ports'] else 'N/A'}\n")
                        f.write(f"  Packets: {data['packets']}, Bytes: {data['bytes']}\n")
                        f.write(f"  Status: ")
                        for flag in data['flags']:
                            if "WHITELISTED:" in flag:
                                f.write(f"{flag}\n")
                                break
                f.write("\n")

            # NON-WHITELISTED SUSPICIOUS CONNECTIONS
            f.write("NON-WHITELISTED SUSPICIOUS CONNECTIONS\n")
            f.write("-" * 80 + "\n")
            suspicious_count = 0
            for key, data in sorted(self.packets_data.items()):
                # Only show if has flags AND not whitelisted
                has_suspicious = any(flag for flag in data["flags"]
                                    if not flag.startswith("WHITELISTED:")
                                    and not flag.startswith("Payload:"))

                if has_suspicious:
                    suspicious_count += 1
                    src, dst = key.split(" -> ")
                    f.write(f"\n{key}\n")
                    f.write(f"  Protocol(s): {', '.join(sorted(data['protocols']))}\n")
                    f.write(f"  Ports: {', '.join(map(str, sorted(data['ports']))) if data['ports'] else 'N/A'}\n")
                    f.write(f"  Packets: {data['packets']}, Bytes: {data['bytes']}\n")
                    f.write(f"  Flags:\n")
                    for flag in sorted(set(data['flags'])):
                        if not flag.startswith("Payload:"):  # Reduce noise
                            f.write(f"    • {flag}\n")

            f.write(f"\nTotal non-whitelisted suspicious connections: {suspicious_count}\n\n")

            # DNS QUERY SUMMARY
            f.write("DNS QUERY SUMMARY\n")
            f.write("-" * 80 + "\n")
            unique_domains = set(q["query_name"] for q in self.dns_queries)
            f.write(f"Total DNS queries: {len(self.dns_queries)}\n")
            f.write(f"Unique domains queried: {len(unique_domains)}\n\n")

            # Top queried domains
            if self.dns_queries:
                domain_counts = Counter(q["query_name"] for q in self.dns_queries)
                f.write("Top 10 queried domains:\n")
                for domain, count in domain_counts.most_common(10):
                    f.write(f"  • {domain}: {count} queries\n")
            f.write("\n")

            # Cloud services detected
            f.write("CLOUD SERVICES DETECTED\n")
            f.write("-" * 80 + "\n")
            cloud_services = defaultdict(int)
            for data in self.packets_data.values():
                for flag in data['flags']:
                    if "Cloud Service:" in flag:
                        service = flag.replace("Cloud Service: ", "")
                        cloud_services[service] += 1

            for service, count in sorted(cloud_services.items(), key=lambda x: x[1], reverse=True):
                f.write(f"  {service}: {count} connections\n")

            f.write("\n")

            # Recommendations
            f.write("RECOMMENDATIONS\n")
            f.write("-" * 80 + "\n")
            rec_count = 1

            if suspicious_count > 0:
                f.write(f"  {rec_count}. Review all {suspicious_count} non-whitelisted suspicious connections with NVR vendor\n")
                rec_count += 1
                f.write(f"  {rec_count}. Verify cloud services are documented in product manual\n")
                rec_count += 1
                f.write(f"  {rec_count}. Check if unwanted cloud connectivity can be disabled\n")
                rec_count += 1
                f.write(f"  {rec_count}. Consider network segmentation if services are not authorized\n")
                rec_count += 1

            if cloud_services.get("Aliyun") or any("China" in str(flag) for data in self.packets_data.values() for flag in data["flags"]):
                f.write(f"  {rec_count}. Review data residency compliance (GDPR/CCPA) for China-based connections\n")
                rec_count += 1

            if len(self.whitelist) > 0 and whitelisted_count > 0:
                f.write(f"  {rec_count}. Review whitelisted services to ensure they are still authorized\n")
                rec_count += 1

            if whitelisted_count == 0 and len(self.packets_data) > 0:
                f.write(f"  {rec_count}. Consider creating a whitelist to reduce report noise and identify truly anomalous traffic\n")

            f.write("\n" + "=" * 80 + "\n")

        print(f"✓ Enhanced report saved to: {report_path}")
        return report_path

    def export_ip_conversations(self):
        """Export IP conversation table as CSV

        Columns: Source, Destination, Protocol, Ports, Packets, Bytes, Flags
        """
        output_path = self._get_output_path("ip_conversations.csv")

        print(f"Exporting IP conversations to {output_path}...")

        fieldnames = ["Source", "Destination", "Protocol", "Ports", "Packets", "Bytes", "Flags"]

        try:
            with open(output_path, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()

                for key, data in sorted(self.packets_data.items()):
                    src, dst = key.split(" -> ")

                    row = {
                        "Source": src,
                        "Destination": dst,
                        "Protocol": ", ".join(sorted(data["protocols"])),
                        "Ports": ", ".join(map(str, sorted(data["ports"]))) if data["ports"] else "",
                        "Packets": data["packets"],
                        "Bytes": data["bytes"],
                        "Flags": "; ".join(set(data["flags"])) if data["flags"] else ""
                    }
                    writer.writerow(row)

            print(f"✓ IP conversations saved to: {output_path}")
            return output_path
        except Exception as e:
            print(f"❌ Error exporting IP conversations: {e}")
            return None

    def export_dns_requests(self):
        """Export DNS request table as CSV

        Columns: Timestamp, Query_Name, Query_Type, Response_IPs
        """
        output_path = self._get_output_path("dns_requests.csv")

        print(f"Exporting DNS requests to {output_path}...")

        fieldnames = ["Timestamp", "Query_Name", "Query_Type", "Response_IPs"]

        try:
            with open(output_path, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()

                for query in self.dns_queries:
                    # Convert epoch to readable timestamp
                    try:
                        timestamp = datetime.fromtimestamp(float(query["timestamp"])).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
                    except (ValueError, TypeError):
                        timestamp = query["timestamp"]

                    row = {
                        "Timestamp": timestamp,
                        "Query_Name": query["query_name"],
                        "Query_Type": query["query_type"],
                        "Response_IPs": ", ".join(query["response_ips"]) if query["response_ips"] else ""
                    }
                    writer.writerow(row)

            print(f"✓ DNS requests saved to: {output_path}")
            return output_path
        except Exception as e:
            print(f"❌ Error exporting DNS requests: {e}")
            return None

    def export_ip_domain_mapping(self):
        """Export IP-to-domain mapping table as CSV

        Columns: IP_Address, Domain_Names, Sources
        """
        output_path = self._get_output_path("ip_domain_mapping.csv")

        print(f"Exporting IP-domain mapping to {output_path}...")

        fieldnames = ["IP_Address", "Domain_Names", "Sources"]

        try:
            with open(output_path, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()

                for ip, data in sorted(self.ip_domain_mapping.items()):
                    row = {
                        "IP_Address": ip,
                        "Domain_Names": ", ".join(sorted(data["domains"])),
                        "Sources": ", ".join(sorted(data["sources"]))
                    }
                    writer.writerow(row)

            print(f"✓ IP-domain mapping saved to: {output_path}")
            return output_path
        except Exception as e:
            print(f"❌ Error exporting IP-domain mapping: {e}")
            return None

    def export_whitelist_report(self):
        """Export whitelist matches as separate CSV for review"""
        output_path = self._get_output_path("whitelist_matches.csv")

        print(f"Exporting whitelist matches to {output_path}...")

        fieldnames = ["Source", "Destination", "Service_Name", "Whitelist_Rule", "Packets", "Bytes"]

        try:
            with open(output_path, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()

                for key, data in sorted(self.packets_data.items()):
                    # Check if this connection has whitelist flags
                    whitelist_flags = [fl for fl in data["flags"] if "WHITELISTED:" in fl]

                    if whitelist_flags:
                        src, dst = key.split(" -> ")

                        for flag in whitelist_flags:
                            service_name = flag.replace("WHITELISTED: ", "")

                            row = {
                                "Source": src,
                                "Destination": dst,
                                "Service_Name": service_name,
                                "Whitelist_Rule": flag,
                                "Packets": data["packets"],
                                "Bytes": data["bytes"]
                            }
                            writer.writerow(row)

            print(f"✓ Whitelist matches saved to: {output_path}")
            return output_path
        except Exception as e:
            print(f"❌ Error exporting whitelist matches: {e}")
            return None


def main():
    # Step 1: Get device IP from user
    device_ip = PacketAnalyzer.get_device_ip_from_user()

    # Step 2: Setup file paths
    pcapng = Path("/Users/daniel/Downloads/envr_only.pcapng")
    csv_file = Path("/Users/daniel/Downloads/ENVR_Wireshark_Log_Analysis_with_Domain_20251208_152837.csv")

    if not pcapng.exists():
        print(f"❌ Error: {pcapng} not found")
        return

    if not csv_file.exists():
        print(f"❌ Error: {csv_file} not found")
        return

    # Step 3: Create analyzer with device IP
    analyzer = PacketAnalyzer(str(pcapng), str(csv_file), device_ip)

    # Step 4: Load whitelist (optional)
    analyzer.load_whitelist()

    # Step 5: Parse packet data
    if not analyzer.parse_pcapng():
        print("❌ Packet parsing failed")
        return

    # Step 6: Parse DNS queries
    analyzer.parse_dns_queries()

    # Step 7: Enrich original CSV
    analyzer.enrich_csv()

    # Step 8: Export new CSV tables
    analyzer.export_ip_conversations()
    analyzer.export_dns_requests()
    analyzer.export_ip_domain_mapping()
    if analyzer.whitelist:
        analyzer.export_whitelist_report()

    # Step 9: Generate enhanced report
    analyzer.generate_report()

    print("\n" + "=" * 80)
    print("✓ ANALYSIS COMPLETE!")
    print("=" * 80)
    print("\nOutput files generated:")
    print(f"  • {pcapng.name.replace('.pcapng', '')}_enriched.csv")
    print(f"  • {pcapng.name.replace('.pcapng', '')}_ip_conversations.csv")
    print(f"  • {pcapng.name.replace('.pcapng', '')}_dns_requests.csv")
    print(f"  • {pcapng.name.replace('.pcapng', '')}_ip_domain_mapping.csv")
    if analyzer.whitelist:
        print(f"  • {pcapng.name.replace('.pcapng', '')}_whitelist_matches.csv")
    print(f"  • {pcapng.name.replace('.pcapng', '')}_analysis_report.txt")


if __name__ == "__main__":
    main()
