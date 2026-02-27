#!/usr/bin/env python3
"""
Universal NVR Packet Analyzer

A single CLI tool for analyzing network traffic from any NVR device.
Replaces device-specific scripts with a flexible, parameterized approach.

Usage:
    python3 analyze_nvr.py -i capture.pcapng -d 192.168.8.109 -m BTN8-8
    python3 analyze_nvr.py --input capture.pcapng --device-ip 192.168.1.50 --model ENVR-12

For help:
    python3 analyze_nvr.py --help
"""

import argparse
import sys
import os
import re
from pathlib import Path

# Import local modules
from filter_packets import filter_packets, validate_ip_address, check_tshark_installed, get_file_size_mb
from nvr_packet_analyzer import PacketAnalyzer


def create_output_directory(base_dir, model_name):
    """Create output directory for the device model"""
    output_dir = Path(base_dir) / model_name
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def derive_model_name(input_path, device_ip):
    """Derive model name from filename or IP if not provided"""
    filename = Path(input_path).stem

    # Try to extract model name from common patterns
    # E.g., "BTN8-8_网络抓包分析" -> "BTN8-8"
    # E.g., "ENVR12_capture" -> "ENVR12"
    patterns = [
        r'^([A-Z]{2,10}[-_]?\d+[-_]?\d*)',  # BTN8-8, ENVR12, NVR-X
        r'^([A-Za-z]+\d+)',                  # Model123
    ]

    for pattern in patterns:
        match = re.match(pattern, filename)
        if match:
            return match.group(1).replace('_', '-')

    # Fall back to IP-based name
    return f"NVR-{device_ip.replace('.', '_')}"


def main():
    parser = argparse.ArgumentParser(
        description='Universal NVR Packet Analyzer - Analyze network traffic from any NVR device',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic usage
  python3 analyze_nvr.py -i capture.pcapng -d 192.168.8.109 -m BTN8-8

  # Specify custom output directory
  python3 analyze_nvr.py -i capture.pcapng -d 192.168.8.109 -m BTN8-8 -o ./reports

  # Skip filtering (use input file directly)
  python3 analyze_nvr.py -i small_capture.pcapng -d 192.168.8.109 --skip-filter

  # Use whitelist for compliance checking
  python3 analyze_nvr.py -i capture.pcapng -d 192.168.8.109 -m BTN8-8 -w whitelist.csv

  # Include bidirectional traffic in filter
  python3 analyze_nvr.py -i capture.pcapng -d 192.168.8.109 -m BTN8-8 --bidirectional

Output Structure:
  output/
  ├── BTN8-8/
  │   ├── filtered_192.168.8.109.pcapng
  │   ├── ip_conversations.csv
  │   ├── dns_requests.csv
  │   ├── ip_domain_mapping.csv
  │   └── analysis_report.txt
  └── ENVR-12/
      └── ...
        """
    )

    parser.add_argument(
        '-i', '--input',
        required=True,
        help='Path to input PCAPNG file'
    )

    parser.add_argument(
        '-d', '--device-ip',
        required=True,
        help='Device IP address (e.g., 192.168.8.109)'
    )

    parser.add_argument(
        '-m', '--model',
        default=None,
        help='Model/device name (e.g., BTN8-8). If not provided, derived from filename'
    )

    parser.add_argument(
        '-o', '--output-dir',
        default='./output',
        help='Base output directory (default: ./output)'
    )

    parser.add_argument(
        '-w', '--whitelist',
        default=None,
        help='Path to whitelist CSV file for compliance checking'
    )

    parser.add_argument(
        '--skip-filter',
        action='store_true',
        help='Skip filtering step, use input file directly (for small or pre-filtered files)'
    )

    parser.add_argument(
        '--bidirectional',
        action='store_true',
        help='Include bidirectional traffic in filter (both src and dst)'
    )

    parser.add_argument(
        '--force-refilter',
        action='store_true',
        help='Force re-filtering even if filtered file exists'
    )

    args = parser.parse_args()

    # Validate input file
    input_path = Path(args.input).resolve()
    if not input_path.exists():
        print(f"Error: Input file not found: {input_path}")
        sys.exit(1)

    # Validate IP address
    device_ip = args.device_ip
    if not validate_ip_address(device_ip):
        print(f"Error: Invalid IP address format: {device_ip}")
        sys.exit(1)

    # Derive or use provided model name
    model_name = args.model if args.model else derive_model_name(str(input_path), device_ip)

    # Create output directory
    output_dir = create_output_directory(args.output_dir, model_name)

    # Check TShark installation
    if not check_tshark_installed():
        sys.exit(1)

    # Header
    print("\n" + "=" * 80)
    print("UNIVERSAL NVR PACKET ANALYZER")
    print("=" * 80)
    print(f"Input file:    {input_path}")
    print(f"File size:     {get_file_size_mb(input_path):.2f} MB")
    print(f"Device IP:     {device_ip}")
    print(f"Model:         {model_name}")
    print(f"Output dir:    {output_dir}")
    if args.whitelist:
        print(f"Whitelist:     {args.whitelist}")
    print("=" * 80)

    # Determine which file to analyze
    if args.skip_filter:
        # Use input file directly
        analysis_file = str(input_path)
        print("\n[SKIP] Filtering skipped, using input file directly")
    else:
        # Check for existing filtered file
        filtered_filename = f"filtered_{device_ip}.pcapng"
        filtered_path = output_dir / filtered_filename

        if filtered_path.exists() and not args.force_refilter:
            print(f"\n[REUSE] Found existing filtered file: {filtered_path}")
            print(f"        Size: {get_file_size_mb(filtered_path):.2f} MB")
            print("        Use --force-refilter to regenerate")
            analysis_file = str(filtered_path)
        else:
            # Filter packets
            print("\n" + "-" * 80)
            print("STEP 1: FILTERING PACKETS")
            print("-" * 80)

            success = filter_packets(
                input_path=str(input_path),
                output_path=str(filtered_path),
                device_ip=device_ip,
                bidirectional=args.bidirectional,
                quiet=False
            )

            if not success:
                print("Error: Packet filtering failed")
                sys.exit(1)

            analysis_file = str(filtered_path)

            # Show size reduction
            original_size = get_file_size_mb(input_path)
            filtered_size = get_file_size_mb(filtered_path)
            reduction = ((original_size - filtered_size) / original_size) * 100
            print(f"Size reduction: {original_size:.2f} MB -> {filtered_size:.2f} MB ({reduction:.1f}% smaller)")

    # Run analysis
    print("\n" + "-" * 80)
    print("STEP 2: ANALYZING PACKETS")
    print("-" * 80)

    # Create analyzer with output directory configuration
    output_prefix = f"{model_name}_{device_ip.replace('.', '_')}"
    analyzer = PacketAnalyzer(
        pcapng_path=analysis_file,
        csv_path=analysis_file,  # Not used for core analysis
        device_ip=device_ip,
        output_dir=str(output_dir),
        output_prefix=output_prefix
    )

    # Load whitelist if provided
    if args.whitelist:
        whitelist_path = Path(args.whitelist)
        if whitelist_path.exists():
            analyzer.whitelist_path = str(whitelist_path)
            analyzer.load_whitelist()
        else:
            print(f"Warning: Whitelist file not found: {args.whitelist}")

    # Parse packets
    print("\nParsing packets...")
    if not analyzer.parse_pcapng():
        print("Error: Packet parsing failed")
        sys.exit(1)

    # Parse DNS
    print("Extracting DNS queries...")
    analyzer.parse_dns_queries()

    # Export reports
    print("\nGenerating reports...")
    analyzer.export_ip_conversations()
    analyzer.export_dns_requests()
    analyzer.export_ip_domain_mapping()
    if analyzer.whitelist:
        analyzer.export_whitelist_report()

    # Generate analysis report
    analyzer.generate_report()

    # Summary
    print("\n" + "=" * 80)
    print("ANALYSIS COMPLETE")
    print("=" * 80)
    print(f"\nOutput files in: {output_dir}/")
    print(f"  - {output_prefix}_ip_conversations.csv")
    print(f"  - {output_prefix}_dns_requests.csv")
    print(f"  - {output_prefix}_ip_domain_mapping.csv")
    if analyzer.whitelist:
        print(f"  - {output_prefix}_whitelist_matches.csv")
    print(f"  - {output_prefix}_analysis_report.txt")
    if not args.skip_filter:
        print(f"  - filtered_{device_ip}.pcapng (reusable)")

    print("\nTo analyze another device:")
    print(f"  python3 analyze_nvr.py -i <other.pcapng> -d <other_ip> -m <model>")
    print()


if __name__ == "__main__":
    main()
