#!/usr/bin/env python3
"""
Packet Filter for NVR Analysis
Filters large PCAPNG files by device IP to create smaller, optimized files for analysis.

This script uses TShark to extract only packets related to a specific device IP,
significantly reducing file size and improving analysis performance on lower-spec systems.

Usage:
    python3 filter_packets.py -i input.pcapng -o output.pcapng --device-ip 192.168.8.109
    python3 filter_packets.py -i input.pcapng -o output.pcapng --device-ip 192.168.8.109 --bidirectional
"""

import argparse
import subprocess
import sys
import os
import time
import re
from pathlib import Path


def validate_ip_address(ip):
    """Validate IP address format"""
    pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
    if not pattern.match(ip):
        return False

    parts = ip.split('.')
    for part in parts:
        if int(part) > 255:
            return False
    return True


def check_tshark_installed():
    """Check if TShark is installed and accessible"""
    try:
        result = subprocess.run(
            ['tshark', '--version'],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            version_line = result.stdout.split('\n')[0]
            print(f"✓ TShark found: {version_line}")
            return True
        return False
    except FileNotFoundError:
        print("❌ Error: TShark not found. Please install Wireshark/TShark.")
        print("   macOS: brew install wireshark")
        print("   Linux: sudo apt-get install tshark")
        return False
    except Exception as e:
        print(f"❌ Error checking TShark: {e}")
        return False


def get_file_size_mb(file_path):
    """Get file size in MB"""
    size_bytes = os.path.getsize(file_path)
    return size_bytes / (1024 * 1024)


def get_packet_count(pcapng_path):
    """Get total packet count from PCAPNG file using TShark"""
    try:
        cmd = [
            'tshark',
            '-r', str(pcapng_path),
            '-T', 'fields',
            '-e', 'frame.number'
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300
        )

        if result.returncode == 0:
            lines = result.stdout.strip().split('\n')
            return len([line for line in lines if line.strip()])
        return None
    except Exception as e:
        print(f"⚠ Warning: Could not count packets: {e}")
        return None


def filter_packets(input_path, output_path, device_ip, bidirectional=False, quiet=False):
    """
    Filter PCAPNG file by device IP using TShark

    Args:
        input_path: Path to input PCAPNG file
        output_path: Path to output filtered PCAPNG file
        device_ip: Device IP address to filter
        bidirectional: If True, include both src and dst traffic
        quiet: If True, suppress verbose output (for use as module)

    Returns:
        bool: True if successful, False otherwise
    """

    # Build TShark filter
    if bidirectional:
        display_filter = f"ip.src=={device_ip} or ip.dst=={device_ip}"
        filter_desc = "bidirectional traffic (src or dst)"
    else:
        # Include outbound traffic + DNS responses (for IP-domain mapping)
        display_filter = f"ip.src=={device_ip} or (ip.dst=={device_ip} and dns.flags.response==1)"
        filter_desc = "outbound traffic + DNS responses"

    if not quiet:
        print(f"\n{'=' * 80}")
        print("PACKET FILTERING")
        print(f"{'=' * 80}")
        print(f"Input file:  {input_path}")
        print(f"Output file: {output_path}")
        print(f"Device IP:   {device_ip}")
        print(f"Filter type: {filter_desc}")
        print(f"Display filter: {display_filter}")
        print(f"{'=' * 80}\n")

    # Build TShark command
    cmd = [
        'tshark',
        '-r', str(input_path),
        '-w', str(output_path),
        '-Y', display_filter
    ]

    if not quiet:
        print("Starting TShark filtering process...")
        print("This may take several minutes for large files...\n")

    start_time = time.time()

    try:
        # Run TShark with real-time output
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        # Wait for completion
        stdout, stderr = process.communicate(timeout=3600)

        elapsed_time = time.time() - start_time

        if process.returncode != 0:
            if not quiet:
                print(f"❌ TShark filtering failed!")
                print(f"Error output: {stderr}")
            return False

        # Check if output file was created
        if not os.path.exists(output_path):
            if not quiet:
                print("❌ Error: Output file was not created")
            return False

        if not quiet:
            print(f"✓ Filtering completed in {elapsed_time:.1f} seconds\n")
        return True

    except subprocess.TimeoutExpired:
        if not quiet:
            print("❌ Error: TShark filtering timed out after 1 hour")
        process.kill()
        return False
    except Exception as e:
        if not quiet:
            print(f"❌ Error during filtering: {e}")
        return False


def display_statistics(input_path, output_path, device_ip):
    """Display file size and packet count statistics"""

    print(f"\n{'=' * 80}")
    print("FILTERING STATISTICS")
    print(f"{'=' * 80}\n")

    # File sizes
    input_size_mb = get_file_size_mb(input_path)
    output_size_mb = get_file_size_mb(output_path)
    reduction_pct = ((input_size_mb - output_size_mb) / input_size_mb) * 100

    print(f"File Sizes:")
    print(f"  Original:  {input_size_mb:,.2f} MB")
    print(f"  Filtered:  {output_size_mb:,.2f} MB")
    print(f"  Reduction: {reduction_pct:.1f}%")
    print(f"  Saved:     {input_size_mb - output_size_mb:,.2f} MB\n")

    # Estimated analysis time savings
    estimated_original_time = input_size_mb / 100  # Rough estimate: 100 MB/min
    estimated_filtered_time = output_size_mb / 100
    time_saved = estimated_original_time - estimated_filtered_time

    print(f"Estimated Analysis Time:")
    print(f"  Original file: ~{estimated_original_time:.1f} minutes")
    print(f"  Filtered file: ~{estimated_filtered_time:.1f} minutes")
    print(f"  Time saved:    ~{time_saved:.1f} minutes per analysis\n")

    print(f"{'=' * 80}")
    print("✓ FILTERING COMPLETE!")
    print(f"{'=' * 80}\n")
    print(f"Filtered file saved to: {output_path}")
    print(f"You can now use this file with nvr_packet_analyzer.py for faster analysis.\n")


def main():
    parser = argparse.ArgumentParser(
        description='Filter PCAPNG files by device IP for optimized NVR analysis',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Filter packets from device 192.168.8.109 (outbound only)
  python3 filter_packets.py -i capture.pcapng -o filtered.pcapng --device-ip 192.168.8.109

  # Include bidirectional traffic (both src and dst)
  python3 filter_packets.py -i capture.pcapng -o filtered.pcapng --device-ip 192.168.8.109 --bidirectional

  # Short form
  python3 filter_packets.py -i in.pcapng -o out.pcapng -d 192.168.8.109
        """
    )

    parser.add_argument(
        '-i', '--input',
        required=True,
        help='Input PCAPNG file path'
    )

    parser.add_argument(
        '-o', '--output',
        required=True,
        help='Output filtered PCAPNG file path'
    )

    parser.add_argument(
        '-d', '--device-ip',
        required=True,
        help='Device IP address to filter (e.g., 192.168.8.109)'
    )

    parser.add_argument(
        '--bidirectional',
        action='store_true',
        help='Include both source and destination traffic (default: source only)'
    )

    args = parser.parse_args()

    # Validate inputs
    input_path = Path(args.input)
    output_path = Path(args.output)
    device_ip = args.device_ip

    # Check if input file exists
    if not input_path.exists():
        print(f"❌ Error: Input file not found: {input_path}")
        sys.exit(1)

    # Validate IP address
    if not validate_ip_address(device_ip):
        print(f"❌ Error: Invalid IP address format: {device_ip}")
        print("   Expected format: xxx.xxx.xxx.xxx (e.g., 192.168.8.109)")
        sys.exit(1)

    # Check if output file already exists
    if output_path.exists():
        response = input(f"⚠ Warning: Output file already exists: {output_path}\n  Overwrite? (y/n): ")
        if response.lower() != 'y':
            print("Operation cancelled.")
            sys.exit(0)
        os.remove(output_path)

    # Check if TShark is installed
    if not check_tshark_installed():
        sys.exit(1)

    # Check disk space (rough estimate: assume output is 10% of input size)
    input_size_mb = get_file_size_mb(input_path)
    estimated_output_mb = input_size_mb * 0.1  # Conservative estimate

    print(f"\nInput file size: {input_size_mb:,.2f} MB")
    print(f"Estimated output: ~{estimated_output_mb:,.2f} MB (actual may vary)")

    # Perform filtering
    success = filter_packets(input_path, output_path, device_ip, args.bidirectional)

    if not success:
        sys.exit(1)

    # Display statistics
    display_statistics(input_path, output_path, device_ip)

    sys.exit(0)


if __name__ == "__main__":
    main()
