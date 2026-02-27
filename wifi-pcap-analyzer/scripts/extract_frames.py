#!/usr/bin/env python3
"""
WiFi Frame Extractor (Enhanced with Smart Filtering)
Extract frames between a specific STA-AP pair from a capture file.

Features:
- Smart ACK/CTS association using timing correlation (SIFS)
- Precise filtering: only includes frames truly between STA and AP
- Batch export for large frame sets
- Detailed statistics

Supports extraction of:
- Data frames (QoS Data, Null Data)
- Management frames (Beacon, Probe, Auth, Assoc, Deauth, etc.)
- Control frames (ACK, RTS, CTS, Block ACK) with intelligent association

Smart Filtering Logic:
- ACK frames are associated by timing (SIFS = ~10-16μs) to determine sender
- CTS frames are matched to their preceding RTS
- Only ACK/CTS between the specified STA-AP pair are included
"""

import argparse
import subprocess
import sys
import os
import tempfile
from pathlib import Path
from typing import Optional, Tuple, List
from collections import defaultdict


class WiFiFrameExtractor:
    # SIFS timing (in seconds) - SIFS is ~10-16μs, allow margin for capture jitter
    SIFS_THRESHOLD = 0.001

    # Frame type/subtype definitions
    FRAME_SUBTYPES = {
        0x00: "Assoc Request",
        0x01: "Assoc Response",
        0x04: "Probe Request",
        0x05: "Probe Response",
        0x08: "Beacon",
        0x0a: "Disassociation",
        0x0b: "Authentication",
        0x0c: "Deauthentication",
        0x0d: "Action",
        0x18: "Block ACK",
        0x19: "Block ACK Request",
        0x1b: "RTS",
        0x1c: "CTS",
        0x1d: "ACK",
        0x20: "Data",
        0x21: "Data + CF-Ack",
        0x22: "Data + CF-Poll",
        0x23: "Data + CF-Ack + CF-Poll",
        0x24: "Null Data",
        0x25: "CF-Ack",
        0x26: "CF-Poll",
        0x27: "CF-Ack + CF-Poll",
        0x28: "QoS Data",
        0x29: "QoS + CF-Ack",
        0x2a: "QoS + CF-Poll",
        0x2b: "QoS + CF-Ack + CF-Poll",
        0x2c: "QoS Null",
        0x2d: "Reserved",
        0x2e: "Reserved",
        0x2f: "QoS + CF-Poll + CF-Ack",
    }

    def __init__(self, pcap_file: str, sta_mac: str, ap_mac: str,
                 output_file: Optional[str] = None,
                 smart_mode: bool = True,
                 include_beacon: bool = True):
        self.pcap_file = Path(pcap_file)
        self.sta_mac = sta_mac.lower()
        self.ap_mac = ap_mac.lower()
        self.smart_mode = smart_mode
        self.include_beacon = include_beacon
        self.stats = defaultdict(int)
        # Set output_file after smart_mode is set
        self.output_file = Path(output_file) if output_file else self._default_output()

        # Validate input file exists
        if not self.pcap_file.exists():
            raise FileNotFoundError(f"PCAP file not found: {pcap_file}")

    def _default_output(self) -> Path:
        """Generate default output filename"""
        suffix = "_smart" if self.smart_mode else "_filtered"
        return self.pcap_file.parent / f"{self.pcap_file.stem}{suffix}.pcap"

    def check_tshark(self) -> bool:
        """Verify tshark is installed"""
        try:
            subprocess.run(
                ["tshark", "-v"],
                capture_output=True,
                text=True,
                check=True
            )
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

    def extract_all_frames(self) -> List[dict]:
        """
        Extract all frames from the pcap file with full address information.
        Returns list of frame dictionaries.
        """
        print(f"[*] Extracting frames from {self.pcap_file}...")

        cmd = [
            "tshark", "-r", str(self.pcap_file),
            "-T", "fields",
            "-e", "frame.number",
            "-e", "frame.time_relative",
            "-e", "wlan.fc.type_subtype",
            "-e", "wlan.sa",
            "-e", "wlan.da",
            "-e", "wlan.ta",
            "-e", "wlan.ra",
            "-E", "separator=|",
            "-E", "occurrence=f"
        ]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            lines = result.stdout.strip().split('\n')

            frames = []
            for line in lines:
                if not line.strip():
                    continue
                parts = line.split('|')
                if len(parts) < 7:
                    continue

                frame = {
                    'number': int(parts[0]) if parts[0] else 0,
                    'time': float(parts[1]) if parts[1] else 0.0,
                    'type_subtype': int(parts[2], 16) if parts[2] else -1,
                    'sa': parts[3].lower() if parts[3] else '',
                    'da': parts[4].lower() if parts[4] else '',
                    'ta': parts[5].lower() if parts[5] else '',
                    'ra': parts[6].lower() if parts[6] else '',
                }
                frames.append(frame)

            print(f"[+] Extracted {len(frames)} total frames")
            return frames

        except subprocess.CalledProcessError as e:
            print(f"[-] Error extracting frames: {e}")
            return []

    def is_ap_sta_frame(self, frame: dict) -> bool:
        """
        Check if frame is directly between AP and STA (has both addresses).
        This handles data and management frames with multiple addresses.
        """
        addrs = {frame['sa'], frame['da'], frame['ta'], frame['ra']}
        addrs.discard('')  # Remove empty strings

        # Check if both AP and STA addresses are present
        return self.ap_mac in addrs and self.sta_mac in addrs

    def is_single_addr_frame(self, frame: dict) -> bool:
        """Check if frame is ACK or CTS (single address frames)."""
        return frame['type_subtype'] in [0x1c, 0x1d]  # CTS, ACK

    def find_preceding_frame(self, frames: List[dict], idx: int, target_ra: str) -> Optional[dict]:
        """
        Find the frame that this ACK/CTS is responding to.
        Look backwards for a frame sent TO the device that sent this ACK/CTS.
        """
        if idx == 0:
            return None

        current_time = frames[idx]['time']

        # Look at previous frames within SIFS window
        for i in range(idx - 1, max(idx - 10, -1), -1):
            prev_frame = frames[i]
            time_diff = current_time - prev_frame['time']

            # Outside SIFS window
            if time_diff > self.SIFS_THRESHOLD:
                break

            # Skip other ACK/CTS frames
            if self.is_single_addr_frame(prev_frame):
                continue

            # Check if previous frame was sent to the ACK/CTS receiver
            # If prev_frame DA/RA == current ACK's RA, then ACK sender == prev_frame's destination
            if prev_frame['da'] == target_ra or prev_frame['ra'] == target_ra:
                return prev_frame

        return None

    def determine_ack_sender(self, frames: List[dict], idx: int) -> Optional[str]:
        """
        Determine who sent this ACK based on the preceding frame.

        ACK.RA = address of device being acknowledged (the one that sent previous frame)
        ACK sender = device that received the previous frame
        """
        ack_frame = frames[idx]
        ack_ra = ack_frame['ra']  # This is who is being ACKed (sent prev frame)

        # Find the frame being acknowledged
        prev_frame = self.find_preceding_frame(frames, idx, ack_ra)

        if prev_frame is None:
            return None  # Can't determine sender

        # The ACK sender is the recipient of the previous frame
        if prev_frame['da']:
            return prev_frame['da']
        if prev_frame['ra']:
            return prev_frame['ra']

        return None

    def determine_cts_sender(self, frames: List[dict], idx: int) -> Optional[str]:
        """
        Determine who sent this CTS based on the preceding RTS.

        CTS.RA = RTS sender (who sent the RTS)
        CTS sender = RTS.RA (who the RTS was sent to)
        """
        cts_frame = frames[idx]
        cts_ra = cts_frame['ra']  # This is who sent the RTS

        # Find the preceding RTS
        for i in range(idx - 1, max(idx - 5, -1), -1):
            prev_frame = frames[i]
            time_diff = cts_frame['time'] - prev_frame['time']

            if time_diff > self.SIFS_THRESHOLD:
                break

            # Found the RTS
            if prev_frame['type_subtype'] == 0x1b:  # RTS
                if prev_frame['ta'] == cts_ra:
                    # CTS sender is the RTS receiver
                    return prev_frame['ra']

        return None

    def filter_frames_smart(self, frames: List[dict]) -> set:
        """
        Filter frames between AP and STA with smart ACK/CTS handling.
        Returns set of frame numbers to include.
        """
        print(f"[*] Smart filtering: AP {self.ap_mac} <-> STA {self.sta_mac}")

        selected_frame_numbers = set()

        for idx, frame in enumerate(frames):
            frame_type = frame['type_subtype']

            # Case 1: Direct AP-STA communication (multi-address frames)
            if self.is_ap_sta_frame(frame):
                selected_frame_numbers.add(frame['number'])
                self.stats['direct'] += 1
                continue

            # Case 2: ACK frame - need to determine sender
            if frame_type == 0x1d:  # ACK
                ack_ra = frame['ra']

                # If ACK is addressed to AP or STA
                if ack_ra == self.ap_mac or ack_ra == self.sta_mac:
                    # Determine who sent the ACK
                    ack_sender = self.determine_ack_sender(frames, idx)

                    if ack_sender:
                        # Check if it's our target pair
                        if (ack_ra == self.ap_mac and ack_sender == self.sta_mac) or \
                           (ack_ra == self.sta_mac and ack_sender == self.ap_mac):
                            selected_frame_numbers.add(frame['number'])
                            self.stats['ack_matched'] += 1
                        else:
                            self.stats['ack_other_sta'] += 1
                    else:
                        self.stats['ack_unknown'] += 1
                continue

            # Case 3: CTS frame - need to determine sender
            if frame_type == 0x1c:  # CTS
                cts_ra = frame['ra']

                if cts_ra == self.ap_mac or cts_ra == self.sta_mac:
                    cts_sender = self.determine_cts_sender(frames, idx)

                    if cts_sender:
                        if (cts_ra == self.ap_mac and cts_sender == self.sta_mac) or \
                           (cts_ra == self.sta_mac and cts_sender == self.ap_mac):
                            selected_frame_numbers.add(frame['number'])
                            self.stats['cts_matched'] += 1
                        else:
                            self.stats['cts_other_sta'] += 1
                    else:
                        self.stats['cts_unknown'] += 1
                continue

            # Case 4: RTS frames (have 2 addresses, handled by is_ap_sta_frame)
            # But we track them for completeness
            if frame_type == 0x1b:  # RTS
                if self.is_ap_sta_frame(frame):
                    # Already counted in direct
                    pass

        return selected_frame_numbers

    def filter_frames_simple(self, frames: List[dict]) -> set:
        """
        Simple filtering based on address fields only.
        Faster but may include some unrelated control frames.
        """
        print(f"[*] Simple filtering: AP {self.ap_mac} <-> STA {self.sta_mac}")

        selected_frame_numbers = set()

        for frame in frames:
            # Check all address fields
            addrs = {frame['sa'], frame['da'], frame['ta'], frame['ra']}
            addrs.discard('')

            if self.ap_mac in addrs or self.sta_mac in addrs:
                selected_frame_numbers.add(frame['number'])
                self.stats['direct'] += 1

        return selected_frame_numbers

    def export_frames(self, frame_numbers: set) -> bool:
        """Export selected frames to a new pcap file."""
        if not frame_numbers:
            print("[-] No frames to export")
            return False

        print(f"[*] Exporting {len(frame_numbers)} frames...")

        sorted_nums = sorted(frame_numbers)

        # Use batch export for large frame sets
        if len(sorted_nums) > 500:
            return self._batch_export(sorted_nums)

        # Build frame number filter
        frame_filter = " || ".join([f"frame.number == {n}" for n in sorted_nums])

        cmd = [
            "tshark", "-r", str(self.pcap_file),
            "-Y", frame_filter,
            "-w", str(self.output_file)
        ]

        try:
            subprocess.run(cmd, capture_output=True, check=True)
            print(f"[+] Exported to: {self.output_file}")
            return True
        except subprocess.CalledProcessError as e:
            print(f"[-] Export failed: {e}")
            return False

    def _batch_export(self, frame_numbers: List[int]) -> bool:
        """Export frames in batches and merge."""
        batch_size = 200
        total_batches = (len(frame_numbers) - 1) // batch_size + 1
        temp_files = []

        try:
            for i in range(0, len(frame_numbers), batch_size):
                batch = frame_numbers[i:i + batch_size]
                frame_filter = " || ".join([f"frame.number == {n}" for n in batch])

                temp_file = tempfile.NamedTemporaryFile(
                    suffix='.pcap',
                    dir=self.pcap_file.parent,
                    delete=False
                )
                temp_files.append(temp_file.name)
                temp_file.close()

                cmd = [
                    "tshark", "-r", str(self.pcap_file),
                    "-Y", frame_filter,
                    "-w", temp_file.name
                ]
                subprocess.run(cmd, capture_output=True, check=True)
                print(f"    Batch {i//batch_size + 1}/{total_batches} exported")

            # Merge all temp files
            if len(temp_files) == 1:
                import shutil
                shutil.move(temp_files[0], str(self.output_file))
            else:
                cmd = ["mergecap", "-w", str(self.output_file)] + temp_files
                subprocess.run(cmd, capture_output=True, check=True)

            print(f"[+] Exported to: {self.output_file}")
            return True

        except subprocess.CalledProcessError as e:
            print(f"[-] Export failed: {e}")
            return False
        finally:
            for tf in temp_files:
                if os.path.exists(tf):
                    os.unlink(tf)

    def print_statistics(self, frame_numbers: set, frames: List[dict]):
        """Print filtering and frame type statistics."""
        print()
        print("=" * 70)
        print("Filter Statistics")
        print("=" * 70)

        if self.smart_mode:
            print(f"Direct AP-STA frames:     {self.stats['direct']}")
            print(f"ACK (matched to STA):     {self.stats['ack_matched']}")
            print(f"ACK (other STAs):         {self.stats['ack_other_sta']} (excluded)")
            print(f"ACK (unknown sender):     {self.stats['ack_unknown']} (excluded)")
            print(f"CTS (matched to STA):     {self.stats['cts_matched']}")
            print(f"CTS (other STAs):         {self.stats['cts_other_sta']} (excluded)")
            print(f"CTS (unknown sender):     {self.stats['cts_unknown']} (excluded)")

        print("-" * 70)
        print(f"Total selected:             {len(frame_numbers)}")

        # Frame type distribution
        type_counts = defaultdict(int)
        frame_map = {f['number']: f for f in frames}

        for num in frame_numbers:
            if num in frame_map:
                ts = frame_map[num]['type_subtype']
                type_counts[ts] += 1

        if type_counts:
            print()
            print("Frame Type Distribution:")
            print("-" * 70)
            for ts, count in sorted(type_counts.items(), key=lambda x: -x[1]):
                name = self.FRAME_SUBTYPES.get(ts, f"Unknown (0x{ts:02x})")
                print(f"  0x{ts:02x} {name:25s}: {count:5d}")

        print("=" * 70)

    def run(self) -> bool:
        """Execute extraction workflow."""
        print("=" * 70)
        print("WiFi Frame Extractor (Enhanced)")
        print("=" * 70)
        print(f"Input:     {self.pcap_file}")
        print(f"AP:        {self.ap_mac}")
        print(f"STA:       {self.sta_mac}")
        print(f"Smart mode: {self.smart_mode}")
        print(f"Output:    {self.output_file}")
        print("=" * 70)
        print()

        # Check tshark
        if not self.check_tshark():
            print("[-] Error: tshark not found. Please install Wireshark.")
            print("    Ubuntu/Debian: sudo apt install tshark")
            return False

        # Extract all frames
        frames = self.extract_all_frames()
        if not frames:
            return False

        # Filter frames
        if self.smart_mode:
            selected_frames = self.filter_frames_smart(frames)
        else:
            selected_frames = self.filter_frames_simple(frames)

        # Print statistics
        self.print_statistics(selected_frames, frames)

        # Export
        if selected_frames:
            return self.export_frames(selected_frames)

        print("[-] No frames selected")
        return False


def main():
    parser = argparse.ArgumentParser(
        description='Extract WiFi frames between a specific STA-AP pair',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Smart mode (default): precise ACK/CTS filtering
  %(prog)s capture.pkt --sta-mac d4:43:8a:cc:b5:bd --ap-mac 74:39:89:79:78:1d

  # Simple mode: faster filtering, may include some unrelated frames
  %(prog)s capture.pkt --sta-mac d4:43:8a:cc:b5:bd --ap-mac 74:39:89:79:78:1d --simple

  # Specify output file
  %(prog)s capture.pkt --sta-mac d4:43:8a:cc:b5:bd --ap-mac 74:39:89:79:78:1d -o filtered.pcap

Frame Types Included:
  Data Frames:        QoS Data, Null Data, QoS Null
  Management Frames:  Beacon, Probe Request/Response, Authentication,
                      Association Request/Response, Deauthentication, etc.
  Control Frames:     ACK, RTS, CTS, Block ACK

Smart Mode Features:
  - ACK frames are associated by timing correlation (SIFS window ~10-16μs)
  - CTS frames are matched to their preceding RTS
  - Only ACK/CTS between the specified AP-STA pair are included
  - Other devices' ACK/CTS are excluded with detailed statistics

Address Fields Checked:
  wlan.sa  - Source Address
  wlan.da  - Destination Address
  wlan.ta  - Transmitter Address
  wlan.ra  - Receiver Address
        '''
    )

    parser.add_argument('pcap_file', help='Input pcap/pkt file')
    parser.add_argument('--sta-mac', required=True, help='Station MAC address')
    parser.add_argument('--ap-mac', required=True, help='AP MAC address')
    parser.add_argument('-o', '--output', help='Output pcap file')
    parser.add_argument('--simple', action='store_true',
                       help='Use simple filtering (faster, less precise)')
    parser.add_argument('--exclude-beacon', action='store_true',
                       help='Exclude Beacon frames (not implemented in smart mode)')

    args = parser.parse_args()

    extractor = WiFiFrameExtractor(
        args.pcap_file,
        args.sta_mac,
        args.ap_mac,
        args.output,
        smart_mode=not args.simple,
        include_beacon=not args.exclude_beacon
    )

    success = extractor.run()
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
