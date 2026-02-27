#!/usr/bin/env python3
"""
Smart WiFi Frame Filter
Filter frames between specific AP and STA, with intelligent ACK/CTS association.

ACK and CTS frames only contain Receiver Address (RA), not Transmitter Address.
This script uses timing correlation to determine the actual sender:
- ACK follows a data/management frame within SIFS (~10-16μs)
- CTS follows RTS within SIFS

Usage:
    python3 smart_filter.py <pcap_file> <ap_mac> <sta_mac> [-o output.pcap]
"""

import subprocess
import sys
import argparse
import json
from pathlib import Path
from collections import defaultdict


class SmartFrameFilter:
    # SIFS timing (in seconds) - allow some margin for capture timing jitter
    SIFS_THRESHOLD = 0.001  # 1ms max (SIFS is ~10-16μs, but capture timing varies)
    
    # Frame type/subtype definitions
    FRAME_TYPES = {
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
        0x24: "Null Data",
        0x28: "QoS Data",
        0x2c: "QoS Null",
    }

    def __init__(self, pcap_file, ap_mac, sta_mac, output_file=None):
        self.pcap_file = Path(pcap_file)
        self.ap_mac = ap_mac.lower()
        self.sta_mac = sta_mac.lower()
        self.output_file = Path(output_file) if output_file else None
        
        if not self.pcap_file.exists():
            raise FileNotFoundError(f"PCAP file not found: {pcap_file}")

    def extract_all_frames(self):
        """Extract frame information using tshark"""
        print(f"[*] Extracting frames from {self.pcap_file}...")
        
        cmd = [
            "tshark", "-r", str(self.pcap_file),
            "-T", "fields",
            "-e", "frame.number",
            "-e", "frame.time_relative",
            "-e", "wlan.fc.type_subtype",
            "-e", "wlan.sa",      # Source Address
            "-e", "wlan.da",      # Destination Address  
            "-e", "wlan.ta",      # Transmitter Address
            "-e", "wlan.ra",      # Receiver Address
            "-e", "wlan.bssid",   # BSSID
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
                if len(parts) < 8:
                    continue
                    
                frame = {
                    'number': int(parts[0]) if parts[0] else 0,
                    'time': float(parts[1]) if parts[1] else 0.0,
                    'type_subtype': int(parts[2], 16) if parts[2] else -1,
                    'sa': parts[3].lower() if parts[3] else '',
                    'da': parts[4].lower() if parts[4] else '',
                    'ta': parts[5].lower() if parts[5] else '',
                    'ra': parts[6].lower() if parts[6] else '',
                    'bssid': parts[7].lower() if parts[7] else '',
                }
                frames.append(frame)
            
            print(f"[+] Extracted {len(frames)} total frames")
            return frames
            
        except subprocess.CalledProcessError as e:
            print(f"[-] Error extracting frames: {e}")
            return []

    def is_ap_sta_frame(self, frame):
        """Check if frame is directly between AP and STA (has both addresses)"""
        addrs = {frame['sa'], frame['da'], frame['ta'], frame['ra']}
        addrs.discard('')  # Remove empty strings
        
        return self.ap_mac in addrs and self.sta_mac in addrs

    def is_single_addr_frame(self, frame):
        """Check if frame is ACK or CTS (single address frames)"""
        return frame['type_subtype'] in [0x1c, 0x1d]  # CTS, ACK

    def find_preceding_frame(self, frames, idx, target_ra):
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
            
            # Check if previous frame was sent to the ACK/CTS sender
            # If prev_frame DA/RA == current ACK's RA, then ACK sender == prev_frame's destination
            if prev_frame['da'] == target_ra or prev_frame['ra'] == target_ra:
                return prev_frame
                
        return None

    def determine_ack_sender(self, frames, idx):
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
        # Could be DA, RA, or derived from context
        if prev_frame['da']:
            return prev_frame['da']
        if prev_frame['ra']:
            return prev_frame['ra']
            
        return None

    def determine_cts_sender(self, frames, idx):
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

    def filter_frames(self, frames):
        """Filter frames between AP and STA with smart ACK/CTS handling"""
        print(f"[*] Filtering frames between AP {self.ap_mac} and STA {self.sta_mac}...")
        
        selected_frame_numbers = set()
        stats = defaultdict(int)
        
        for idx, frame in enumerate(frames):
            frame_type = frame['type_subtype']
            
            # Case 1: Direct AP-STA communication (multi-address frames)
            if self.is_ap_sta_frame(frame):
                selected_frame_numbers.add(frame['number'])
                stats['direct'] += 1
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
                            stats['ack_matched'] += 1
                        else:
                            stats['ack_other_sta'] += 1
                    else:
                        stats['ack_unknown'] += 1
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
                            stats['cts_matched'] += 1
                        else:
                            stats['cts_other_sta'] += 1
                    else:
                        stats['cts_unknown'] += 1
                continue
        
        print(f"\n[+] Filter Statistics:")
        print(f"    Direct AP-STA frames:     {stats['direct']}")
        print(f"    ACK (matched to STA):     {stats['ack_matched']}")
        print(f"    ACK (other STAs):         {stats['ack_other_sta']} (excluded)")
        print(f"    ACK (unknown sender):     {stats['ack_unknown']} (excluded)")
        print(f"    CTS (matched to STA):     {stats['cts_matched']}")
        print(f"    CTS (other STAs):         {stats['cts_other_sta']} (excluded)")
        print(f"    CTS (unknown sender):     {stats['cts_unknown']} (excluded)")
        print(f"    -----------------------------------")
        print(f"    Total selected:           {len(selected_frame_numbers)}")
        
        return selected_frame_numbers

    def export_frames(self, frame_numbers):
        """Export selected frames to a new pcap file"""
        if not frame_numbers:
            print("[-] No frames to export")
            return False
            
        output = self.output_file or self.pcap_file.parent / f"{self.pcap_file.stem}-smart-filtered.pcap"
        
        # Build frame number filter for tshark
        frame_filter = " || ".join([f"frame.number == {n}" for n in sorted(frame_numbers)])
        
        # For large number of frames, use a different approach
        if len(frame_numbers) > 100:
            return self._export_frames_via_editcap(frame_numbers, output)
        
        cmd = [
            "tshark", "-r", str(self.pcap_file),
            "-Y", frame_filter,
            "-w", str(output)
        ]
        
        try:
            subprocess.run(cmd, capture_output=True, check=True)
            print(f"\n[+] Exported to: {output}")
            return True
        except subprocess.CalledProcessError as e:
            print(f"[-] Export failed: {e}")
            return False

    def _export_frames_via_editcap(self, frame_numbers, output):
        """Export using editcap for large frame sets"""
        import tempfile
        
        # Create a file with frame numbers
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            for num in sorted(frame_numbers):
                f.write(f"{num}\n")
            frame_file = f.name
        
        try:
            # Use tshark with frame number range optimization
            # Split into ranges for efficiency
            sorted_nums = sorted(frame_numbers)
            ranges = []
            start = sorted_nums[0]
            end = start
            
            for num in sorted_nums[1:]:
                if num == end + 1:
                    end = num
                else:
                    if start == end:
                        ranges.append(f"frame.number == {start}")
                    else:
                        ranges.append(f"(frame.number >= {start} && frame.number <= {end})")
                    start = num
                    end = num
            
            # Add last range
            if start == end:
                ranges.append(f"frame.number == {start}")
            else:
                ranges.append(f"(frame.number >= {start} && frame.number <= {end})")
            
            # Build filter in chunks to avoid command line limit
            chunk_size = 50
            all_frames = []
            
            for i in range(0, len(ranges), chunk_size):
                chunk = ranges[i:i + chunk_size]
                chunk_filter = " || ".join(chunk)
                
                cmd = [
                    "tshark", "-r", str(self.pcap_file),
                    "-Y", chunk_filter,
                    "-T", "fields", "-e", "frame.number"
                ]
                result = subprocess.run(cmd, capture_output=True, text=True)
                all_frames.extend(result.stdout.strip().split('\n'))
            
            # Now export using frame number filter
            # For very large sets, we export in batches and merge
            frame_filter = " || ".join([f"frame.number == {n}" for n in sorted_nums[:500]])
            
            if len(sorted_nums) <= 500:
                cmd = [
                    "tshark", "-r", str(self.pcap_file),
                    "-Y", frame_filter,
                    "-w", str(output)
                ]
                subprocess.run(cmd, capture_output=True, check=True)
            else:
                # For very large sets, use a Python-based frame extraction
                print(f"[*] Large frame set ({len(sorted_nums)} frames), using batch export...")
                self._batch_export(sorted_nums, output)
            
            print(f"\n[+] Exported to: {output}")
            return True
            
        except subprocess.CalledProcessError as e:
            print(f"[-] Export failed: {e}")
            return False
        finally:
            import os
            os.unlink(frame_file)

    def _batch_export(self, frame_numbers, output):
        """Export frames in batches and merge"""
        import tempfile
        import os
        
        sorted_nums = sorted(frame_numbers)
        temp_files = []
        batch_size = 200
        
        try:
            for i in range(0, len(sorted_nums), batch_size):
                batch = sorted_nums[i:i + batch_size]
                frame_filter = " || ".join([f"frame.number == {n}" for n in batch])
                
                temp_file = tempfile.NamedTemporaryFile(suffix='.pcap', delete=False)
                temp_files.append(temp_file.name)
                temp_file.close()
                
                cmd = [
                    "tshark", "-r", str(self.pcap_file),
                    "-Y", frame_filter,
                    "-w", temp_file.name
                ]
                subprocess.run(cmd, capture_output=True, check=True)
                print(f"    Batch {i//batch_size + 1}/{(len(sorted_nums)-1)//batch_size + 1} exported")
            
            # Merge all temp files
            if len(temp_files) == 1:
                import shutil
                shutil.move(temp_files[0], str(output))
            else:
                cmd = ["mergecap", "-w", str(output)] + temp_files
                subprocess.run(cmd, capture_output=True, check=True)
                
        finally:
            for tf in temp_files:
                if os.path.exists(tf):
                    os.unlink(tf)

    def analyze_frame_types(self, frame_numbers, frames):
        """Analyze and print frame type distribution"""
        type_counts = defaultdict(int)
        
        frame_map = {f['number']: f for f in frames}
        
        for num in frame_numbers:
            if num in frame_map:
                ts = frame_map[num]['type_subtype']
                type_counts[ts] += 1
        
        print("\n[+] Frame Type Distribution:")
        print("    " + "-" * 50)
        for ts, count in sorted(type_counts.items(), key=lambda x: -x[1]):
            name = self.FRAME_TYPES.get(ts, f"Unknown (0x{ts:02x})")
            print(f"    0x{ts:02x} {name:25s}: {count:5d}")
        print("    " + "-" * 50)

    def run(self):
        """Execute the smart filtering workflow"""
        print("=" * 70)
        print("Smart WiFi Frame Filter")
        print("=" * 70)
        print(f"Input:  {self.pcap_file}")
        print(f"AP:     {self.ap_mac}")
        print(f"STA:    {self.sta_mac}")
        print("=" * 70)
        
        # Extract all frames
        frames = self.extract_all_frames()
        if not frames:
            return False
        
        # Filter frames with smart ACK/CTS handling
        selected_frames = self.filter_frames(frames)
        
        # Analyze frame types
        self.analyze_frame_types(selected_frames, frames)
        
        # Export
        if selected_frames:
            self.export_frames(selected_frames)
        
        return True


def main():
    parser = argparse.ArgumentParser(
        description='Smart WiFi frame filter with ACK/CTS association',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s capture.pkt 74:39:89:79:78:1d d4:43:8a:cc:b5:bd
  %(prog)s capture.pkt 74:39:89:79:78:1d d4:43:8a:cc:b5:bd -o filtered.pcap

Notes:
  - ACK frames are associated by timing correlation (SIFS window)
  - CTS frames are matched to their preceding RTS
  - Only ACK/CTS between the specified AP-STA pair are included
        '''
    )
    
    parser.add_argument('pcap_file', help='Input pcap/pkt file')
    parser.add_argument('ap_mac', help='AP MAC address')
    parser.add_argument('sta_mac', help='STA MAC address')
    parser.add_argument('-o', '--output', help='Output pcap file')
    
    args = parser.parse_args()
    
    try:
        filter_tool = SmartFrameFilter(
            args.pcap_file,
            args.ap_mac,
            args.sta_mac,
            args.output
        )
        success = filter_tool.run()
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"[-] Error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
