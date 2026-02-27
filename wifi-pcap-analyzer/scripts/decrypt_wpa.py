#!/usr/bin/env python3
"""
WiFi WPA/WPA2 Decryption Tool
Decrypt encrypted WiFi traffic using known SSID and password.
Requires complete 4-way handshake in the capture file.

Improvements:
- Validates that all 4 handshake frames are from the same STA-AP pair
- Groups handshakes by MAC address pairs in multi-device captures
- Supports optional STA/AP MAC filtering
"""

import argparse
import subprocess
import sys
import os
import tempfile
from pathlib import Path
from collections import defaultdict
from typing import Dict, List, Tuple, Optional


class WiFiDecryptor:
    def __init__(self, pcap_file, ssid, password, output_file=None, sta_mac=None, ap_mac=None):
        self.pcap_file = Path(pcap_file)
        self.ssid = ssid
        self.password = password
        self.output_file = Path(output_file) if output_file else None
        self.sta_mac = sta_mac.lower() if sta_mac else None
        self.ap_mac = ap_mac.lower() if ap_mac else None
        self.key_file = None
        self.selected_handshake = None  # Stores (sta_mac, ap_mac) of validated handshake

        # Validate input file exists
        if not self.pcap_file.exists():
            raise FileNotFoundError(f"PCAP file not found: {pcap_file}")

    def check_tshark(self):
        """Verify tshark is installed"""
        try:
            result = subprocess.run(
                ["tshark", "-v"],
                capture_output=True,
                text=True,
                check=True
            )
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

    def check_handshake(self):
        """Check if capture contains complete 4-way handshake for specific STA-AP pair"""
        print("[*] Checking for 4-Way Handshake...")

        # Build filter based on provided MAC addresses
        filter_expr = "eapol"
        if self.sta_mac and self.ap_mac:
            # Filter for frames between specific STA and AP (bidirectional)
            filter_expr = (f"(eapol && wlan.fc.type_subtype == 0x0b) && "
                          f"((wlan.sa == {self.sta_mac} && wlan.da == {self.ap_mac}) || "
                          f"(wlan.sa == {self.ap_mac} && wlan.da == {self.sta_mac}))")
            print(f"[*] Filtering for STA {self.sta_mac} <-> AP {self.ap_mac}")
        else:
            print("[*] Scanning all EAPOL frames (no MAC filter specified)")

        cmd = [
            "tshark", "-r", str(self.pcap_file),
            "-Y", filter_expr,
            "-T", "fields",
            "-e", "frame.number",
            "-e", "frame.time_relative",
            "-e", "eapol.message_type",
            "-e", "eapol.key.descriptor_type",
            "-e", "wlan.sa",
            "-e", "wlan.da",
            "-e", "wlan.fc.type_subtype"
        ]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            eapol_frames = result.stdout.strip().split('\n')

            if not eapol_frames or eapol_frames == ['']:
                print("[-] No EAPOL frames found")
                return False

            # EAPOL message type 3 = EAPOL-Key (used in 4-way handshake)
            # Also check descriptor_type: 1 = RC4, 2 = AES (WPA2), 3 = WPI
            key_frames = []
            for line in eapol_frames:
                parts = line.split('\t')
                if len(parts) >= 3:
                    # EAPOL message type 3 = Key
                    if parts[2] == '3':
                        key_frames.append(parts)

            print(f"[+] Found {len(key_frames)} EAPOL-Key frames")

            if len(key_frames) < 4:
                print(f"[-] Insufficient EAPOL-Key frames: {len(key_frames)}/4")
                return False

            # Group by STA-AP MAC address pairs to find complete handshakes
            handshake_groups = self._group_handshakes_by_mac(key_frames)

            if not handshake_groups:
                print("[-] No valid handshake pairs found")
                return False

            print(f"[*] Found {len(handshake_groups)} unique STA-AP pair(s) with EAPOL frames")

            # Find a complete handshake
            for (sta, ap), frames in sorted(handshake_groups.items()):
                count = len(frames)
                print(f"    {sta} <-> {ap}: {count} frame(s)")

            # Select the best handshake
            selected_pair, selected_frames = self._select_best_handshake(handshake_groups)

            if selected_frames is None:
                print("[-] No complete 4-way handshake found for any STA-AP pair")
                print("    Required: 4 EAPOL-Key frames from the same STA-AP pair")
                return False

            self.selected_handshake = selected_pair
            print(f"\n[+] Selected handshake for {selected_pair[0]} <-> {selected_pair[1]}")
            self._print_handshake_summary(selected_frames)
            return True

        except subprocess.CalledProcessError as e:
            print(f"[-] Error checking handshake: {e}")
            return False

    def _group_handshakes_by_mac(self, key_frames: List) -> Dict[Tuple[str, str], List]:
        """
        Group EAPOL frames by STA-AP MAC address pairs.

        Returns dict with (sta_mac, ap_mac) as key and list of frames as value.
        Frames are sorted by direction to identify STA vs AP.
        """
        groups = defaultdict(list)

        for frame in key_frames:
            if len(frame) < 6:
                continue

            frame_num = frame[0]
            time_rel = frame[1]
            msg_type = frame[2]
            desc_type = frame[3] if len(frame) > 3 else ''
            sa = frame[4]
            da = frame[5]
            subtype = frame[6] if len(frame) > 6 else ''

            # Determine direction based on frame type
            # In 4-way handshake:
            # Message 1 (AP->STA): beacon/action from AP
            # Message 2 (STA->AP): authentication from STA
            # We use the actual source/dest from the frame

            # Normalize pair - we need to identify which is STA and which is AP
            # For now, store all frames between each pair
            pair_key = tuple(sorted([sa, da]))
            groups[pair_key].append(frame)

        return groups

    def _select_best_handshake(self, handshake_groups: Dict) -> Tuple[Optional[Tuple], Optional[List]]:
        """
        Select the best (most complete) handshake from all pairs.

        Returns: ((sta_mac, ap_mac), [frame1, frame2, frame3, frame4])
        """
        best_pair = None
        best_frames = None
        best_count = 0

        for (mac1, mac2), frames in handshake_groups.items():
            count = len(frames)

            # Prefer matching MAC addresses if specified
            if self.sta_mac and self.ap_mac:
                if self.sta_mac in (mac1, mac2) and self.ap_mac in (mac1, mac2):
                    if count >= 4:
                        return (self.sta_mac, self.ap_mac), frames[:4]
                    elif count > best_count:
                        best_pair = (self.sta_mac, self.ap_mac)
                        best_frames = frames[:count]
                        best_count = count
            else:
                # No MAC filter, select the pair with most frames
                if count >= 4:
                    # Try to identify STA vs AP based on message patterns
                    sta_mac, ap_mac = self._identify_sta_ap(mac1, mac2, frames)
                    return (sta_mac, ap_mac), frames[:4]
                elif count > best_count:
                    best_pair = (mac1, mac2)
                    best_frames = frames[:count]
                    best_count = count

        if best_count >= 4:
            sta_mac, ap_mac = self._identify_sta_ap(best_pair[0], best_pair[1], best_frames)
            return (sta_mac, ap_mac), best_frames[:4]

        return best_pair, best_frames

    def _identify_sta_ap(self, mac1: str, mac2: str, frames: List) -> Tuple[str, str]:
        """
        Try to identify which MAC is STA and which is AP.

        Heuristic: AP typically sends Message 1 (ANonce), STA sends Message 2 (SNonce)
        """
        if len(frames) < 2:
            # Default ordering
            return mac1, mac2

        # Look at first frame direction
        first_sa = frames[0][4] if len(frames[0]) > 4 else mac1

        # In typical 4-way handshake:
        # Message 1: AP -> STA
        # So first_sa is likely the AP
        likely_ap = first_sa
        likely_sta = mac2 if likely_ap == mac1 else mac1

        return likely_sta, likely_ap

    def _print_handshake_summary(self, frames: List):
        """Print summary of the 4-way handshake"""
        print("\n    4-Way Handshake Summary:")
        print("    " + "-" * 70)

        directions = {
            1: "AP → STA (Message 1: ANonce)",
            2: "STA → AP (Message 2: SNonce + MIC)",
            3: "AP → STA (Message 3: GTK + MIC)",
            4: "STA → AP (Message 4: Confirmation)"
        }

        # Try to determine message number from frame sequence
        for i, frame in enumerate(frames[:4], 1):
            frame_num = frame[0] if len(frame) > 0 else "?"
            time_rel = frame[1] if len(frame) > 1 else "?"
            sa = frame[4] if len(frame) > 4 else "?"
            da = frame[5] if len(frame) > 5 else "?"

            # Determine direction
            direction = directions.get(i, "Unknown")

            print(f"    Msg {i}: Frame {frame_num} at {time_rel}s | {sa} → {da}")
            print(f"          {direction}")

        print("    " + "-" * 70 + "\n")

    def create_key_file(self):
        """Create temporary PSK file for tshark"""
        self.key_file = tempfile.NamedTemporaryFile(
            mode='w',
            suffix='.txt',
            prefix='wpa_psk_',
            delete=False
        )
        self.key_file.write(f"{self.ssid}:{self.password}\n")
        self.key_file.close()

        print(f"[*] Created PSK file: {self.key_file.name}")
        return self.key_file.name

    def decrypt(self):
        """Perform decryption using tshark"""
        print("[*] Starting decryption...")

        # Build tshark command
        cmd = [
            "tshark", "-r", str(self.pcap_file),
            "-o", "wlan.enable_decryption:TRUE",
            "-o", f"wlan.wpa_psk_file:{self.key_file.name}"
        ]

        # Add output file if specified
        if self.output_file:
            cmd.extend(["-w", str(self.output_file)])
        else:
            # Default output name
            output_path = self.pcap_file.parent / f"{self.pcap_file.stem}-decrypted.pcap"
            cmd.extend(["-w", str(output_path)])
            self.output_file = output_path

        print(f"[*] Output file: {self.output_file}")

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            print("[+] Decryption completed successfully!")
            return True

        except subprocess.CalledProcessError as e:
            print(f"[-] Decryption failed: {e}")
            if e.stderr:
                print(f"    Error: {e.stderr}")
            return False

    def verify_decryption(self):
        """Verify that decryption was successful by checking for IP traffic"""
        if not self.output_file or not self.output_file.exists():
            print("[-] Output file not found")
            return False

        print("[*] Verifying decryption...")

        # Check for decrypted IP traffic
        cmd = [
            "tshark", "-r", str(self.output_file),
            "-Y", "ip",
            "-c", "10"
        ]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True)
            ip_packets = result.stdout.strip().split('\n')

            # Filter out empty lines
            ip_packets = [p for p in ip_packets if p.strip()]

            if len(ip_packets) > 0:
                print(f"[+] Found {len(ip_packets)}+ decrypted IP packets (showing first 10)")
                print("\n    Sample decrypted traffic:")
                print("    " + "-" * 70)

                # Show a few examples
                for i, packet in enumerate(ip_packets[:5], 1):
                    print(f"    {i}. {packet[:100]}...")
                print("    " + "-" * 70)
                return True
            else:
                print("[-] No IP traffic found - decryption may have failed")
                print("    Possible causes:")
                print("      - Incorrect SSID or password")
                print("      - Incomplete 4-way handshake")
                print("      - No data traffic in capture (only management frames)")
                return False

        except subprocess.CalledProcessError as e:
            print(f"[-] Verification error: {e}")
            return False

    def cleanup(self):
        """Clean up temporary files"""
        if self.key_file and os.path.exists(self.key_file.name):
            os.unlink(self.key_file.name)
            print(f"[*] Cleaned up temporary key file")

    def run(self):
        """Execute full decryption workflow"""
        print("=" * 70)
        print("WiFi WPA/WPA2 Decryption Tool")
        print("=" * 70)
        print(f"Input:  {self.pcap_file}")
        print(f"SSID:   {self.ssid}")
        if self.sta_mac and self.ap_mac:
            print(f"STA:    {self.sta_mac}")
            print(f"AP:     {self.ap_mac}")
        print(f"Output: {self.output_file or 'auto-generated'}")
        print("=" * 70)
        print()

        # Check tshark
        if not self.check_tshark():
            print("[-] Error: tshark not found. Please install Wireshark.")
            print("    Ubuntu/Debian: sudo apt install tshark")
            print("    Fedora/RHEL:   sudo dnf install wireshark")
            return False

        # Check handshake
        if not self.check_handshake():
            print("\n[-] Cannot proceed without complete 4-way handshake")
            print("    Tips:")
            print("      - Ensure capture includes device connection (not just associated)")
            print("      - Use --sta-mac and --ap-mac to filter for specific device")
            print("      - Re-capture during device reconnection to get full handshake")
            return False

        # Create key file
        self.create_key_file()

        try:
            # Decrypt
            if not self.decrypt():
                return False

            print()

            # Verify
            if not self.verify_decryption():
                return False

            print()
            print("=" * 70)
            print("[+] Success! Decrypted file saved:")
            print(f"    {self.output_file}")
            print()
            print("    To analyze:")
            print(f"      tshark -r {self.output_file} -Y \"ip\"")
            print(f"      wireshark {self.output_file}")
            print("=" * 70)
            return True

        finally:
            # Always cleanup
            self.cleanup()


def main():
    parser = argparse.ArgumentParser(
        description='Decrypt WPA/WPA2 encrypted WiFi traffic',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Decrypt with SSID and password
  %(prog)s capture.pkt MyNetwork mypassword

  # Specify STA and AP MAC addresses for accurate handshake detection
  %(prog)s capture.pkt MyNetwork mypassword --sta-mac d4:43:8a:cc:b5:bd --ap-mac 74:39:89:79:78:1d

  # Specify output file
  %(prog)s capture.pkt MyNetwork mypassword -o decrypted.pcap

Notes:
  - Capture must contain complete 4-way handshake (4 EAPOL-Key frames)
  - SSID is case-sensitive
  - Use --sta-mac and --ap-mac in multi-device captures to ensure correct handshake
  - Output format is pcapng (Wireshark compatible)

4-Way Handshake Requirements:
  Message 1: AP → STA (contains ANonce)
  Message 2: STA → AP (contains SNonce + MIC)
  Message 3: AP → STA (contains GTK + MIC)
  Message 4: STA → AP (confirmation)

All 4 messages must be between the same STA-AP pair for successful decryption.
        '''
    )

    parser.add_argument('pcap_file', help='Input pcap/pkt file')
    parser.add_argument('ssid', help='Network SSID (case-sensitive)')
    parser.add_argument('password', help='WPA/WPA2 password')
    parser.add_argument('-o', '--output', help='Output file (default: <input>-decrypted.pcap)')
    parser.add_argument('--sta-mac', help='Station MAC address (optional, for multi-device captures)')
    parser.add_argument('--ap-mac', help='AP MAC address (optional, for multi-device captures)')
    parser.add_argument('-v', '--verify', action='store_true',
                       help='Verify decryption and show sample traffic')

    args = parser.parse_args()

    # Validate MAC addresses if provided
    if (args.sta_mac and not args.ap_mac) or (args.ap_mac and not args.sta_mac):
        print("[-] Error: Both --sta-mac and --ap-mac must be provided together")
        sys.exit(1)

    decryptor = WiFiDecryptor(
        args.pcap_file,
        args.ssid,
        args.password,
        args.output,
        args.sta_mac,
        args.ap_mac
    )

    success = decryptor.run()
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
