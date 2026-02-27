#!/usr/bin/env python3
"""
WiFi Packet Capture Analyzer
Comprehensive analysis of WiFi disconnections, power-save issues, and transmission quality
"""

import subprocess
import sys
import argparse
from collections import defaultdict, Counter
from datetime import datetime

class WiFiAnalyzer:
    def __init__(self, pcap_file, device_mac, ap_mac=None):
        self.pcap_file = pcap_file
        self.device_mac = device_mac.lower()
        self.ap_mac = ap_mac.lower() if ap_mac else None
        self.results = {
            'deauth': [],
            'disassoc': [],
            'auth': [],
            'assoc': [],
            'data_frames': [],
            'null_frames': [],
            'stats': {},
            'silence_periods': [],
            'recommendations': []
        }
    
    def run_tshark(self, filter_expr, fields):
        """Execute tshark command"""
        cmd = ["tshark", "-r", self.pcap_file, "-Y", filter_expr, "-T", "fields"]
        for field in fields:
            cmd.extend(["-e", field])
        cmd.extend(["-E", "separator=|"])
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return [line for line in result.stdout.strip().split('\n') if line]
        except subprocess.CalledProcessError:
            return []
    
    def analyze_disconnections(self):
        """Analyze deauth and disassoc events"""
        print("[*] Analyzing disconnection events...")
        
        # Get deauth frames
        lines = self.run_tshark(
            f"wlan.fc.type_subtype == 0x0c && wlan.addr == {self.device_mac}",
            ["frame.number", "frame.time_relative", "wlan.sa", "wlan.da", "wlan.fixed.reason_code"]
        )
        
        for line in lines:
            parts = line.split('|')
            if len(parts) >= 5:
                self.results['deauth'].append({
                    'frame': int(parts[0]),
                    'time': float(parts[1]),
                    'src': parts[2].lower(),
                    'dst': parts[3].lower(),
                    'reason': int(parts[4], 16) if parts[4].startswith('0x') else int(parts[4])
                })
        
        # Get disassoc frames
        lines = self.run_tshark(
            f"wlan.fc.type_subtype == 0x0a && wlan.addr == {self.device_mac}",
            ["frame.number", "frame.time_relative", "wlan.sa", "wlan.da", "wlan.fixed.reason_code"]
        )
        
        for line in lines:
            parts = line.split('|')
            if len(parts) >= 5:
                self.results['disassoc'].append({
                    'frame': int(parts[0]),
                    'time': float(parts[1]),
                    'src': parts[2].lower(),
                    'dst': parts[3].lower(),
                    'reason': int(parts[4], 16) if parts[4].startswith('0x') else int(parts[4])
                })
    
    def analyze_data_frames(self):
        """Analyze device data frame transmission"""
        print("[*] Analyzing data frame transmission...")
        
        lines = self.run_tshark(
            f"wlan.sa == {self.device_mac} && wlan.fc.type == 2",
            ["frame.number", "frame.time_relative", "wlan.fc.type_subtype", "wlan.fc.retry"]
        )
        
        for line in lines:
            parts = line.split('|')
            if len(parts) >= 4:
                frame_type = parts[2]
                is_retry = parts[3].lower() == 'true'
                
                frame_data = {
                    'frame': int(parts[0]),
                    'time': float(parts[1]),
                    'type': frame_type,
                    'retry': is_retry
                }
                
                # Separate null data frames
                if frame_type in ['0x0024', '0x002c']:
                    self.results['null_frames'].append(frame_data)
                else:
                    self.results['data_frames'].append(frame_data)
    
    def detect_silence_periods(self):
        """Detect long periods without transmission"""
        print("[*] Detecting silence periods...")
        
        all_tx = sorted(self.results['data_frames'] + self.results['null_frames'], 
                       key=lambda x: x['time'])
        
        if len(all_tx) < 2:
            return
        
        for i in range(len(all_tx) - 1):
            gap = all_tx[i+1]['time'] - all_tx[i]['time']
            if gap > 30:  # More than 30 seconds
                self.results['silence_periods'].append({
                    'start_time': all_tx[i]['time'],
                    'end_time': all_tx[i+1]['time'],
                    'duration': gap,
                    'start_frame': all_tx[i]['frame'],
                    'end_frame': all_tx[i+1]['frame']
                })
    
    def calculate_statistics(self):
        """Calculate key statistics"""
        print("[*] Calculating statistics...")
        
        all_frames = self.results['data_frames'] + self.results['null_frames']
        
        # Retry statistics
        total_frames = len(all_frames)
        retry_frames = sum(1 for f in all_frames if f['retry'])
        
        # By type
        qos_total = len(self.results['data_frames'])
        qos_retry = sum(1 for f in self.results['data_frames'] if f['retry'])
        
        null_total = len(self.results['null_frames'])
        null_retry = sum(1 for f in self.results['null_frames'] if f['retry'])
        
        self.results['stats'] = {
            'total_frames': total_frames,
            'retry_frames': retry_frames,
            'retry_rate': (retry_frames / total_frames * 100) if total_frames > 0 else 0,
            'qos_data': {
                'total': qos_total,
                'retry': qos_retry,
                'retry_rate': (qos_retry / qos_total * 100) if qos_total > 0 else 0
            },
            'null_data': {
                'total': null_total,
                'retry': null_retry,
                'retry_rate': (null_retry / null_total * 100) if null_total > 0 else 0
            },
            'deauth_count': len(self.results['deauth']),
            'disassoc_count': len(self.results['disassoc'])
        }
    
    def generate_recommendations(self):
        """Generate actionable recommendations"""
        print("[*] Generating recommendations...")
        
        stats = self.results['stats']
        
        # Check for power-save timeout pattern
        long_silence = [s for s in self.results['silence_periods'] if s['duration'] > 90]
        if long_silence and self.results['deauth']:
            # Check if deauth follows silence
            for silence in long_silence:
                for deauth in self.results['deauth']:
                    if abs(deauth['time'] - silence['end_time']) < 5:
                        self.results['recommendations'].append({
                            'priority': 'CRITICAL',
                            'issue': 'Power-save timeout',
                            'description': f'Device silent for {silence["duration"]:.1f}s before deauth',
                            'solution': 'Implement 15-20s Null Data keepalive timer',
                            'code_example': 'See solution_code_cn.md for implementation'
                        })
                        break
        
        # Check for missing keepalive
        if stats['null_data']['total'] < 5 and stats['total_frames'] > 20:
            self.results['recommendations'].append({
                'priority': 'HIGH',
                'issue': 'Insufficient keepalive',
                'description': f'Only {stats["null_data"]["total"]} Null Data frames sent',
                'solution': 'Add regular Null Data keepalive mechanism',
                'code_example': 'Implement timer-based keepalive every 15 seconds'
            })
        
        # Check high retry rate
        if stats['retry_rate'] > 20:
            self.results['recommendations'].append({
                'priority': 'HIGH',
                'issue': 'High retry rate',
                'description': f'Overall retry rate {stats["retry_rate"]:.1f}% (>20%)',
                'solution': 'Check RF environment, signal strength, channel selection',
                'code_example': 'Consider channel scan, reduce distance, check interference'
            })
        
        # Check Null Data retry rate
        if stats['null_data']['retry_rate'] > 50 and stats['null_data']['total'] > 2:
            self.results['recommendations'].append({
                'priority': 'MEDIUM',
                'issue': 'Keepalive delivery issues',
                'description': f'Null Data retry rate {stats["null_data"]["retry_rate"]:.1f}%',
                'solution': 'Optimize power-save wakeup timing',
                'code_example': 'Ensure device is fully awake before sending Null Data'
            })
    
    def generate_report(self, output_file=None):
        """Generate comprehensive analysis report"""
        report_lines = []
        
        # Header
        report_lines.append("# WiFi Packet Capture Analysis Report")
        report_lines.append(f"\n**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report_lines.append(f"**Capture File:** {self.pcap_file}")
        report_lines.append(f"**Device MAC:** {self.device_mac}")
        if self.ap_mac:
            report_lines.append(f"**AP MAC:** {self.ap_mac}")
        report_lines.append("")
        
        # Executive Summary
        report_lines.append("## Executive Summary")
        report_lines.append("")
        
        if self.results['recommendations']:
            primary = self.results['recommendations'][0]
            report_lines.append(f"**Primary Issue:** {primary['issue']}")
            report_lines.append(f"**Severity:** {primary['priority']}")
            report_lines.append(f"**Root Cause:** {primary['description']}")
            report_lines.append(f"**Recommendation:** {primary['solution']}")
        else:
            report_lines.append("No critical issues detected.")
        
        report_lines.append("")
        
        # Statistics
        report_lines.append("## Key Statistics")
        report_lines.append("")
        stats = self.results['stats']
        
        report_lines.append("| Metric | Value |")
        report_lines.append("|--------|-------|")
        report_lines.append(f"| Total Data Frames | {stats['total_frames']} |")
        report_lines.append(f"| Retry Frames | {stats['retry_frames']} |")
        report_lines.append(f"| Overall Retry Rate | {stats['retry_rate']:.2f}% |")
        report_lines.append(f"| QoS Data Frames | {stats['qos_data']['total']} |")
        report_lines.append(f"| QoS Retry Rate | {stats['qos_data']['retry_rate']:.2f}% |")
        report_lines.append(f"| Null Data Frames | {stats['null_data']['total']} |")
        report_lines.append(f"| Null Retry Rate | {stats['null_data']['retry_rate']:.2f}% |")
        report_lines.append(f"| Deauth Events | {stats['deauth_count']} |")
        report_lines.append(f"| Disassoc Events | {stats['disassoc_count']} |")
        report_lines.append("")
        
        # Disconnection Analysis
        if self.results['deauth'] or self.results['disassoc']:
            report_lines.append("## Disconnection Events")
            report_lines.append("")
            
            if self.results['deauth']:
                report_lines.append("### Deauthentication")
                report_lines.append("")
                report_lines.append("| Frame | Time (s) | Direction | Reason Code | Description |")
                report_lines.append("|-------|----------|-----------|-------------|-------------|")
                
                for deauth in self.results['deauth']:
                    direction = "AP→STA" if (self.ap_mac and deauth['src'] == self.ap_mac) else "STA→AP"
                    reason_desc = self.get_reason_description(deauth['reason'])
                    report_lines.append(
                        f"| {deauth['frame']} | {deauth['time']:.3f} | {direction} | "
                        f"{deauth['reason']} | {reason_desc} |"
                    )
                report_lines.append("")
        
        # Silence Period Analysis
        if self.results['silence_periods']:
            report_lines.append("## Silence Periods")
            report_lines.append("")
            report_lines.append("| Start (s) | End (s) | Duration (s) | Severity |")
            report_lines.append("|-----------|---------|--------------|----------|")
            
            for silence in self.results['silence_periods']:
                severity = "CRITICAL" if silence['duration'] > 90 else "HIGH" if silence['duration'] > 60 else "MEDIUM"
                report_lines.append(
                    f"| {silence['start_time']:.1f} | {silence['end_time']:.1f} | "
                    f"{silence['duration']:.1f} | {severity} |"
                )
            report_lines.append("")
        
        # Recommendations
        if self.results['recommendations']:
            report_lines.append("## Recommendations")
            report_lines.append("")
            
            for i, rec in enumerate(self.results['recommendations'], 1):
                report_lines.append(f"### {i}. {rec['issue']} [{rec['priority']}]")
                report_lines.append("")
                report_lines.append(f"**Problem:** {rec['description']}")
                report_lines.append("")
                report_lines.append(f"**Solution:** {rec['solution']}")
                report_lines.append("")
                if 'code_example' in rec:
                    report_lines.append(f"**Implementation:** {rec['code_example']}")
                    report_lines.append("")
        
        report = '\n'.join(report_lines)
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(report)
            print(f"[+] Report saved to: {output_file}")
        else:
            print(report)
    
    @staticmethod
    def get_reason_description(code):
        """Get IEEE 802.11 reason code description"""
        reasons = {
            1: "Unspecified reason",
            2: "Previous authentication no longer valid",
            3: "Deauthenticated because leaving (or has left) BSS",
            4: "Disassociated due to inactivity",
            5: "AP unable to handle all associated STAs",
            6: "Class 2 frame from non-authenticated STA",
            7: "Class 3 frame from non-associated STA",
            8: "STA leaving (or has left) BSS",
            15: "4-way handshake timeout",
            23: "IEEE 802.1X authentication failed"
        }
        return reasons.get(code, f"Unknown ({code})")
    
    def run_full_analysis(self):
        """Execute complete analysis workflow"""
        print(f"[*] Starting WiFi analysis of {self.pcap_file}")
        print(f"[*] Device MAC: {self.device_mac}")
        if self.ap_mac:
            print(f"[*] AP MAC: {self.ap_mac}")
        print("")
        
        self.analyze_disconnections()
        self.analyze_data_frames()
        self.detect_silence_periods()
        self.calculate_statistics()
        self.generate_recommendations()
        
        print("\n[+] Analysis complete!")
        print("")

def main():
    parser = argparse.ArgumentParser(
        description='WiFi Packet Capture Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument('pcap_file', help='Path to pcap/pkt file')
    parser.add_argument('device_mac', help='Device MAC address')
    parser.add_argument('ap_mac', nargs='?', help='AP MAC address (optional)')
    parser.add_argument('--output', '-o', help='Output report file (default: stdout)')
    
    args = parser.parse_args()
    
    analyzer = WiFiAnalyzer(args.pcap_file, args.device_mac, args.ap_mac)
    analyzer.run_full_analysis()
    analyzer.generate_report(args.output)

if __name__ == '__main__':
    main()
