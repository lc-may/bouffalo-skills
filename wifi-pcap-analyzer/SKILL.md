---
name: wifi-pcap-analyzer
description: "Comprehensive WiFi packet capture (pcap/pkt) analysis tool for diagnosing disconnection issues, power-save anomalies, transmission quality, and WPA/WPA2 decryption. Use when analyzing WiFi problems including: (1) Unexpected disconnections or deauth events, (2) Power-save mode causing timeouts, (3) High retry/retransmission rates, (4) Device keepalive failures, (5) AP-STA communication issues, (6) Decrypting encrypted WiFi traffic with known credentials. Supports Wireshark (.pcap, .pcapng) and OmniPeek (.pkt) formats."
---

# WiFi Pcap Analyzer

## Overview

Analyze WiFi packet captures to diagnose connection issues, power-save problems, and transmission quality. The skill provides automated detection of common WiFi issues and generates actionable reports with specific recommendations.

## Quick Start

When analyzing WiFi issues, start by running the main analysis script:

```bash
python3 scripts/wifi_analyzer.py /path/to/capture.pkt <device_mac> <ap_mac>
```

This generates a comprehensive report covering:
- Disconnection analysis (deauth/disassoc events)
- Power-save behavior (silence periods, keepalive patterns)
- Transmission quality (retry rates, frame types)
- Timeline reconstruction
- Actionable recommendations

**For decrypting encrypted WiFi traffic:**

```bash
# Basic decryption
python3 scripts/decrypt_wpa.py /path/to/capture.pkt <ssid> <password> -o decrypted.pcap

# With MAC filtering (for multi-device captures)
python3 scripts/decrypt_wpa.py /path/to/capture.pkt <ssid> <password> \
  --sta-mac d4:43:8a:cc:b5:bd --ap-mac 74:39:89:79:78:1d -o decrypted.pcap
```

This will:
- Verify complete 4-way handshake is present (validates all 4 frames from same STA-AP pair)
- Group handshakes by MAC address in multi-device captures
- Decrypt WPA/WPA2 encrypted traffic
- Save decrypted packets to a new file for analysis

**For extracting frames between specific devices:**

```bash
# Extract all frames (data, management, control) between STA and AP
python3 scripts/extract_frames.py /path/to/capture.pkt \
  --sta-mac d4:43:8a:cc:b5:bd --ap-mac 74:39:89:79:78:1d -o filtered.pcap

# Extract without control frames (smaller file)
python3 scripts/extract_frames.py /path/to/capture.pkt \
  --sta-mac d4:43:8a:cc:b5:bd --ap-mac 74:39:89:79:78:1d \
  --exclude-control -o filtered.pcap
```

This will:
- Extract all frames where STA or AP is involved (as source, destination, transmitter, or receiver)
- Include control frames (ACK, RTS, CTS) by default
- Generate frame type statistics of extracted packets

## Core Capabilities

### 1. Disconnection Root Cause Analysis

Identify why WiFi disconnections occur:

**Deauthentication Detection**
- Source identification (AP vs STA initiated)
- Reason code analysis (IEEE 802.11 standard codes)
- Frequency and pattern detection
- Triggering conditions

**Common Patterns:**
- Reason code 3: Device left BSS (often power-save timeout)
- Reason code 6: Unexpected Class 2 frame (authentication issue)
- Reason code 4: Inactivity timeout
- Reason code 15: 4-way handshake timeout
- Reason code 23: 802.1X authentication failure

**Analysis Approach:**
1. Extract all deauth/disassoc frames
2. Identify direction (AP→STA or STA→AP)
3. Analyze reason codes and context
4. Check for pre-disconnect patterns
5. Examine retry rates before disconnection

### 2. Power-Save Anomaly Detection

Detect issues related to WiFi power-save modes:

**Silence Period Detection**
- Identify long gaps without transmission (>60s)
- Compare against expected keepalive intervals
- Detect sleep-to-deauth patterns
- Calculate silence duration before disconnection

**Null Data Keepalive Analysis**
- Count Null Data frames (0x0024, 0x002c)
- Calculate keepalive intervals
- Measure Null Data retry rates
- Detect missing keepalive periods

**Critical Indicators:**
- Silence >120s typically triggers AP timeout
- Null Data retry rate >50% indicates wakeup issues
- Zero Null Data in extended periods = missing keepalive
- Last activity >90s before deauth = power-save timeout

**Workflow:**
1. Extract device TX frames (wlan.sa == device_mac && wlan.fc.type == 2)
2. Calculate time gaps between transmissions
3. Identify Null Data frames and patterns
4. Compare actual vs expected keepalive behavior
5. Correlate silence periods with disconnections

### 3. Transmission Quality Assessment

Evaluate WiFi link quality through retry analysis:

**Retry Rate Calculation**
- Overall retry rate (all frames)
- Per-frame-type retry rates (QoS Data, Null Data, Management)
- Temporal retry patterns
- Comparison with acceptable thresholds (<10% good, >20% poor)

**Frame Type Analysis**
- QoS Data frames (0x0028)
- Null Data frames (0x0024)
- Management frames (type 0)
- Retry distribution across types

**Quality Indicators:**
- Retry rate >20%: Poor channel quality or interference
- Null Data retry >50%: Power-save wakeup problems
- Management retry >30%: Connection instability
- Increasing retry trend: Degrading conditions

### 4. Timeline Reconstruction

Build chronological view of events:

**Event Types Tracked:**
- Authentication attempts (0x000b)
- Association requests/responses (0x0000, 0x0001)
- Deauthentication/disassociation (0x000c, 0x000a)
- Data transmissions (type 2)
- EAPOL handshakes (if present)

**Timeline Output:**
```
Time    Event                Direction    Details
------- -------------------- ------------ ---------
90.1s   QoS Data            STA→AP       Seq 44
90.2s   QoS Data (retry)    STA→AP       Seq 44
93.2s   Null Data           STA→AP       Keepalive
213.9s  Deauth              AP→STA       Reason 3
301.8s  Authentication      STA→AP       Success
304.4s  Association Resp    AP→STA       Success
```

### 5. WPA/WPA2 Decryption

Decrypt encrypted WiFi traffic using known SSID and password:

**4-Way Handshake Detection**

The 4-way handshake is required for decryption. It consists of 4 EAPOL-Key messages:

| Message | Direction | Description |
|---------|-----------|-------------|
| Message 1 | AP → STA | Contains ANonce |
| Message 2 | STA → AP | Contains SNonce + MIC |
| Message 3 | AP → STA | Contains GTK + MIC |
| Message 4 | STA → AP | Confirmation |

**Verification:**
```bash
# Check for complete 4-way handshake
tshark -r capture.pkt -Y "eapol && wlan.addr == <device_mac>" -T fields -e eapol.message_type

# Message type 3 = EAPOL-Key (used in 4-way handshake)
# Look for 4 consecutive EAPOL-Key frames
```

**Decryption Methods:**

```bash
# Method 1: Using decrypt_wpa.py script
python3 scripts/decrypt_wpa.py capture.pkt <ssid> <password> -o decrypted.pcap

# Method 2: Direct tshark with PSK file
echo "<ssid>:<password>" > wpa_psk.txt
tshark -r capture.pkt -o wlan.enable_decryption:TRUE -o wlan.wpa_psk_file:wpa_psk.txt -w decrypted.pcap

# Method 3: Environment variable
export AIRPCAP_KEY="<ssid>:<password>"
tshark -r capture.pkt -o wlan.enable_decryption:TRUE -w decrypted.pcap
```

**Requirements:**
| Condition | Description |
|-----------|-------------|
| Complete 4-Way Handshake | All 4 EAPOL-Key messages must be present |
| Correct SSID | Case-sensitive, must match exactly |
| Correct Password | Wrong password prevents decryption |
| Key File Path | Use absolute path if tshark can't find the file |

**Post-Decryption Analysis:**

After decryption, you can analyze the actual payload:

```bash
# View decrypted IP traffic
tshark -r decrypted.pcap -Y "ip" -T fields -e ip.src -e ip.dst -e ip.proto

# Analyze TCP/UDP streams
tshark -r decrypted.pcap -Y "tcp || udp" -T fields -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport

# Follow HTTP traffic (if unencrypted)
tshark -r decrypted.pcap -Y "http.request"
```

## Analysis Workflow

### Step 1: Initial Inspection

Extract basic statistics:

```bash
# Get capture duration and packet count
tshark -r capture.pkt -q -z io,stat,0

# Identify device and AP MACs (if unknown)
tshark -r capture.pkt -Y "wlan" -T fields -e wlan.sa -e wlan.da | \
  sort | uniq -c | sort -rn | head -20
```

### Step 2: Disconnection Analysis

If experiencing disconnections:

```bash
# Run disconnection-focused analysis
python3 scripts/analyze_disconnection.py capture.pkt device_mac ap_mac
```

This script:
- Extracts all deauth/disassoc frames
- Analyzes reason codes
- Examines pre-disconnect activity
- Generates disconnect root cause report

### Step 3: Power-Save Analysis

If suspecting power-save issues:

```bash
# Run power-save focused analysis
python3 scripts/analyze_powersave.py capture.pkt device_mac
```

This script:
- Detects silence periods
- Analyzes Null Data patterns
- Calculates keepalive intervals
- Identifies timeout scenarios

### Step 4: Quality Analysis

For transmission quality assessment:

```bash
# Run retry/quality analysis
python3 scripts/analyze_quality.py capture.pkt device_mac
```

This script:
- Calculates retry rates
- Analyzes by frame type
- Compares against thresholds
- Identifies quality issues

### Step 5: Generate Comprehensive Report

For complete analysis:

```bash
# Run full analysis with all modules
python3 scripts/wifi_analyzer.py capture.pkt device_mac ap_mac --output report.md
```

### Step 6: Decrypt Encrypted Traffic (Optional)

If you need to analyze the actual data payload:

```bash
# Decrypt using known SSID and password
python3 scripts/decrypt_wpa.py capture.pkt "MyNetwork" "mypassword" -o decrypted.pcap

# For multi-device captures, specify STA and AP MAC addresses
python3 scripts/decrypt_wpa.py capture.pkt "MyNetwork" "mypassword" \
  --sta-mac d4:43:8a:cc:b5:bd --ap-mac 74:39:89:79:78:1d -o decrypted.pcap

# Then analyze the decrypted traffic
tshark -r decrypted.pcap -Y "ip.src == d4:43:8a:cc:b5:bd" -T fields -e ip.src -e ip.dst -e frame.protocols

# Or open in Wireshark
wireshark decrypted.pcap
```

This script:
- Verifies complete 4-way handshake (all 4 frames from same STA-AP pair)
- Groups handshakes by MAC address pairs in multi-device captures
- Creates temporary PSK file
- Decrypts WPA/WPA2 encrypted data frames
- Saves to new pcap file for further analysis

### Step 7: Extract Frames for Specific Devices (Optional)

When working with multi-device captures, extract only frames for your STA-AP pair:

```bash
# Extract all frames including control frames (ACK, RTS, CTS)
python3 scripts/extract_frames.py capture.pkt \
  --sta-mac d4:43:8a:cc:b5:bd --ap-mac 74:39:89:79:78:1d \
  -o filtered.pcap

# Extract without control frames (smaller file, faster analysis)
python3 scripts/extract_frames.py capture.pkt \
  --sta-mac d4:43:8a:cc:b5:bd --ap-mac 74:39:89:79:78:1d \
  --exclude-control --exclude-beacon \
  -o filtered.pcap
```

This script:
- Filters frames where STA or AP is source/destination/transmitter/receiver
- Includes control frames (ACK, RTS, CTS) by default
- Shows frame type statistics after extraction
- Useful for isolating specific device communication in busy environments

## Common Issue Patterns

### Pattern 1: Power-Save Timeout

**Symptoms:**
- Long silence period (90-120s)
- Few or no Null Data frames
- Deauth reason code 3
- No AP probing attempts

**Root Cause:** Device enters deep sleep, stops sending keepalive, AP times out

**Solution:** Implement 15-20s Null Data keepalive timer

### Pattern 2: Authentication Loop

**Symptoms:**
- Repeated auth/deauth cycles
- Reason codes 6, 23
- EAPOL failures
- Short connection duration

**Root Cause:** WPA handshake issues, wrong password, or AP rejection

**Solution:** Verify credentials, check AP logs, examine EAPOL frames

### Pattern 3: Channel Quality Degradation

**Symptoms:**
- High retry rates (>20%)
- Increasing over time
- Affects all frame types
- Eventual deauth reason 4

**Root Cause:** Interference, distance, or failing hardware

**Solution:** Change channel, reduce distance, check RF environment

### Pattern 4: Keepalive Retry Storm

**Symptoms:**
- Null Data retry rate >50%
- Intermittent connectivity
- Frequent power-save transitions
- Poor timing alignment

**Root Cause:** Wakeup timing issues, TIM sync problems

**Solution:** Adjust power-save parameters, use lighter PS mode

## Wireshark Filter Reference

Quick filters for manual inspection:

```bash
# Disconnection events
wlan.fc.type_subtype == 0x0c || wlan.fc.type_subtype == 0x0a

# Device data frames
wlan.sa == <device_mac> && wlan.fc.type == 2

# Null Data keepalive
wlan.sa == <device_mac> && (wlan.fc.type_subtype == 0x24 || wlan.fc.type_subtype == 0x2c)

# Retry frames
wlan.fc.retry == 1

# Authentication/Association
wlan.fc.type_subtype == 0x0b || wlan.fc.type_subtype == 0x00 || wlan.fc.type_subtype == 0x01

# Management frames between devices
(wlan.addr == <device_mac> || wlan.addr == <ap_mac>) && wlan.fc.type == 0

# Time range (e.g., around disconnect at 213s)
frame.time_relative >= 210 && frame.time_relative <= 220

# EAPOL handshake
eapol

# Weak signal (if RadioTap present)
radiotap.dbm_antsignal < -75
```

## Output Format

The analysis generates structured markdown reports with:

**1. Executive Summary**
- Primary issue identified
- Root cause analysis
- Severity rating
- Quick recommendations

**2. Detailed Findings**
- Disconnection events with context
- Power-save behavior analysis
- Transmission quality metrics
- Timeline of critical events

**3. Statistics Tables**
- Frame counts by type
- Retry rates breakdown
- Silence periods
- Keepalive intervals

**4. Actionable Recommendations**
- Firmware modifications needed
- Configuration changes
- Testing procedures
- Validation criteria

**5. Technical Appendices**
- Raw data extracts
- Wireshark filter commands
- Verification steps

## Best Practices

### Capture Requirements

**For Disconnection Analysis:**
- Capture duration: ≥5 minutes before disconnect
- Include reconnection attempt
- Monitor mode not required (management frames visible)

**For Power-Save Analysis:**
- Capture duration: ≥10 minutes
- Include idle periods
- Capture full connection lifecycle

**For Quality Analysis:**
- Capture duration: ≥30 minutes
- Include typical traffic patterns
- Capture at different times/conditions

### Analysis Tips

1. **Always start with full analysis** - Issues often interconnect
2. **Correlate multiple captures** - Compare good vs bad sessions
3. **Check both directions** - AP and STA perspectives differ
4. **Examine timestamps carefully** - Timing is critical for power-save
5. **Consider environment** - RF conditions affect all measurements

### Interpretation Guidelines

**Retry Rates:**
- <5%: Excellent
- 5-10%: Good
- 10-20%: Fair (monitor)
- >20%: Poor (investigate)

**Silence Duration:**
- <30s: Normal for low-power devices
- 30-60s: Acceptable with proper keepalive
- 60-120s: Risky, approaching AP timeout
- >120s: Will trigger disconnect on most APs

**Null Data Frequency:**
- Recommended: Every 10-20s
- Acceptable: Every 30-60s
- Problematic: >60s intervals
- Critical: None in >90s period

## Troubleshooting

**Issue: Script can't find tshark**
- Install wireshark-common package
- Verify with: `which tshark`

**Issue: Permission denied on capture file**
- Check file permissions
- Copy to accessible location

**Issue: Unknown MAC addresses**
- Use initial inspection to identify
- Check SSID in beacon frames
- Correlate with known devices

**Issue: No data frames found**
- Verify correct MAC addresses
- Check if capture includes data (not just management)
- Confirm device was active during capture

**Issue: Inconsistent results**
- Verify capture isn't truncated
- Check for missing packets (gaps in sequence numbers)
- Compare multiple captures


