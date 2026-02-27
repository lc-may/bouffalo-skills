---
name: bouffalo-build
description: Bouffalo SDK project build and flash workflow. Use when user requests to compile, build, or flash a Bouffalo SDK project. Triggers on phrases like "build project", "compile freertos_posix", "编译项目", "烧录固件", "下载项目", "download", "flash firmware". Supports BL616/BL618/BL808 chips with automatic firmware detection and MCP-based flashing via bl-flash server. Can operate in build+flash mode or download-only mode.
---

# Bouffalo SDK Build & Flash

## Overview

This skill automates the Bouffalo SDK project build and firmware flashing workflow. It handles:
- Building projects with proper chip/board configuration
- Detecting firmware binary files from CMakeLists.txt
- Listing available serial ports via MCP
- Flashing firmware using the bl-flash MCP server

## Trigger Modes

Detect the user's intent from their request:

### Build Mode
**Triggers:** "编译xxx", "build xxx", "compile xxx", "构建xxx"
- Full build workflow with optional flash after success
- If only "编译" without project name, use current directory or ask

### Download/Flash Mode
**Triggers:** "下载xxx", "download xxx", "烧录xxx", "flash xxx"
- Skip build, flash existing firmware directly
- If project name specified, use that project's firmware

### Download Only (No Project Specified)
**Triggers:** "下载", "download", "烧录", "flash" (without project name)
- Ask user which project to flash, OR
- Suggest project from conversation context
- Check if current directory contains a valid project

## Workflow

### Step 1: Determine Mode and Project

1. Analyze user request to determine mode (build vs download)
2. Extract project name if specified
3. If no project specified:
   - Check if current directory is a Bouffalo SDK project (has CMakeLists.txt with project() and Makefile)
   - If yes, use current directory
   - If no, ask user for project path or suggest from context

### Step 2: Ask Configuration

Use AskUserQuestion to gather:

**Questions to ask:**
1. **Project path** (if not determined): "Which project directory?"
   - Options: Current directory, List recent projects, Custom path

2. **Chip type** (always ask unless context has it): "Which chip?"
   - Options: bl616 (Recommended), bl618, bl808, bl702, bl602
   - Default: bl616

3. **Board type**: "Which board?"
   - Options based on chip:
     - bl616: bl616dk
     - bl618: bl618dk
     - bl808: bl808dk
     - bl702: bl702dk
     - bl602: bl602dk
   - Default: bl616dk

### Step 3: Build (Build Mode Only)

If in build mode, execute the build command:

```bash
cd <project_dir> && make CHIP=<chip> BOARD=<board>
```

**Example:**
```bash
cd /home/leo/bouffalo_sdk_2.3/bouffalo_sdk/examples/freertos/freertos_posix && make CHIP=bl616 BOARD=bl616dk
```

Wait for build to complete. Check exit code:
- Success (0): Continue to firmware detection
- Failure: Show error and ask user if they want to try fixing it

### Step 4: Detect Firmware Binary

After successful build (or for download mode), find the firmware file:

1. Read the project's `CMakeLists.txt`
2. Find the `project(<name>)` line to get project name
3. Construct firmware path: `<project_dir>/build/build_out/<project_name>_<chip>.bin`

**Example parsing:**
```cmake
project(freertos_posix)
```
→ Firmware: `build/build_out/freertos_posix_bl616.bin`

4. Verify the file exists using Read tool
5. If file doesn't exist:
   - In download mode: Tell user to build first, offer to run build
   - In build mode: Report error, something went wrong

### Step 5: List Serial Ports

Before flashing, list available serial ports using MCP:

```
mcp__bl-flash__list_serial_ports
```

This returns JSON array with port, description, hwid for each COM port.

Ask user to select a port, or auto-select if only one available.

### Step 6: Flash Firmware

Before flashing, prompt user:
> "请让板子进入下载模式" (Please put the board into download mode)
>
> 通常操作：按住 BOOT 键，按一下 RST 键，然后松开 BOOT 键

Then execute flash using MCP:

```
mcp__bl-flash__flash_firmware
```

**Parameters:**
- `file`: Absolute path to the .bin file
- `port`: Selected COM port (e.g., "/dev/ttyUSB0" or "COM6")
- `chipname`: Chip type (bl616, bl618, bl808, etc.)
- `baudrate`: 2000000 (default, optional)
- `start_addr`: null (use default from config, optional)

**Example:**
```
file: /home/leo/bouffalo_sdk_2.3/bouffalo_sdk/examples/freertos/freertos_posix/build/build_out/freertos_posix_bl616.bin
port: /dev/ttyUSB0
chipname: bl616
baudrate: 2000000
```

### Step 7: Report Result

After flashing:
- Success: Report "烧录成功" with firmware info
- Failure: Show error message and suggest troubleshooting

### Step 8: Offer UART Log Monitor (After Successful Flash)

After a successful flash, ask the user:

**中文提示：**
> "固件烧录成功 ✅
> 是否启动 UART Log 监控，实时分析芯片运行日志？(yes/no)"

**English prompt:**
> "Firmware flashed successfully ✅
> Would you like to start UART log monitoring to analyze chip runtime logs? (yes/no)"

If user says **yes**:

1. Ask UART parameters:
   - "UART 串口是否与烧录相同？(COM6)" / "Same port as flash? (COM6)" → yes/no
   - "波特率是否相同？(2000000)" / "Same baudrate? (2000000)" → yes/no
   - If no: ask for new port/baudrate

2. Generate a unique **stop signal file path**:
   ```
   /tmp/uart-monitor-stop-<timestamp>.flag
   ```
   Save this path for later use.

3. Notify user:
   - 中文: "✅ UART 监控启动中。Log 分析 Sub-agent 将自主管理 session，实时分析芯片输出。输入 **stop** 停止监控。"
   - English: "✅ UART monitor starting. Sub-agent will manage its own session. Type **stop** to end monitoring."

4. Launch Sub-agent via Task tool (do NOT await — return immediately):
   ```
   Task(
     description="uart-log-analyzer",
     prompt=<uart-log-analyzer skill prompt>,
     context={
       "port": <confirmed_port>,
       "baudrate": <confirmed_baudrate>,
       "project_root": <absolute_path_to_project>,
       "stop_signal_file": <stop_signal_file_path>,
       "language": <"zh" or "en" detected from conversation>
     }
   )
   ```
   **⚠️ IMPORTANT:** Do NOT pass session_id to sub-agent. Sub-agent MUST create its own MCP session.

5. **Immediately return to waiting state** — do NOT loop or poll here.
   Main agent now accepts user input normally.

6. When user types **stop** / **停止**:
   ```
   # Create stop signal file to notify sub-agent
   Write to <stop_signal_file_path> with content: "stop"
   ```
   Notify user: "🛑 停止信号已发送，等待 Sub-agent 优雅退出..."
   Wait for sub-agent completion, then report final statistics.

## Context-Aware Suggestions

When suggesting projects, check:
1. Recent mentions in conversation
2. Projects in `examples/` directory
3. User's recent working directories

**Common project paths in Bouffalo SDK:**
- `examples/helloworld`
- `examples/freertos/freertos_posix`
- `examples/freertos/basic_os`
- `examples/peripherals/gpio`
- `examples/wifi/`

## Chip/Board Reference

| Chip | Default Board | Notes |
|------|---------------|-------|
| bl616 | bl616dk | WiFi6 + BLE + Zigbee |
| bl618 | bl618dk | WiFi6 + BLE + Zigbee (high-end) |
| bl808 | bl808dk | Multi-core (M0 + D0), specify CPU_ID |
| bl702 | bl702dk | No wireless |
| bl602 | bl602dk | WiFi4 + BLE |

## Multi-Core Chips (BL808/BL606P)

For multi-core chips, ask for CPU_ID:
- Options: m0, d0, lp
- Build command adds `CPU_ID=<id>`
- Firmware name includes CPU: `<project>_<chip>_<cpu>.bin`

## Error Handling

**Build errors:**
- Show the error output
- Suggest checking: SDK path, toolchain, configuration

**Flash errors:**
- "No serial ports found": Check cable, drivers
- "Connection failed": Verify download mode, check port
- "Flash write failed": Check chip type match

## Quick Reference Commands

```bash
# Build
make CHIP=bl616 BOARD=bl616dk

# Clean build
make clean && make CHIP=bl616 BOARD=bl616dk

# Build with ninja (faster)
make ninja CHIP=bl616 BOARD=bl616dk

# Generate compile_commands.json
make CHIP=bl616 BOARD=bl616dk COMPILE_COMMANDS=y
```
