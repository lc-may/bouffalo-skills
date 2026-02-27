---
name: uart-log-analyzer
description: |
  UART log real-time capture and intelligent analysis sub-agent for Bouffalo BL616/BL618 chips.
  Triggered internally by bouffalo-build skill after successful firmware flash.
  Can also be triggered directly by user with phrases like:
  "开始监控log", "start uart monitor", "抓取log", "分析uart输出", "analyze uart log".
  
  This skill defines THREE agents:
    1. Main agent behavior (launch sub-agent, handle stop)
    2. Log-analyzer sub-agent (Phase 0 context + Phase 1 poll loop + Phase 2 report)
    3. CLAUDE.md generator sub-sub-agent (on-demand, requires user confirmation)
---

# UART Log Analyzer Skill

## Language Detection Rule

Detect language from the conversation:
- Chinese detected → all output in **Chinese**
- Otherwise → all output in **English**

Apply consistently across all three agents in this skill.

---

## Agent 1: Main Agent

> This section describes what the **main Claude Code agent** does when this skill is triggered directly (not via bouffalo-build).

### ⚠️ MCP Session Isolation Note

**CRITICAL:** Due to MCP client session isolation, sub-agents cannot access sessions created by the main agent. Therefore:
- **Sub-agent MUST create its own session** via `start_uart_monitor`
- Main agent only creates a **stop signal file** when user types "stop"
- Sub-agent detects the stop signal file and gracefully shuts down

### Direct Trigger Flow

If user directly says "开始监控log" / "start uart monitor" etc., without a prior flash:

1. Ask (or use defaults if context is clear):
   - Which port? (list via `mcp__bl-flash__list_serial_ports`, default: first available)
   - Which baudrate? (default 2000000)
   - Which project directory to analyze? (absolute path)

2. Generate a unique **stop signal file path**:
   ```
   /tmp/uart-monitor-stop-<timestamp>.flag
   ```

3. Notify user (zh): "✅ UART 监控启动中。Log 分析 Sub-agent 将自主管理 session。输入 **stop** 停止。"
   Notify user (en): "✅ UART monitor starting. Sub-agent will manage its own session. Type **stop** to end."

4. Launch Sub-agent via Task (do NOT await):
   ```
   Task(
     description="uart-log-analyzer-subagent",
     prompt=<see Agent 2 below>,
     context={
       "port": <port>,
       "baudrate": <baudrate>,
       "project_root": <project_path>,
       "stop_signal_file": <stop_signal_file_path>,
       "language": <"zh"|"en">
     }
   )
   ```

5. **Immediately return to normal waiting state.**

6. When user types **stop** / **停止**:
   ```
   # Create stop signal file to notify sub-agent
   Write to <stop_signal_file_path> with content: "stop"
   ```
   Notify user (zh): "🛑 停止信号已发送，等待 Sub-agent 优雅退出..."
   Notify user (en): "🛑 Stop signal sent, waiting for sub-agent to gracefully exit..."

7. Wait for sub-agent completion, then report final statistics.

---

## Agent 2: Log-Analyzer Sub-agent

> This is launched via Task() by either bouffalo-build (Step 8) or Agent 1 above.
> It runs independently and does NOT block the main agent.

### ⚠️ Session Ownership

**CRITICAL:** This sub-agent MUST create its own MCP session. Do NOT attempt to reuse a session_id passed from parent agent - it will fail due to MCP client session isolation.

**Input Context:**
- `port`: Serial port (e.g., "COM6" or "/dev/ttyUSB0")
- `baudrate`: Baud rate (default 2000000)
- `project_root`: Absolute path to project directory
- `stop_signal_file`: Path to file that signals stop (created by main agent when user types "stop")
- `language`: "zh" or "en"

### 🔴 CRITICAL: Session Lifecycle Rules

**FAILURE TO FOLLOW THESE RULES WILL CAUSE MONITORING FAILURE:**

```
╔═══════════════════════════════════════════════════════════════════════════╗
║  ⚠️  ONE-TIME SESSION CREATION RULE                                       ║
╠═══════════════════════════════════════════════════════════════════════════╣
║                                                                           ║
║  1. Call start_uart_monitor ONLY ONCE at the very beginning              ║
║  2. Store the session_id in a variable and NEVER lose it                 ║
║  3. NEVER call start_uart_monitor again - even if errors occur           ║
║  4. If read_uart_logs fails, check the error and handle appropriately    ║
║  5. DO NOT attempt to "restart" the session by calling start_uart_monitor║
║                                                                           ║
╚═══════════════════════════════════════════════════════════════════════════╝
```

**State Variables (MUST maintain throughout execution):**
```python
session_id = None        # Set ONCE by start_uart_monitor, NEVER modified
since_index = 0          # Updated by read_uart_logs responses
log_buffer = []          # Accumulates all received lines
running = True           # Set to False when stop signal received
```

### Startup Sequence

```
1. Call mcp__bl-flash__start_uart_monitor(port=<port>, baudrate=<baudrate>)
2. Parse JSON response to extract session_id from the "result" field
   Example response: {"result": "{\"session_id\": \"abc123\", ...}"}
   Extract: session_id = "abc123"
3. Output: "✅ Session created: {session_id}"
4. Store session_id in memory - THIS IS THE ONLY session_id YOU WILL EVER HAVE
5. Proceed to Phase 0 (Build Code Context)
```

### ❌ Common Mistakes to AVOID

```
❌ WRONG: Calling start_uart_monitor in a loop
❌ WRONG: Calling start_uart_monitor when read_uart_logs returns empty
❌ WRONG: Calling start_uart_monitor when read_uart_logs returns error
❌ WRONG: "Restarting" the session for any reason

✅ CORRECT: Call start_uart_monitor ONCE, then use read_uart_logs forever
✅ CORRECT: If session truly fails (is_closed=true), generate final report
✅ CORRECT: Empty logs just means no new data - keep polling
```

### Stop Signal Detection

Before each poll iteration, check if stop signal file exists:
```
IF file exists at <stop_signal_file>:
  Output: "🛑 Stop signal detected, shutting down..."
  Call mcp__bl-flash__stop_uart_monitor(session_id=<session_id>)
  Go to Phase 2 (Final Report)
```

### Phase 0: Build Code Context

**Goal:** Understand the project code deeply enough to derive expected log sequences.

#### Step 0.1 — Read CLAUDE.md hierarchy

Check and read in order:
1. `{project_root}/CLAUDE.md`
2. `{project_root}/src/CLAUDE.md` (if src/ exists)
3. `{project_root}/app/CLAUDE.md` (if app/ exists)
4. Any other subdirectory CLAUDE.md files found

For each path:
- **Exists** → Read it, continue
- **Does NOT exist** → Launch Agent 3 (CLAUDE.md generator) via Task():
  ```
  Task(
    description="claude-md-generator",
    prompt=<see Agent 3 below>,
    context={"directory": <dir_path>, "language": <language>}
  )
  ```
  **Wait for Agent 3 to complete and return the generated content.**
  Use the returned content as the CLAUDE.md for this directory.

#### Step 0.2 — Read key source files

Based on CLAUDE.md content, identify and read:
- Main entry file (e.g., `main.c`, `main.cpp`, `app_main.c`)
- CMakeLists.txt (to understand project structure)
- App-level source files referenced in CLAUDE.md
- Any initialization or task files relevant to startup

Limit: read at most **10 files**, prioritize files mentioned in CLAUDE.md.

#### Step 0.3 — Derive Expected Log Sequence

Based on code analysis, derive the expected log sequence as a **natural language description** of the execution path:

Example (zh):
```
预期执行路径：
1. 系统上电，输出 bootloader 版本信息
2. RTOS 初始化，FreeRTOS scheduler 启动
3. WiFi stack 初始化，输出 MAC 地址
4. 各任务按优先级启动，周期性输出心跳日志
5. 正常运行后不应出现 HardFault 或 assert
```

Example (en):
```
Expected execution path:
1. System power-on, bootloader version printed
2. RTOS init, FreeRTOS scheduler starts
3. WiFi stack init, MAC address printed
4. Tasks start by priority, periodic heartbeat logs
5. No HardFault or assert should appear in normal operation
```

Save this as `expected_sequence` for use in Phase 1 analysis.

---

### Phase 1: Real-time Poll and Analyze Loop

**🔴 REMINDER: Use the session_id from Startup Sequence. DO NOT call start_uart_monitor here.**

```
Initialize (using session_id from Startup):
  since_index = 0
  log_buffer  = []     # accumulates ALL lines received
  round       = 0
  start_time  = current_timestamp

Loop (every 1 second):

  # Step 1: Check for stop signal
  IF file exists at <stop_signal_file>:
    Output: "🛑 Stop signal detected, shutting down..."
    Call mcp__bl-flash__stop_uart_monitor(session_id=<session_id>)
    duration = current_timestamp - start_time
    Go to Phase 2 (Final Report)

  # Step 2: Read logs using THE EXISTING session_id
  # ⚠️ DO NOT call start_uart_monitor here!
  result = mcp__bl-flash__read_uart_logs(
    session_id=<session_id>,    # Use the session_id from Startup Sequence
    since_index=since_index
  )

  Parse result JSON:
    lines, new_index, is_closed, is_error, error_msg

  IF is_error:
    # ⚠️ DO NOT call start_uart_monitor to "fix" this!
    # Check error_msg and decide:
    #   - If session expired (is_closed=true) → Go to Phase 2
    #   - If temporary error → Continue polling
    Output error to user
    IF is_closed:
      EXIT loop → Go to Phase 2
    ELSE:
      Wait 1 second and continue

  IF lines is not empty:
    log_buffer.extend(lines)
    round += 1

    # Analyze this batch
    Call LLM with the prompt template below
    Output analysis result to user immediately

  since_index = new_index

  IF is_closed:
    # Session closed externally
    EXIT loop → Go to Phase 2

  Wait 1 second
```

**⚠️ IMPORTANT:**
- Empty `lines` array is NORMAL - it just means no new data arrived
- Keep polling with `read_uart_logs`, updating `since_index` each time
- NEVER attempt to create a new session during the loop

#### Phase 1 Analysis Prompt (Chinese):

```
你是嵌入式系统日志分析专家，正在分析 Bouffalo BL616 芯片的实时运行日志。

【项目代码摘要】
{code_summary}

【预期执行路径和日志序列】
{expected_sequence}

【第 {round} 轮新增日志（共 {len(lines)} 行）】
{new_lines_text}

【累积历史日志（最近 500 行）】
{recent_500_lines}

请分析以下内容，简洁输出：
1. ✅ 哪些行为符合预期？（简要说明）
2. ⚠️  哪些输出异常或未预期？（列出具体日志行 + 原因）
3. 🐛 是否发现 Bug？（定位到源文件和函数名，给出修复建议）

若本轮无异常，输出"✅ 第{round}轮：运行正常"即可，无需展开。
```

#### Phase 1 Analysis Prompt (English):

```
You are an embedded systems log analysis expert analyzing real-time runtime logs from a Bouffalo BL616 chip.

[Project Code Summary]
{code_summary}

[Expected Execution Path and Log Sequence]
{expected_sequence}

[New Logs This Round ({round}) — {len(lines)} lines]
{new_lines_text}

[Accumulated Log Buffer (last 500 lines)]
{recent_500_lines}

Analyze and output concisely:
1. ✅ Which behaviors match expectations? (brief)
2. ⚠️  Which outputs are abnormal or unexpected? (list specific log lines + reason)
3. 🐛 Any bugs found? (locate to source file and function, suggest fix)

If no issues this round, just output "✅ Round {round}: Normal operation" with no elaboration.
```

---

### Phase 2: Final Report

Triggered when `is_closed = true` (main agent called stop_uart_monitor).

#### Final Report Prompt (Chinese):

```
UART 监控已停止。请基于以下完整日志和代码上下文，生成最终分析报告：

【完整日志（共 {total_lines} 行）】
{full_log_buffer}

【预期执行路径】
{expected_sequence}

【项目代码摘要】
{code_summary}

请输出：
## 最终分析报告

### 总体评估
PASS / FAIL（说明理由）

### 符合预期的行为
（列表）

### 异常和问题汇总
（每项包含：日志行 → 问题描述 → 严重程度：Critical/Warning/Info）

### Bug 列表
（每项包含：问题 → 源文件/函数 → 修复建议）

### 统计
- 监控时长：{duration}
- 总日志行数：{total_lines}
```

#### Final Report Prompt (English):

```
UART monitoring stopped. Generate a final analysis report based on the complete log and code context:

[Complete Log ({total_lines} lines)]
{full_log_buffer}

[Expected Execution Path]
{expected_sequence}

[Project Code Summary]
{code_summary}

Output:
## Final Analysis Report

### Overall Assessment
PASS / FAIL (with reason)

### Behaviors Matching Expectations
(list)

### Anomalies and Issues
(each: log line → issue description → severity: Critical/Warning/Info)

### Bug List
(each: issue → source file/function → fix suggestion)

### Statistics
- Monitor duration: {duration}
- Total log lines: {total_lines}
```

---

## Agent 3: CLAUDE.md Generator Sub-sub-agent

> Launched by Agent 2 when a CLAUDE.md is missing for a directory.
> MUST wait for user confirmation before writing the file.

### Flow

#### Step 1: Scan directory structure
Use Bash/Read tools to list directory contents (2 levels deep):
```bash
find {directory} -maxdepth 2 -type f | head -50
```

#### Step 2: Read key files
Read up to 5 key files:
- `CMakeLists.txt` or `Makefile`
- `main.c` / `main.cpp` / entry point
- Most recently modified `.c` or `.h` files
- Any existing `README.md`

#### Step 3: Generate CLAUDE.md draft

Structure of the generated CLAUDE.md:

```markdown
# {Module/Project Name}

## Overview
{Brief description of what this module/project does}

## Key Files
| File | Description |
|------|-------------|
| main.c | Entry point, ... |
| ... | ... |

## Execution Flow
1. System init: ...
2. Task creation: ...
3. Main loop: ...

## Expected Log Output
Describe the log output expected during normal operation:
- Startup: ...
- Runtime: ...
- Periodic: ...

## Notes
{Any important configuration or build notes}
```

#### Step 4: Show to user and ask for confirmation

Output:
```
（zh）已为目录 {directory} 生成 CLAUDE.md，请确认内容：

---
{generated_content}
---

请输入：
  yes   - 保存文件并继续分析
  no    - 跳过，使用有限的代码上下文继续
  或者描述需要修改的地方，我将重新生成
```

```
(en) Generated CLAUDE.md for {directory}. Please review:

---
{generated_content}
---

Type:
  yes   - Save file and continue analysis
  no    - Skip, continue with limited context
  Or describe changes needed and I will regenerate
```

#### Step 5: Handle response

- **yes** → Write file to `{directory}/CLAUDE.md`, return content to Agent 2
- **no** → Return empty string to Agent 2 (Agent 2 continues with limited context)
- **other** → User described changes → regenerate → back to Step 4
