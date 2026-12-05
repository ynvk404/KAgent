# Nội dung trợ giúp CLI không phụ thuộc Runtime hoặc UI.

import sys

from src.version import VERSION


def print_help() -> None:
    sys.stdout.write(
        f"""kagent {VERSION}

Usage:
  kagent [flags]

Flags:
  --backend |openai|openai-compat|kimi|groq|openrouter|deepseek|gemini
  --model <id>
  --theme <dark|light>       TUI theme for this invocation (default: dark)
  --base-url <url>
  --target <url>            set active target and default origin scope
  --prompt-file <path>      UTF-8 user draft, max 64 KiB; TUI waits for Enter
  --headless                explicit one-turn mode; never inferred from non-TTY
  --interactive             headless terminal questions/reviews; requires TTY
  --non-interactive         headless fail-closed input mode (default); never reads stdin
  --execute-prompt          required with --headless and --prompt-file
  --headless-output <dir>   private events/metrics directory (headless only)
                             No operator: reviews/ask_user fail closed.
                             YOLO remains opt-in and requires a finite HTTP grant.
                             Headless disables shell/bash/web_search; no auto-continue.
  --api-key <key>
  --skills <dirs>            comma-separated extra skill directories
  --resume <session-id>
  --burp [port]              start local Burp/KAgent bridge (default :8888)
  --browser-ingest [port]    deprecated alias for --burp
  --no-stream                disable streaming chat (fallback for backends
                             whose SSE/ND-JSON path drops tool_calls)
  --yolo                     activate session native HTTP autonomy in operator scope
                             without manual grants. You accept unknown server effects,
                             including bulk delete/real-data changes. Per origin:
                             no request quota or fixed grant TTL · 3/s burst 3 · concurrency 2
                             request 128KiB · retained response 64KiB
                             Explicit limits and revocation remain enforced.
                             Confirm-each resumes when OFF.
                             Profile-covered tools auto-approve. Independent resource checks remain.
                             Shell runs as a direct process with account filesystem/network rights.
                             Native Service/Content Discovery retain bounded scope and limits.
                             Worker-dependent plugins/MCP are unavailable; no host fallback.
                             A phase never grants HTTP authority.
                             (alias: --dangerously-skip-permissions)
  --http-lab-grant <spec>     ORIGIN,MODE,SECONDS,REQUESTS,RATE,BURST,CONCURRENCY,
                             REQUEST_BYTES,RESPONSE_BYTES (repeatable, in scope only)
  --accept-unknown-http-effects
                             required with lab grant: bulk delete/real-data/server
                             effects are possible. No test-only or sandbox guarantee.
  --list-skills / --list-tools
  --log <path>
  --debug-session             write a complete JSONL session debug log
  --debug-session-path <p>  custom path for --debug-session
  --version / --help

In the TUI: Enter send · Esc cancel turn · Ctrl-C quit · mouse-wheel scroll
Slash: /help /plan /clear /reset /exit /target /scope /permissions /maxsteps /thinking
"""
    )
