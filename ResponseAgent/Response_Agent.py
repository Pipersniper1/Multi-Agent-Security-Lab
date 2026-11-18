#!/usr/bin/env python3
"""
Response Agent

Reads structured alerts from the Monitoring Agent (JSON Lines), uses an LLM
with tool calling to decide what to do, and either simulates or with
approval applies a block rule inside the lab topology only.

Every LLM message, tool call, tool result, and final decision is written to a
JSONL decision log.

Usage:
    python response_agent.py --alerts sample_alerts.jsonl --mock      # offline, no API
    GROQ_API_KEY=... python response_agent.py --alerts alerts.jsonl          # or ANTHROPIC/OPENAI/OPENROUTER key
    LLM_BASE_URL=... LLM_API_KEY=... LLM_MODEL=... python response_agent.py --alerts alerts.jsonl  # any other
    python response_agent.py --alerts alerts.jsonl --enforce --exec-prefix "mnexec -a 1234"
"""