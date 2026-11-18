# Response Agent

Consumes structured alerts from the Monitoring Agent and decides, via LLM tool-calling,
whether to classify-and-ignore, propose a block, or escalate to a human.

## Alert input format (JSON Lines, one per line)
`id, timestamp, sid, msg, src_ip, dst_ip, dst_port, proto, priority` (Snort priority: 1 = most severe).
Agree this schema with the Monitoring Agent owner.

## Run
    python response_agent.py --alerts sample_alerts.jsonl --mock            # offline test, no key
    export GROQ_API_KEY=...                                                 # or ANTHROPIC_/OPENAI_/OPENROUTER_API_KEY
    python response_agent.py --alerts alerts.jsonl                          # LLM, blocks are simulated

Provider is auto-detected from whichever key is set (override with `--provider`, `--model`).
Any other OpenAI-compatible service: `LLM_BASE_URL=... LLM_API_KEY=... LLM_MODEL=...`.
Default Groq model is `llama-3.3-70b-versatile`. Only the Anthropic provider needs `pip install anthropic`;
everything else uses the standard library. Rate-limit (429) errors are retried with backoff.
If the LLM call fails for an alert, it is logged and the alert is escalated to a human.
    python response_agent.py --alerts alerts.jsonl --enforce --exec-prefix "mnexec -a <mininet-node-pid>"

## Why it is agentic
The model calls `get_alert_history` first and its severity/action depends on what comes back
(repeat offenders, ports escalating, prior responses), not on a fixed sequence.

## Safety / assignment constraints
- Block targets must be inside `LAB_SUBNET` (default 10.0.0.0/24) and not in `PROTECTED_IPS`; enforced in code, not just the prompt.
- Default is simulation. `--enforce` requires a human y/N for every rule and logs it.
- Exploit-like alerts are routed to `escalate_to_human`; the agent never executes exploitation.
- Every alert, LLM message, tool call, tool result, approval, and final decision goes to `response_decisions.jsonl` for the demo/report.

## Env vars
`RESPONSE_MODEL`, `LAB_SUBNET`, `PROTECTED_IPS`, `ANTHROPIC_API_KEY`