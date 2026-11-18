# CYB-334
# Agentic Network Pen-Testing Lab (Track A)

> **Status: work in progress.** Temporary README, to be replaced before final submission.

Final project for network security. A small multi-agent system that automates the
attack -> detect -> respond cycle inside an **isolated lab network**. Agents use an LLM
with tool-calling to choose their next action instead of following a fixed script.

## Agents

| Agent | Role | Owner | Status |
|---|---|---|---|
| Attack Agent | Recon/scan traffic (nmap, Scapy) against lab hosts, adapts to results | TBD | In progress |
| Monitoring Agent | Runs Snort3 on the lab link, parses alerts into structured JSON | TBD | In progress |
| Response Agent | Reasons over alerts, classifies severity, proposes/simulates a block | TBD | Prototype working |

```
Attack Agent --traffic--> [Mininet lab] --> Snort3 --> Monitoring Agent --alerts.jsonl--> Response Agent --> decision log
```

## Safety constraints

- All traffic stays inside the isolated lab topology (Mininet). No scanning of real hosts,
  Miami University networks, the internet, or anyone's personal devices.
- Reconnaissance and detection only. Any exploitation step requires explicit human approval and is logged.
- Response actions are simulated by default; enforcement requires human approval and only applies to lab addresses.
- Every agent decision and tool call is logged for the demo and report.

## Repo layout (planned)

```
attack_agent/       # recon agent
monitoring_agent/   # Snort3 config + alert parser
response_agent/     # response_agent.py, sample_alerts.jsonl, README.md
topology/           # Mininet topology script
logs/               # decision logs from demo runs
```

## Quick start

Requires Python 3 and Mininet (Linux VM).

```bash
# Response Agent, offline test (no API key)
python response_agent/response_agent.py --alerts response_agent/sample_alerts.jsonl --mock

# With an LLM (Groq, Anthropic, OpenAI, OpenRouter, or any OpenAI-compatible API)
export GROQ_API_KEY=...
python response_agent/response_agent.py --alerts alerts.jsonl
```

Never commit API keys. Use environment variables.

## Alert format (Monitoring Agent -> Response Agent)

JSON Lines, one alert per line:
`id, timestamp, sid, msg, src_ip, dst_ip, dst_port, proto, priority`

## Team

- TBD
