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
import argparse
import ipaddress
import json
import os
import subprocess
import sys
import time
from collections import defaultdict

# ----------------------------- lab configuration -----------------------------
LAB_SUBNET = ipaddress.ip_network(os.environ.get("LAB_SUBNET", "10.0.0.0/24"))
# Hosts that must never be blocked (gateway, monitoring host, response host...)
PROTECTED_IPS = set(os.environ.get("PROTECTED_IPS", "10.0.0.1,10.0.0.254").split(","))
MAX_STEPS = 6

# ------------------------------ LLM provider layer ----------------------------
# name -> (base_url, api-key env var, default model). "anthropic" uses its own SDK;
# everything else speaks the OpenAI-compatible /chat/completions API.
PRESETS = {
    "groq": ("https://api.groq.com/openai/v1", "GROQ_API_KEY", "llama-3.3-70b-versatile"),
    "openai": ("https://api.openai.com/v1", "OPENAI_API_KEY", "gpt-4o-mini"),
    "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", "meta-llama/llama-3.3-70b-instruct"),
    "ollama": ("http://localhost:11434/v1", None, "llama3.1"),
    "anthropic": (None, "ANTHROPIC_API_KEY", "claude-sonnet-5-5"),
}


class LLM:
    def __init__(self, kind, model, base_url=None, api_key=None):
        self.kind, self.model, self.base_url, self.api_key = kind, model, base_url, api_key
        self.sdk = None
        if kind == "anthropic":
            import anthropic
            self.sdk = anthropic.Anthropic(api_key=api_key)

    def __str__(self):
        return f"{self.kind}:{self.model}"


def resolve_llm(provider=None, model=None, base_url=None):
    """Pick a provider from flags/env. Works with any OpenAI-compatible key via
    LLM_BASE_URL + LLM_API_KEY + LLM_MODEL, or the presets above."""
    env = os.environ
    provider = provider or env.get("LLM_PROVIDER", "auto")
    if provider == "auto":
        if env.get("LLM_BASE_URL") or base_url:
            provider = "custom"
        else:
            provider = next((p for p, (_, k, _) in PRESETS.items() if k and env.get(k)), None)
            if provider is None:
                raise SystemExit("No API key found. Set GROQ_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY, "
                                 "OPENROUTER_API_KEY, or LLM_BASE_URL + LLM_API_KEY + LLM_MODEL "
                                 "(or use --mock).")
    if provider == "custom":
        url = base_url or env.get("LLM_BASE_URL")
        key, default_model = env.get("LLM_API_KEY"), None
    elif provider in PRESETS:
        url, keyvar, default_model = PRESETS[provider]
        url = base_url or env.get("LLM_BASE_URL") or url
        key = env.get("LLM_API_KEY") or (env.get(keyvar) if keyvar else None)
    else:
        raise SystemExit(f"Unknown provider '{provider}'. Choose from {list(PRESETS) + ['custom']}.")
    model = model or env.get("LLM_MODEL") or env.get("RESPONSE_MODEL") or default_model
    if not model:
        raise SystemExit("Set --model or LLM_MODEL for a custom provider.")
    if provider != "ollama" and not key:
        raise SystemExit(f"No API key for provider '{provider}'. Set its key env var or LLM_API_KEY.")
    return LLM(provider, model, url, key)


def _http_chat(llm, payload, retries=4):
    """POST to an OpenAI-compatible /chat/completions endpoint (stdlib only)."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request(
        llm.base_url.rstrip("/") + "/chat/completions", data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "User-Agent": "response-agent/1.0",
                 **({"Authorization": f"Bearer {llm.api_key}"} if llm.api_key else {})})
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")[:500]
            if e.code in (429, 500, 502, 503) and attempt < retries - 1:
                time.sleep(2 ** attempt * 2)  # back off on rate limits (common on free tiers)
                continue
            raise RuntimeError(f"HTTP {e.code}: {body}") from None
SEVERITIES = ["info", "low", "medium", "high", "critical"]

SYSTEM_PROMPT = f"""You are the Response Agent in a closed lab network security exercise.
You receive one IDS alert at a time from the Monitoring Agent. Decide how to respond.

Rules:
- The lab subnet is {LAB_SUBNET}. You may only act on addresses inside it.
- Protected hosts that must never be blocked: {sorted(PROTECTED_IPS)}.
- First call get_alert_history for the source IP so your decision uses context
  (repeat offenders, escalating ports, prior responses), not just this one alert.
- Then call classify_severity exactly once, then choose ONE action:
  propose_block (confirmed or likely malicious, repeated or high severity),
  escalate_to_human (ambiguous, or anything resembling exploitation),
  or no_action (benign / low-value noise).
- Blocks are proposals; enforcement needs human approval and is handled outside you.
- Keep rationale to 1-3 sentences. Cite the evidence you used."""

TOOLS = [
    {
        "name": "get_alert_history",
        "description": "Return prior alerts and prior responses for a source IP in this run.",
        "input_schema": {"type": "object",
                         "properties": {"src_ip": {"type": "string"}},
                         "required": ["src_ip"]},
    },
    {
        "name": "classify_severity",
        "description": "Record the severity classification for the current alert.",
        "input_schema": {"type": "object",
                         "properties": {"severity": {"type": "string", "enum": SEVERITIES},
                                        "rationale": {"type": "string"}},
                         "required": ["severity", "rationale"]},
    },
    {
        "name": "propose_block",
        "description": "Propose a firewall DROP rule for a lab source IP. Simulated unless a human approves enforcement.",
        "input_schema": {"type": "object",
                         "properties": {"src_ip": {"type": "string"},
                                        "duration_seconds": {"type": "integer"},
                                        "rationale": {"type": "string"}},
                         "required": ["src_ip", "duration_seconds", "rationale"]},
    },
    {
        "name": "escalate_to_human",
        "description": "Flag the alert for human review without taking automated action.",
        "input_schema": {"type": "object",
                         "properties": {"reason": {"type": "string"}},
                         "required": ["reason"]},
    },
    {
        "name": "no_action",
        "description": "Take no action on this alert.",
        "input_schema": {"type": "object",
                         "properties": {"rationale": {"type": "string"}},
                         "required": ["rationale"]},
    },
]


# --------------------------------- logging -----------------------------------
class DecisionLog:
    def __init__(self, path):
        self.path = path

    def write(self, event, **fields):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": event, **fields}
        with open(self.path, "a") as f:
            f.write(json.dumps(rec) + "\n")


# ------------------------------ agent state/tools ----------------------------
class ResponseAgent:
    def __init__(self, log, enforce=False, exec_prefix="", auto_decline=False):
        self.log = log
        self.enforce = enforce
        self.exec_prefix = exec_prefix
        self.auto_decline = auto_decline
        self.history = defaultdict(list)   # src_ip -> [alert dicts]
        self.responses = defaultdict(list)  # src_ip -> [response dicts]
        self.blocked = {}                  # src_ip -> expiry epoch
        self.current = None
        self.outcome = None

    # --- guardrails ---
    def _check_target(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return f"'{ip}' is not a valid IP address"
        if addr not in LAB_SUBNET:
            return f"{ip} is outside lab subnet {LAB_SUBNET}; refusing"
        if ip in PROTECTED_IPS:
            return f"{ip} is a protected host; refusing"
        return None

    # --- tools ---
    def get_alert_history(self, src_ip):
        prior = self.history.get(src_ip, [])
        return {"src_ip": src_ip,
                "prior_alert_count": len(prior),
                "prior_alerts": [{"sid": a.get("sid"), "msg": a.get("msg"),
                                  "dst_port": a.get("dst_port"), "priority": a.get("priority")}
                                 for a in prior[-10:]],
                "prior_responses": self.responses.get(src_ip, []),
                "currently_blocked": src_ip in self.blocked}

    def classify_severity(self, severity, rationale):
        self.outcome = {"action": "classified", "severity": severity, "rationale": rationale,
                        **(self.outcome or {})}
        self.outcome["severity"] = severity
        return {"recorded": True, "severity": severity}

    def propose_block(self, src_ip, duration_seconds, rationale):
        err = self._check_target(src_ip)
        if err:
            return {"error": err}
        duration_seconds = max(30, min(int(duration_seconds), 3600))
        rule = ["iptables", "-I", "FORWARD", "-s", src_ip, "-j", "DROP"]
        status = "simulated"
        if self.enforce:
            status = self._enforce_with_approval(src_ip, rule)
        if status in ("simulated", "enforced"):
            self.blocked[src_ip] = time.time() + duration_seconds
        self.outcome = {**(self.outcome or {}), "action": "propose_block", "target": src_ip,
                        "rule": " ".join(rule), "duration_seconds": duration_seconds,
                        "status": status, "rationale": rationale}
        return {"status": status, "rule": " ".join(rule), "duration_seconds": duration_seconds}

    def _enforce_with_approval(self, src_ip, rule):
        cmd = (self.exec_prefix.split() if self.exec_prefix else []) + rule
        print(f"\n[APPROVAL NEEDED] Run inside lab: {' '.join(cmd)}")
        ans = "n" if self.auto_decline else input("Approve? [y/N] ").strip().lower()
        approved = ans == "y"
        self.log.write("human_approval", command=" ".join(cmd), approved=approved)
        if not approved:
            return "declined_by_human"
        try:
            subprocess.run(cmd, check=True, timeout=10)
            return "enforced"
        except Exception as e:  # noqa: BLE001
            self.log.write("enforce_error", error=str(e))
            return "enforce_failed"

    def escalate_to_human(self, reason):
        self.outcome = {**(self.outcome or {}), "action": "escalate_to_human", "rationale": reason}
        return {"escalated": True}

    def no_action(self, rationale):
        self.outcome = {**(self.outcome or {}), "action": "no_action", "rationale": rationale}
        return {"noted": True}

    def dispatch(self, name, args):
        fn = getattr(self, name, None)
        if name not in {t["name"] for t in TOOLS} or fn is None:
            return {"error": f"unknown tool {name}"}
        try:
            return fn(**args)
        except TypeError as e:
            return {"error": f"bad arguments: {e}"}

    # --- per-alert processing ---
    def handle_alert(self, alert, client=None):
        self.current = alert
        self.outcome = {}
        self.log.write("alert_received", alert=alert)
        if client is None:
            self._mock_decide(alert)
        else:
            self._llm_decide(alert, client)
        # Fail-safe: if no final action was chosen (e.g. a block was refused by
        # the guardrails), escalate to a human rather than silently dropping it.
        if self.outcome.get("action") in (None, "classified"):
            self.outcome = {**self.outcome, "action": "escalate_to_human",
                            "rationale": "No valid automated action (guardrail refusal or no decision); "
                                         "escalated by fail-safe. " + self.outcome.get("rationale", "")}
            self.log.write("failsafe_escalation", alert_id=alert.get("id"))
        src = alert.get("src_ip", "unknown")
        self.history[src].append(alert)
        self.responses[src].append({"alert_id": alert.get("id"), **{k: v for k, v in (self.outcome or {}).items()
                                                                     if k in ("action", "severity", "status")}})
        self.log.write("final_decision", alert_id=alert.get("id"), decision=self.outcome)
        return self.outcome

    def _llm_decide(self, alert, llm):
        try:
            if llm.kind == "anthropic":
                self._decide_anthropic(alert, llm)
            else:
                self._decide_openai(alert, llm)
        except Exception as e:  # noqa: BLE001 - API/network failure: fail-safe escalation handles it
            self.log.write("llm_error", alert_id=alert.get("id"), error=str(e))
            print(f"  [LLM error on {alert.get('id')}: {e}]", file=sys.stderr)

    def _run_tool(self, step, name, args):
        self.log.write("tool_call", step=step, tool=name, args=args)
        out = self.dispatch(name, args)
        self.log.write("tool_result", step=step, tool=name, result=out)
        return out

    def _decide_openai(self, alert, llm):
        tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                                    "parameters": t["input_schema"]}} for t in TOOLS]
        messages = [{"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": "New alert:\n" + json.dumps(alert, indent=2)}]
        for step in range(MAX_STEPS):
            resp = _http_chat(llm, {"model": llm.model, "messages": messages, "tools": tools,
                                    "tool_choice": "auto", "temperature": 0, "max_tokens": 1024})
            msg = resp["choices"][0]["message"]
            if msg.get("content"):
                self.log.write("llm_text", step=step, text=msg["content"])
            calls = msg.get("tool_calls") or []
            messages.append({"role": "assistant", "content": msg.get("content"),
                             **({"tool_calls": calls} if calls else {})})
            if not calls:
                return
            for c in calls:
                name = c["function"]["name"]
                try:
                    args = json.loads(c["function"].get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = None
                out = (self._run_tool(step, name, args) if isinstance(args, dict)
                       else {"error": "tool arguments were not valid JSON"})
                messages.append({"role": "tool", "tool_call_id": c["id"], "content": json.dumps(out)})
        self.log.write("max_steps_reached", alert_id=alert.get("id"))

    def _decide_anthropic(self, alert, client):
        messages = [{"role": "user", "content": "New alert:\n" + json.dumps(alert, indent=2)}]
        for step in range(MAX_STEPS):
            resp = client.sdk.messages.create(model=client.model, max_tokens=1024, system=SYSTEM_PROMPT,
                                              tools=TOOLS, messages=messages)
            text = " ".join(b.text for b in resp.content if b.type == "text")
            if text:
                self.log.write("llm_text", step=step, text=text)
            messages.append({"role": "assistant", "content": resp.content})
            if resp.stop_reason != "tool_use":
                return
            results = []
            for b in resp.content:
                if b.type == "tool_use":
                    self.log.write("tool_call", step=step, tool=b.name, args=b.input)
                    out = self.dispatch(b.name, b.input)
                    self.log.write("tool_result", step=step, tool=b.name, result=out)
                    results.append({"type": "tool_result", "tool_use_id": b.id,
                                    "content": json.dumps(out)})
            messages.append({"role": "user", "content": results})
        self.log.write("max_steps_reached", alert_id=alert.get("id"))

    def _mock_decide(self, alert):
        """Offline stand-in that still conditions on history, for testing the pipeline."""
        src = alert.get("src_ip", "")
        hist = self._call("get_alert_history", {"src_ip": src})
        prio = int(alert.get("priority", 3))
        repeat = hist["prior_alert_count"]
        sev = "high" if prio == 1 or repeat >= 3 else "medium" if prio == 2 or repeat >= 1 else "low"
        self._call("classify_severity", {"severity": sev, "rationale":
                   f"priority {prio}, {repeat} prior alerts from {src}"})
        exploit_like = any(k in alert.get("msg", "").lower() for k in ("exploit", "shellcode", "overflow"))
        if exploit_like:
            self._call("escalate_to_human", {"reason": "Possible exploitation attempt; needs human review"})
        elif sev in ("medium", "high"):
            self._call("propose_block", {"src_ip": src, "duration_seconds": 300,
                                         "rationale": f"{sev} severity recon from {src}"})
        else:
            self._call("no_action", {"rationale": "Isolated low-priority alert"})

    def _call(self, name, args):
        self.log.write("tool_call", tool=name, args=args)
        out = self.dispatch(name, args)
        self.log.write("tool_result", tool=name, result=out)
        return out


# ----------------------------------- main ------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True, help="JSONL file of alerts from the Monitoring Agent")
    ap.add_argument("--log", default="response_decisions.jsonl")
    ap.add_argument("--mock", action="store_true", help="offline rule-based mode, no LLM")
    ap.add_argument("--provider", help="groq|openai|openrouter|ollama|anthropic|custom (default: auto from env)")
    ap.add_argument("--model", help="model name (default: provider preset or LLM_MODEL)")
    ap.add_argument("--base-url", help="any OpenAI-compatible base URL, e.g. https://api.groq.com/openai/v1")
    ap.add_argument("--enforce", action="store_true", help="ask a human to approve real in-lab rules")
    ap.add_argument("--exec-prefix", default="", help='e.g. "mnexec -a <pid>" to run rules in a Mininet node')
    ap.add_argument("--auto-decline", action="store_true", help="for tests: decline all approvals")
    args = ap.parse_args()

    client = None
    if not args.mock:
        client = resolve_llm(args.provider, args.model, args.base_url)
        print(f"Using LLM: {client}")

    agent = ResponseAgent(DecisionLog(args.log), args.enforce, args.exec_prefix, args.auto_decline)
    with open(args.alerts) as f:
        for line in f:
            if not line.strip():
                continue
            out = agent.handle_alert(json.loads(line), client)
            print(f"{json.loads(line).get('id')}: {out.get('severity')} -> {out.get('action')}"
                  f"{' (' + out['status'] + ')' if 'status' in out else ''}")


if __name__ == "__main__":
    sys.exit(main())