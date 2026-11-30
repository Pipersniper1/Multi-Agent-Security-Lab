# CYB334 Final Project — Multi-Agent Lab (Master README)

An isolated Mininet security lab with three LLM-driven agents plus an
orchestrator that wires them together and runs the whole scenario with one
command.

- **Attack Agent** — recons the lab, then (with human approval) launches a
  SYN flood or ICMP/IP flood. Everything is scoped to the lab subnet.
- **Monitoring Agent** — mirrors switch traffic to Snort 3, batches the alerts,
  and uses Groq to classify them into incidents.
- **Response Agent** — reads incidents and decides (via LLM tool-calling) to
  ignore, propose a block, or escalate to a human. Blocks are simulated unless
  you pass `--enforce`.
- **orchestrator.py** — builds the Mininet lab, starts the target + all three
  agents in the right order, bridges the data between them, and tears it all
  down on exit.

Everything stays inside `10.0.0.0/24`. Nothing touches real or campus networks.

---

## 1. One Groq API key for everything

You only need **one** key. Put it in a single `.env` file at the project root:

```bash
echo 'GROQ_API_KEY=gsk_your_key_here' > .env
```

The orchestrator reads that key and passes it into all three agents, so you do
**not** need a separate `.env` in each agent folder. (Get a key at
https://console.groq.com/keys.)

> Heads up: on Groq's free tier, three agents sharing one key can occasionally
> hit a rate limit (HTTP 429). The Response Agent retries automatically; a short
> demo run is normally fine.

---

## 2. Setup on Kali (step by step)

```bash
# a) get the code onto Kali and unzip it
cd ~/Downloads
unzip CYB334-project.zip          # whatever the GitHub zip is called
cd CYB334-project-main            # the unzipped repo root

# b) put orchestrator.py at the repo root (alongside the agent folders)
cp ~/Downloads/orchestrator.py .

# c) install all dependencies (one command)
cp ~/Downloads/setup.sh .
chmod +x setup.sh
sudo ./setup.sh

# d) add your Groq key
echo 'GROQ_API_KEY=gsk_your_key_here' > .env

# e) run everything
sudo python3 orchestrator.py
```

`setup.sh` installs Mininet, Open vSwitch, tcpdump, and the Python libraries
(`requests`, `scapy`, `groq`, `python-dotenv`) system-wide, and tries to install
Snort 3.

### Snort 3 — the one thing that may need extra work

The Monitoring Agent needs **Snort 3** (not Snort 2.9). Snort's availability on
Kali varies by build:

- If `setup.sh` prints a Snort **3.x** version — you're set.
- If it prints a **2.x** version or says Snort wasn't found, you'll need to
  install Snort 3 (apt `snort3` on newer Kali, or build from source). Until then,
  run the orchestrator anyway — it will run the attack and skip the response step.

**Config path gotcha:** `monitoring_agent.py` expects the Snort config at
`/usr/local/etc/snort/snort.lua` (the default for a *source* build). If you
installed Snort 3 from apt, the config is usually at `/etc/snort/snort.lua`
instead. `setup.sh` prints where `snort.lua` actually is — if it differs, edit
this line near the top of `monitoring_agent.py`:

```python
SNORT_CONFIG = "/usr/local/etc/snort/snort.lua"   # <- change to your real path
```

---

## 3. What happens when you run it

The orchestrator runs these phases and prints each one:

1. **Builds the lab** — switch `s1`, hosts `h1`/`h2`/`h3` (`10.0.0.1/.2/.3`),
   plus a NAT so the agents can reach the Groq API. It also sets DNS to `8.8.8.8`
   and restores your original DNS on exit.
2. **Starts an HTTP target** on `h2:80` so the scan has an open port to find.
3. **Starts the Monitoring Agent** in the background. Its live output goes to
   `monitoring_agent/logs/orchestrator_monitor.log` — open a second terminal and
   `tail -f` that file to watch detections in real time.
4. **Runs the Attack Agent inside h1, in the foreground.** You'll see recon, then
   a **`Approve ... ? [y/N]`** prompt for the DoS — type `y` to launch it.
5. **Runs the Response Agent** over whatever incidents the Monitoring Agent
   produced (simulation mode, no prompts).
6. **Tears everything down** — target, switch, NAT, Snort veth, DNS.

Press `Ctrl+C` at any time; it cleans up before exiting.

### Running without monitoring

If Snort 3 isn't set up yet, just run `sudo python3 orchestrator.py` anyway. The
attack runs and gets logged; the response step is skipped because there are no
incidents. You can still demo recon + the approved DoS + the attack log.

---

## 4. Expected project layout

Put `orchestrator.py` and `setup.sh` at the repo root. The orchestrator
**auto-finds** the three agent scripts wherever they are, so exact folder names
don't matter — but the Monitoring Agent writes the shared incident file to
`<monitoring-agent-parent>/shared/`, so keep the monitoring agent one level deep:

```
CYB334-project/
├── orchestrator.py
├── setup.sh
├── .env                         <- your one Groq key
├── shared/                      <- created automatically (incidents live here)
├── attack_agent/
│   └── attack_agent.py
├── monitoring_agent/
│   ├── monitoring_agent.py
│   ├── rules/local.rules
│   └── logs/
└── response_agent/
    └── response_agent.py        (Response_Agent.py also works)
```

---

## 5. Troubleshooting

| Symptom | Fix |
|---|---|
| `Run me with sudo` | Everything needs root: `sudo python3 orchestrator.py`. |
| Mininet errors about an existing network / "RTNETLINK file exists" | A previous run didn't clean up. Run `sudo mn -c`, then retry. |
| Agents can't reach `api.groq.com` | Check `GROQ_API_KEY` in `.env`; confirm the VM has internet; the orchestrator sets DNS to 8.8.8.8 itself. |
| Monitoring exits immediately | Snort 3 not installed or wrong `SNORT_CONFIG` path — see §2. Check `monitoring_agent/logs/orchestrator_monitor.log`. |
| No incidents / Response step skipped | Usually Snort didn't alert — see Known Issues below. |
| `Could not find ... agent.py` | Put `orchestrator.py` at or above the agent folders. |

---

## 6. Known issues / things to verify (found during review)

These are integration gaps between the agents as currently written. The
orchestrator works around #1; the rest affect whether detection actually fires.

1. **Incident vs. alert schema mismatch.** The Monitoring Agent writes
   `{"incidents":[{"source_ip",...}]}`; the Response Agent expects flat alerts
   with `src_ip`, `msg`, `priority`, etc. The orchestrator translates between
   them before running the Response Agent. Consider agreeing one schema at the
   source so the agents interoperate directly.
2. **Response Agent is batch, not streaming** — it reads its alerts file once and
   exits at EOF. That's why the orchestrator runs it *after* the attack over a
   snapshot, not live.
3. **Snort rules vs. spoofed sources.** `local.rules` only matches
   `10.0.0.1 -> 10.0.0.2`, but the floods spoof random `10.0.0.x` sources, so
   those packets won't match and mostly won't alert. The **port scan** (real
   source) *will* alert. To detect the floods, broaden the rules to
   `any -> 10.0.0.2`, or have the attack not spoof.
4. **Rules are target-specific.** Detection only works when the target is
   `10.0.0.2` (h2). The orchestrator steers the attack goal toward h2, but the
   LLM ultimately picks the target.

---

## 7. Combined requirements

Installed by `setup.sh`:

- System: `mininet`, `openvswitch-switch`, `tcpdump`, `python3-pip`, Snort 3
- Python: `requests`, `scapy`, `groq`, `python-dotenv`
  (the Response Agent is standard-library only)
