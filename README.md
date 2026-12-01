# CYB334 Final Project — Multi-Agent Security Lab

An isolated Mininet lab with three LLM-driven agents that work together:

- **Attack Agent** — scans the lab, then (only after a human approves) launches a SYN flood.
- **Monitoring Agent** — uses Snort 3 + Groq to detect and classify the traffic.
- **Response Agent** — reads the detections and decides to block, escalate, or ignore.

A single script, **`orchestrator.py`**, builds the network and runs all three in order.
Everything stays inside the `10.0.0.0/24` lab subnet — it never touches a real network.

---

## What you need

- A **Debian-based Linux**: Ubuntu (22.04 or 24.04) or Kali. (Runs as **root** / with `sudo`.)
- An **internet connection** (the agents call the Groq API).
- A **free Groq API key** — get one at https://console.groq.com/keys

That's it. The setup script installs everything else.

---

## How to run it (4 steps)

Open a terminal and run these in order.

**1. Unzip the project and go into the folder**
```bash
cd ~/Downloads
unzip CYB-334-main.zip        # use the actual name of the downloaded zip
cd CYB-334-main               # the folder that contains orchestrator.py
```

**2. Install everything (one command)**
```bash
sudo ./setup.sh
```
Wait for it to finish. It prints a **CHECK** section — make sure `mininet`, `open vswitch`,
`python deps`, and `snort` all say **OK**. (If `snort` isn't OK, see "If Snort isn't ready" below —
the lab still runs, it just skips the detection step.)

> If `./setup.sh` says "Permission denied", run `chmod +x setup.sh` once, then try again.

**3. Add your Groq API key**
```bash
echo 'GROQ_API_KEY=gsk_your_key_here' > .env
```
Replace `gsk_your_key_here` with your real key. That one line is the entire `.env` file.

**4. Run the whole lab**
```bash
sudo python3 orchestrator.py
```

---

## If you see `No module named 'dotenv'` (or `groq`)

That means the Monitoring Agent's Python packages aren't installed where it runs.
Install them into a virtual environment **inside the monitoring agent folder** — the
orchestrator automatically uses that `.venv`, so you don't have to activate anything:

```bash
cd monitoring_agent
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cd ..
```

Then rerun the lab:
```bash
sudo python3 orchestrator.py
```

> If `python3 -m venv .venv` fails, install venv support first:
> `sudo apt install -y python3-venv`, then run the steps above again.

---

## What you'll see

The script prints each stage as it goes:

1. Builds the Mininet network and checks connectivity (you'll see `attacker -> h2 : OK`).
2. Starts the Monitoring Agent (`monitoring is up.`).
3. Runs the Attack Agent. **It will pause and ask you to approve the attack:**
   ```
   Approve syn_flood 10.0.0.2 ... ? [y/N]
   ```
   **Type `y` and press Enter** to launch it.
4. Runs the Response Agent over what was detected.
5. Tears everything down and prints `done.`

To watch detections live, open a **second terminal** and run the `tail -f` command the
orchestrator prints near the top.

---

## If something goes wrong

| Problem | Fix |
|---|---|
| "Please run this with sudo" | Everything needs root. Use `sudo ./setup.sh` and `sudo python3 orchestrator.py`. |
| A run crashed and the next one errors about the network | Clean up Mininet: `sudo mn -c`, then run again. |
| `attacker -> h2 : FAILED` or can't reach the API | Make sure the machine itself has internet; check the key in `.env`. |
| It asks `[y/N]` and nothing happens | Type `y` then Enter in that same terminal to approve the attack. |
| "Could not find attack_agent.py …" | Make sure you're running from the folder that contains `orchestrator.py`. |

---

## About Snort 3 (matters on Ubuntu)

The Monitoring Agent needs **Snort 3**. `setup.sh` handles this for you:

- **On Kali**, it installs Snort 3 from apt in seconds.
- **On Ubuntu**, apt only has the old Snort 2.9, so `setup.sh` automatically **builds Snort 3
  from source** (installs to `/usr/local`). That build takes roughly **10 minutes** and needs
  an internet connection. It logs to `/tmp/cyb334_snort.log` if you want to watch it.

No config editing is ever needed afterward — the Monitoring Agent finds `snort.lua` on its own.

Flags if you want them:
- `sudo ./setup.sh --skip-snort-build` — skip the source build (the lab still runs the attack,
  it just skips detection/response).
- `sudo ./setup.sh --build-snort` — force the source build even if apt already installed something.

If the CHECK section shows `snort : OK`, you're set.

---

## Notes

- **One API key** covers all three agents — just the single `.env` file at the project root.
- **Human-in-the-loop:** the attack only fires when you type `y`. Nothing runs automatically against anything.
- **Fully contained:** all traffic stays in the `10.0.0.0/24` Mininet lab.
