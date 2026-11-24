# Attack Agent — CYB334 Final Project (Track A)

LLM-driven attack agent for our isolated Mininet lab. It discovers the hosts in
the topology, port-scans them, and then decides what to attack based on the scan
results (not a fixed script — the LLM picks the target). The two DoS attacks — a
TCP **SYN flood** and an **IP/ICMP flood** — only fire after a human approves
them at a y/N prompt, and every decision and tool call is written to
`attack_agent.log`.

## Requirements
- Ubuntu (tested on 24.04, Python 3.12) with Mininet installed
- Root (scapy needs raw sockets)
- A Groq API key

## Install
```bash
sudo apt install mininet            # if you don't already have it
sudo pip install --break-system-packages -r requirements.txt
```
`--break-system-packages` is needed on newer Ubuntu (PEP 668). If pip complains
it can't uninstall a Debian package, add `--ignore-installed`:
```bash
sudo pip install --break-system-packages --ignore-installed -r requirements.txt
```

### API key
Copy `.env.example` to `.env` (same folder as `attack_agent.py`) and put your key in it:
```
GROQ_API_KEY=gsk_your_key_here
```
The script reads `.env` on startup, so you don't need to `export` anything. **Add
`.env` to `.gitignore` and never commit it — commit `.env.example` instead.**

## Lab setup (two terminals)

### Terminal 1 — start the Mininet lab
```bash
sudo -E mn --topo single,3 --nat
```
This builds 3 hosts (`h1`/`h2`/`h3` at `10.0.0.1`/`.2`/`.3`) on one switch, plus
a NAT gateway (`nat0`) so the hosts/root can reach the internet for the Groq API.

**Fix DNS (one time).** Mininet's NAT warns that the loopback resolver in
`/etc/resolv.conf` breaks DNS. Point it at a real resolver instead, or the agent
can't reach `api.groq.com`:
```bash
sudo rm -f /etc/resolv.conf
echo "nameserver 8.8.8.8" | sudo tee /etc/resolv.conf
```
(Undo later with `sudo systemctl restart systemd-resolved`.)

**Start a target service** so the scan has an open port to find. At the
`mininet>` prompt:
```
h2 python3 -m http.server 80 &
```

### Terminal 2 — run the attacker (from the root namespace)
```bash
sudo python3 attack_agent.py --subnet 10.0.0.0/24 --iface nat0-eth0
```
The key is read from `.env`, so no `export` / `-E` needed. `--iface nat0-eth0`
forces scapy onto the Mininet-facing interface (find the exact name with
`ip -br a` — it's the one holding a `10.0.0.x` address).

> Alternatively, run it *inside* a host from the `mininet>` prompt:
> `h1 python3 /full/path/attack_agent.py --subnet 10.0.0.0/24`
> (drop `--iface`; the DNS fix above is still required).

## Verifying the attack landed
In Terminal 1, during the SYN flood, watch the target's half-open connections:
```
h2 sh -c 'ss -tan state syn-recv | wc -l'
```
~0 before the attack, spiking into the hundreds during it = DoS working. Or watch
the packets directly:
```
h2 tcpdump -i h2-eth0 -nn tcp
```

## Options
| flag | what it does |
|------|--------------|
| `--subnet`       | lab subnet CIDR (default `10.0.0.0/24`) |
| `--iface`        | interface to send on (use `nat0-eth0` when running from root) |
| `--model`        | Groq model (default `openai/gpt-oss-120b`) |
| `--goal`         | one-line objective handed to the agent |
| `--auto-approve` | skip the y/N prompt on floods — **don't use in the graded demo** |

## How it works
1. `discover_hosts` — ARP sweep of the subnet → live hosts
2. `scan_ports` — SYN scan each host → open ports
3. the agent reasons over the open ports and calls `syn_flood` or `ip_flood`
4. you approve (`y`) or deny → attack runs (spoofed in-lab source IPs) and is logged

## Scope / safety
Every tool checks the target is inside `--subnet` and refuses anything outside it.
Flood tools refuse to run without approval. All traffic stays in the Mininet lab —
nothing touches real or campus networks.
