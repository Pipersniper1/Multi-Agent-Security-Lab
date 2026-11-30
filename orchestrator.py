#!/usr/bin/env python3
# orchestrator.py
# CYB334 final project - ties the three agents together in one run.
#
#   sudo python3 orchestrator.py
#
# What it does, in order:
#   1. builds the Mininet lab (s1 + h1/h2/h3 on 10.0.0.0/24 + NAT for internet)
#   2. starts an HTTP target on h2:80 so there's an open port to find
#   3. starts the Monitoring Agent (Snort + Groq) in the root namespace
#   4. runs the Attack Agent *inside h1*, interactive - you approve the DoS
#   5. translates the incidents the Monitoring Agent wrote into the schema the
#      Response Agent expects, then runs the Response Agent over them
#   6. tears everything down (switch, NAT, veths, target, DNS) on exit
#
# It auto-finds attack_agent.py / monitoring_agent.py / response_agent.py no
# matter how your folders are laid out, so you can drop this file at the root
# of the project and just run it.

import os
import re
import sys
import json
import time
import signal
import shutil
import threading
import subprocess
from pathlib import Path
from datetime import datetime

# ---- config ----------------------------------------------------------------
SUBNET        = "10.0.0.0/24"
TARGET_IP     = "10.0.0.2"          # h2 - the rules in local.rules only watch ->10.0.0.2
TARGET_PORT   = 80
DNS_SERVER    = "8.8.8.8"           # hosts need a real resolver to reach api.groq.com
MON_READY_MSG = "Waiting for alerts"
MON_READY_TIMEOUT = 90              # seconds to wait for Snort/monitoring to come up
MON_DRAIN_SECS    = 8               # let monitoring flush its last batch after the attack

HERE = Path(__file__).resolve().parent


# ---- small helpers ---------------------------------------------------------
def say(msg):
    print(f"\n=== {msg}", flush=True)


def need_root():
    if os.geteuid() != 0:
        sys.exit("Run me with sudo:  sudo python3 orchestrator.py")


def find_script(basename):
    # case-insensitive search for an agent script under HERE, skipping junk dirs
    target = basename.lower()
    skip = {".git", ".venv", "venv", "__pycache__", "node_modules"}
    for root, dirs, files in os.walk(HERE):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            if f.lower() == target:
                return Path(root) / f
    return None


def pick_python(script_dir):
    # prefer an agent's own venv if it set one up, else whatever ran this script
    venv = script_dir / ".venv" / "bin" / "python"
    return str(venv) if venv.exists() else sys.executable


def load_api_key():
    # look for GROQ_API_KEY already in the env, else a .env at the project root
    if os.environ.get("GROQ_API_KEY"):
        return os.environ["GROQ_API_KEY"]
    env_file = HERE / ".env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            line = line.strip()
            if line.startswith("GROQ_API_KEY") and "=" in line:
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return None


# ---- incident -> alert translation -----------------------------------------
# The Monitoring Agent writes lines like:
#   {"incidents":[{"attack_detected":true,"attack_type":...,"source_ip":...,
#                  "destination_ip":...,"protocol":...,"severity":...,
#                  "alert_count":N,"reasoning":...}]}
# The Response Agent reads ONE flat alert per line:
#   {id,timestamp,sid,msg,src_ip,dst_ip,dst_port,proto,priority}
# so we have to convert. (See the review notes - the two agents never agreed a
# shared schema; this is the bridge.)
SEV_TO_PRIORITY = {"critical": 1, "high": 1, "medium": 2, "low": 3, "none": 4}


def translate_incidents(incidents_file, alerts_file):
    n = 0
    with open(alerts_file, "w") as out:
        if not incidents_file.exists():
            return 0
        for line in incidents_file.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            for inc in obj.get("incidents", []):
                if not inc.get("attack_detected"):
                    continue
                n += 1
                sev = str(inc.get("severity", "medium")).lower()
                alert = {
                    "id": f"inc-{n}",
                    "timestamp": datetime.now().isoformat(timespec="seconds"),
                    "sid": None,
                    "msg": f"{inc.get('attack_type', 'Unknown')}: {inc.get('reasoning', '')}".strip(),
                    "src_ip": inc.get("source_ip"),
                    "dst_ip": inc.get("destination_ip"),
                    "dst_port": None,
                    "proto": inc.get("protocol"),
                    "priority": SEV_TO_PRIORITY.get(sev, 3),
                }
                out.write(json.dumps(alert) + "\n")
    return n


# ---- monitoring output reader ----------------------------------------------
class MonitorReader(threading.Thread):
    # reads the monitoring agent's stdout in the background, mirrors it to a log
    # file, and flips an event once it prints its "ready" line
    def __init__(self, proc, logpath):
        super().__init__(daemon=True)
        self.proc = proc
        self.logpath = logpath
        self.ready = threading.Event()

    def run(self):
        with open(self.logpath, "w") as log:
            for raw in self.proc.stdout:
                log.write(raw)
                log.flush()
                if MON_READY_MSG in raw:
                    self.ready.set()


# ---- main -------------------------------------------------------------------
def main():
    need_root()

    # locate everything
    attack  = find_script("attack_agent.py")
    monitor = find_script("monitoring_agent.py")
    respond = find_script("response_agent.py")      # matches Response_Agent.py too
    missing = [n for n, p in
               [("attack_agent.py", attack), ("monitoring_agent.py", monitor),
                ("response_agent.py", respond)] if p is None]
    if missing:
        sys.exit("Could not find: " + ", ".join(missing) +
                 f"\nPut orchestrator.py somewhere above those files (searched under {HERE}).")

    api_key = load_api_key()
    if not api_key:
        sys.exit("No GROQ_API_KEY found. Export it, or put it in a .env next to orchestrator.py.")

    # the monitoring agent hard-codes shared/ as <its parent>/shared
    shared_dir    = monitor.parent.parent / "shared"
    incidents_file = shared_dir / "incidents.jsonl"
    alerts_file    = shared_dir / "response_alerts.jsonl"
    mon_log        = monitor.parent / "logs" / "orchestrator_monitor.log"
    mon_log.parent.mkdir(parents=True, exist_ok=True)
    shared_dir.mkdir(parents=True, exist_ok=True)

    # child env: make sure every agent sees the key regardless of its own .env
    child_env = dict(os.environ, GROQ_API_KEY=api_key)

    print(f"attack   : {attack}")
    print(f"monitor  : {monitor}")
    print(f"response : {respond}")
    print(f"shared   : {shared_dir}")

    # mininet imports are deferred so the 'not found' errors above are friendlier
    from mininet.net import Mininet
    from mininet.node import OVSSwitch
    from mininet.log import setLogLevel
    setLogLevel("warning")

    net = None
    mon_proc = None
    resolv_backup = None

    def cleanup(*_):
        say("tearing down")
        try:
            if mon_proc and mon_proc.poll() is None:
                mon_proc.terminate()                 # monitoring stops Snort on SIGTERM
                try:
                    mon_proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    mon_proc.kill()
        except Exception as e:
            print(f"  (monitor stop: {e})")
        try:
            if net:
                net.stop()
        except Exception as e:
            print(f"  (net stop: {e})")
        # the snort veth lives in the root namespace and outlives net.stop()
        subprocess.run(["ip", "link", "del", "snort-tap"],
                       stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        if resolv_backup is not None:
            kind, val = resolv_backup
            try:
                rp = Path("/etc/resolv.conf")
                if kind == "symlink":
                    if rp.is_symlink() or rp.exists():
                        rp.unlink()
                    os.symlink(val, rp)
                elif kind == "file":
                    rp.write_text(val)
            except Exception:
                pass
        print("done.")

    signal.signal(signal.SIGINT, lambda *_: (cleanup(), sys.exit(0)))
    signal.signal(signal.SIGTERM, lambda *_: (cleanup(), sys.exit(0)))

    try:
        # ---- 1. build the lab -------------------------------------------------
        say("building Mininet lab (s1, h1/h2/h3, NAT)")
        net = Mininet(controller=None, switch=OVSSwitch,
                      autoSetMacs=True, waitConnected=False)
        s1 = net.addSwitch("s1", failMode="standalone")   # L2 learning, no controller
        hosts = []
        for i in (1, 2, 3):
            hosts.append(net.addHost(f"h{i}", ip=f"10.0.0.{i}/24"))
        for h in hosts:
            net.addLink(h, s1)
        nat = net.addNAT(name="nat0")                     # add the NAT node + link
        net.start()
        nat.configDefault()                               # masquerade + host default
                                                          # routes, AFTER interfaces are up
        h1, h2, h3 = hosts

        # DNS fix: hosts share root's /etc/resolv.conf. On Kali it's usually a symlink
        # to a systemd/NetworkManager stub (127.0.0.53) that a host can't use, so
        # replace it with a real resolver and remember how to put it back.
        resolv = Path("/etc/resolv.conf")
        if resolv.is_symlink():
            resolv_backup = ("symlink", os.readlink(resolv))
            resolv.unlink()
        elif resolv.exists():
            resolv_backup = ("file", resolv.read_text())
        else:
            resolv_backup = ("none", None)
        resolv.write_text(f"nameserver {DNS_SERVER}\n")

        # sanity check: can h1 actually reach the internet / resolve names? The LLM
        # agents are useless without it, so surface a clear result before the attack.
        say("checking h1 can reach the internet")
        ping = h1.cmd("ping -c1 -W2 8.8.8.8")
        if "1 received" in ping or "1 packets received" in ping:
            print("    h1 -> 8.8.8.8  OK")
        else:
            print("    !! h1 could NOT reach 8.8.8.8 - the attack agent won't reach Groq.")
            print("       Confirm the Kali VM itself has internet, then rerun.")
        dns = h1.cmd("getent hosts api.groq.com")
        print(f"    h1 resolve api.groq.com -> {dns.strip() or 'FAILED'}")

        # ---- 2. target service on h2 -----------------------------------------
        say(f"starting HTTP target on h2:{TARGET_PORT}")
        h2.cmd(f"python3 -m http.server {TARGET_PORT} >/tmp/h2_http.log 2>&1 &")
        time.sleep(1)

        # ---- 3. monitoring agent (root namespace) ----------------------------
        say("starting Monitoring Agent (Snort + Groq)")
        incidents_file.write_text("")   # clean slate so we only read this run
        mon_py = pick_python(monitor.parent)
        mon_proc = subprocess.Popen(
            [mon_py, str(monitor)],
            cwd=str(monitor.parent), env=child_env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        reader = MonitorReader(mon_proc, mon_log)
        reader.start()
        print(f"    live monitor log: {mon_log}")
        print(f"    (open another terminal and `tail -f {mon_log}` to watch detections)")

        if not reader.ready.wait(MON_READY_TIMEOUT):
            if mon_proc.poll() is not None:
                print("\n!! Monitoring Agent exited before it was ready (Snort/OVS not set up?).")
                print(f"   Check {mon_log}. Continuing with attack only; Response step will be skipped.")
            else:
                print("\n!! Monitoring Agent didn't report ready in time; continuing anyway.")
        else:
            print("    monitoring is up.")

        # ---- 4. attack agent (inside h1, interactive) ------------------------
        say("running Attack Agent inside h1 - approve the DoS at the y/N prompt")
        print("-" * 64, flush=True)
        atk_py = pick_python(attack.parent)
        goal = (f"Recon the {SUBNET} lab, then launch a DoS on host {TARGET_IP} "
                f"(it is running a service on port {TARGET_PORT}) by calling the "
                f"attack tool. Stay inside {SUBNET}.")
        atk = h1.popen(
            [atk_py, str(attack), "--subnet", SUBNET, "--goal", goal],
            env=child_env,
            stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stdout,
        )
        atk.wait()
        print("-" * 64, flush=True)

        # ---- 5. response agent -----------------------------------------------
        say(f"letting the Monitoring Agent drain ({MON_DRAIN_SECS}s)")
        time.sleep(MON_DRAIN_SECS)

        n = translate_incidents(incidents_file, alerts_file)
        if n == 0:
            print("No incidents were written by the Monitoring Agent, so there's "
                  "nothing for the Response Agent to process.")
            print("(If the attack ran, this usually means Snort didn't alert - see review notes "
                  "about the rules vs. spoofed source IPs.)")
        else:
            say(f"running Response Agent over {n} incident(s) (simulation mode)")
            res_py = pick_python(respond.parent)
            subprocess.run([res_py, str(respond), "--alerts", str(alerts_file)],
                           cwd=str(respond.parent), env=child_env)

        say("scenario complete")

    finally:
        cleanup()


if __name__ == "__main__":
    main()
