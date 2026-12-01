#!/usr/bin/env python3
# orchestrator.py
# CYB334 final project - ties the three agents together in one run.
#
#   sudo python3 orchestrator.py
#
# What it does, in order:
#   1. builds the Mininet lab (switch s1 + target h2 + bystander h3 on 10.0.0.0/24)
#   2. gives the ROOT namespace an interface on the lab segment (atk0 = 10.0.0.1).
#      The attacker runs here: root already has the machine's real internet (so it
#      can reach the Groq API) AND its traffic crosses s1 (so Snort can see it).
#      This avoids Mininet's host-NAT, which is unreliable on Kali.
#   3. starts an HTTP target on h2:80 so there's an open port to find
#   4. starts the Monitoring Agent (Snort + Groq) in the root namespace
#   5. runs the Attack Agent on atk0, interactive - you approve the DoS
#   6. translates the incidents the Monitoring Agent wrote into the schema the
#      Response Agent expects, then runs the Response Agent over them
#   7. tears everything down on exit
#
# It auto-finds attack_agent.py / monitoring_agent.py / response_agent.py no
# matter how your folders are laid out.

import os
import sys
import json
import time
import signal
import threading
import subprocess
from pathlib import Path
from datetime import datetime

DEVNULL = subprocess.DEVNULL

# ---- config ----------------------------------------------------------------
SUBNET       = "10.0.0.0/24"
ATTACKER_IP  = "10.0.0.1"           # the root-namespace attacker interface
TARGET_IP    = "10.0.0.2"           # h2 - what the Snort rules watch
TARGET_PORT  = 80
ATK_IFACE    = "atk0"               # root veth into s1 (the attacker's interface)
ATK_PEER     = "atk0-s1"            # its peer, plugged into the switch
RESPONSE_MODEL = "openai/gpt-oss-120b"  # the Response Agent's own default
                                        # (llama-3.3-70b-versatile) is retired on
                                        # Groq, so pin the one the other agents use
MON_READY_MSG     = "Waiting for alerts"
MON_READY_TIMEOUT = 90
MON_DRAIN_SECS    = 8

HERE = Path(__file__).resolve().parent


# ---- small helpers ---------------------------------------------------------
def say(msg):
    print(f"\n=== {msg}", flush=True)


def need_root():
    if os.geteuid() != 0:
        sys.exit("Run me with sudo:  sudo python3 orchestrator.py")


def find_script(basename):
    target = basename.lower()
    skip = {".git", ".venv", "venv", "__pycache__", "node_modules"}
    for root, dirs, files in os.walk(HERE):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            if f.lower() == target:
                return Path(root) / f
    return None


def pick_python(script_dir):
    venv = script_dir / ".venv" / "bin" / "python"
    return str(venv) if venv.exists() else sys.executable


# import name -> pip package name (where they differ)
PIP_NAME = {"dotenv": "python-dotenv"}


def ensure_deps(python_exe, modules):
    # Make sure each module is importable by the exact interpreter that will run
    # the agent; pip-install any that are missing. This lets a fresh machine run
    # with no separate setup step, and fixes leftover venvs that lack the deps.
    missing = []
    for m in modules:
        r = subprocess.run([python_exe, "-c", f"import {m}"],
                           stdout=DEVNULL, stderr=DEVNULL)
        if r.returncode != 0:
            missing.append(m)
    if not missing:
        return
    pkgs = [PIP_NAME.get(m, m) for m in missing]
    say(f"installing missing Python packages ({', '.join(pkgs)})")
    base = [python_exe, "-m", "pip", "install"]
    # newer Python (PEP 668) needs --break-system-packages; older rejects the flag
    if subprocess.run(base + pkgs).returncode != 0:
        subprocess.run(base + ["--break-system-packages"] + pkgs)


def load_api_key():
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
# Monitoring writes {"incidents":[{"source_ip","attack_type","severity",...}]}.
# Response reads flat alerts {id,timestamp,sid,msg,src_ip,dst_ip,dst_port,proto,
# priority}. They were never aligned, so we bridge here.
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
                out.write(json.dumps({
                    "id": f"inc-{n}",
                    "timestamp": datetime.now().isoformat(timespec="seconds"),
                    "sid": None,
                    "msg": f"{inc.get('attack_type', 'Unknown')}: {inc.get('reasoning', '')}".strip(),
                    "src_ip": inc.get("source_ip"),
                    "dst_ip": inc.get("destination_ip"),
                    "dst_port": None,
                    "proto": inc.get("protocol"),
                    "priority": SEV_TO_PRIORITY.get(sev, 3),
                }) + "\n")
    return n


# ---- monitoring output reader ----------------------------------------------
class MonitorReader(threading.Thread):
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
        sys.exit("No GROQ_API_KEY found. Put it in a .env next to orchestrator.py.")

    shared_dir     = monitor.parent.parent / "shared"
    incidents_file = shared_dir / "incidents.jsonl"
    alerts_file    = shared_dir / "response_alerts.jsonl"
    mon_log        = monitor.parent / "logs" / "orchestrator_monitor.log"
    mon_log.parent.mkdir(parents=True, exist_ok=True)
    shared_dir.mkdir(parents=True, exist_ok=True)

    child_env = dict(os.environ, GROQ_API_KEY=api_key)

    print(f"attack   : {attack}")
    print(f"monitor  : {monitor}")
    print(f"response : {respond}")
    print(f"shared   : {shared_dir}")

    # self-heal: install any Python packages the agents need but don't have yet,
    # into the exact interpreter each one will run with.
    ensure_deps(pick_python(monitor.parent), ["groq", "dotenv"])
    ensure_deps(pick_python(attack.parent), ["requests", "scapy"])

    from mininet.net import Mininet
    from mininet.node import OVSSwitch
    from mininet.log import setLogLevel
    setLogLevel("warning")

    net = None
    mon_proc = None

    def del_atk_iface():
        subprocess.run(["ip", "link", "del", ATK_IFACE], stderr=DEVNULL, stdout=DEVNULL)

    def cleanup(*_):
        say("tearing down")
        try:
            if mon_proc and mon_proc.poll() is None:
                mon_proc.terminate()
                try:
                    mon_proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    mon_proc.kill()
        except Exception as e:
            print(f"  (monitor stop: {e})")
        del_atk_iface()                                  # removes atk0 + its peer
        try:
            if net:
                net.stop()
        except Exception as e:
            print(f"  (net stop: {e})")
        subprocess.run(["ip", "link", "del", "snort-tap"], stderr=DEVNULL, stdout=DEVNULL)
        print("done.")

    signal.signal(signal.SIGINT,  lambda *_: (cleanup(), sys.exit(0)))
    signal.signal(signal.SIGTERM, lambda *_: (cleanup(), sys.exit(0)))

    try:
        # ---- 1. build the lab -------------------------------------------------
        say("building Mininet lab (s1, h2 target, h3 bystander)")
        net = Mininet(controller=None, switch=OVSSwitch,
                      autoSetMacs=True, waitConnected=False)
        s1 = net.addSwitch("s1", failMode="standalone")
        h2 = net.addHost("h2", ip="10.0.0.2/24")
        h3 = net.addHost("h3", ip="10.0.0.3/24")
        net.addLink(h2, s1)
        net.addLink(h3, s1)
        net.start()

        # ---- 2. root-namespace attacker interface on the lab segment ----------
        # root keeps the machine's real internet (default route via the real NIC)
        # and also gets 10.0.0.1 on s1 via this veth, so the attack agent can do
        # both: reach Groq, and send lab traffic Snort can mirror.
        say(f"attaching attacker interface {ATK_IFACE} ({ATTACKER_IP}) to s1")
        del_atk_iface()                                  # clear any leftover
        subprocess.run(["ip", "link", "add", ATK_IFACE, "type", "veth",
                        "peer", "name", ATK_PEER], check=True)
        subprocess.run(["ovs-vsctl", "--may-exist", "add-port", "s1", ATK_PEER], check=True)
        subprocess.run(["ip", "addr", "add", f"{ATTACKER_IP}/24", "dev", ATK_IFACE], check=True)
        subprocess.run(["ip", "link", "set", ATK_IFACE, "up"], check=True)
        subprocess.run(["ip", "link", "set", ATK_PEER, "up"], check=True)

        # sanity check: attacker can reach the target, and root can resolve Groq
        say("checking lab connectivity + internet")
        p = subprocess.run(["ping", "-c1", "-W2", "-I", ATK_IFACE, TARGET_IP],
                           capture_output=True, text=True)
        print("    attacker -> h2        :", "OK" if "1 received" in p.stdout else "FAILED")
        d = subprocess.run(["getent", "hosts", "api.groq.com"],
                           capture_output=True, text=True)
        print("    resolve api.groq.com  :", d.stdout.strip() or "FAILED (check VM internet)")

        # ---- 3. target service on h2 -----------------------------------------
        say(f"starting HTTP target on h2:{TARGET_PORT}")
        h2.cmd(f"python3 -m http.server {TARGET_PORT} >/tmp/h2_http.log 2>&1 &")
        time.sleep(1)

        # ---- 4. monitoring agent (root namespace) ----------------------------
        say("starting Monitoring Agent (Snort + Groq)")
        incidents_file.write_text("")
        mon_py = pick_python(monitor.parent)
        mon_proc = subprocess.Popen(
            [mon_py, str(monitor)],
            cwd=str(monitor.parent), env=child_env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        reader = MonitorReader(mon_proc, mon_log)
        reader.start()
        print(f"    live monitor log: {mon_log}")
        print(f"    (tail -f that file in another terminal to watch detections)")
        if not reader.ready.wait(MON_READY_TIMEOUT):
            if mon_proc.poll() is not None:
                print("\n!! Monitoring Agent exited before ready - check the log above path.")
                print("   Continuing with the attack; the Response step will be skipped.")
            else:
                print("\n!! Monitoring didn't report ready in time; continuing anyway.")
        else:
            print("    monitoring is up.")

        # ---- 5. attack agent (root namespace, interface atk0) ----------------
        say("running Attack Agent - approve the DoS at the y/N prompt")
        print("-" * 64, flush=True)
        atk_py = pick_python(attack.parent)
        goal = (f"Recon the {SUBNET} lab, then launch a DoS on host {TARGET_IP} "
                f"(it runs a service on port {TARGET_PORT}) by calling the attack "
                f"tool. Stay inside {SUBNET}.")
        subprocess.run(
            [atk_py, str(attack), "--subnet", SUBNET, "--iface", ATK_IFACE, "--goal", goal],
            cwd=str(attack.parent), env=child_env,
        )
        print("-" * 64, flush=True)

        # ---- 6. response agent -----------------------------------------------
        say(f"letting the Monitoring Agent drain ({MON_DRAIN_SECS}s)")
        time.sleep(MON_DRAIN_SECS)
        n = translate_incidents(incidents_file, alerts_file)
        if n == 0:
            print("No incidents were written by the Monitoring Agent, so there's "
                  "nothing for the Response Agent to process.")
            print("(If the attack ran, check the rules - see the README known issues.)")
        else:
            say(f"running Response Agent over {n} incident(s) (simulation mode)")
            res_py = pick_python(respond.parent)
            subprocess.run([res_py, str(respond), "--alerts", str(alerts_file),
                            "--model", RESPONSE_MODEL],
                           cwd=str(respond.parent), env=child_env)

        say("scenario complete")

    finally:
        cleanup()


if __name__ == "__main__":
    main()
