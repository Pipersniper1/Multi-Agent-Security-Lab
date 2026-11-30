#!/usr/bin/env bash
# setup.sh - one-shot dependency install for the CYB334 project on Kali / Debian.
#
#   sudo ./setup.sh
#
# Installs everything the three agents + orchestrator need, system-wide, so you
# don't have to make a venv for each agent. Snort 3 is attempted via apt; if it
# isn't available on your Kali build you'll need to install it separately (the
# script tells you, and the orchestrator still runs the attack without it).

set -e
export DEBIAN_FRONTEND=noninteractive

if [ "$EUID" -ne 0 ]; then
    echo "Run me with sudo:  sudo ./setup.sh"
    exit 1
fi

echo "[*] apt update"
apt-get update

echo "[*] installing system packages (mininet, open vswitch, python, tcpdump, git)"
apt-get install -y mininet openvswitch-switch python3-pip python3-venv git tcpdump

echo "[*] starting Open vSwitch"
systemctl enable --now openvswitch-switch 2>/dev/null || service openvswitch-switch start || true

echo "[*] installing Python deps for all three agents (system-wide)"
# --break-system-packages is required on newer Kali/Debian (PEP 668)
pip3 install --break-system-packages requests scapy groq python-dotenv

echo "[*] trying to install Snort 3 from apt (not on every Kali build)"
if apt-get install -y snort3 2>/dev/null; then
    echo "    snort3 installed from apt"
elif apt-get install -y snort 2>/dev/null; then
    echo "    'snort' installed from apt - CHECK THE VERSION BELOW, this must be 3.x"
else
    echo "    !! Snort not available via apt. The Monitoring Agent needs Snort 3."
    echo "       You can build it from source, or run the orchestrator without"
    echo "       monitoring (it will run the attack and skip the response step)."
fi

echo
echo "================ check ================"
if command -v snort >/dev/null; then snort -V 2>/dev/null | grep -i version || snort -V 2>/dev/null | head -n1; else echo "snort:   NOT found"; fi
command -v mn >/dev/null && echo "mininet: present" || echo "mininet: NOT found"
python3 -c "import scapy; print('scapy:   OK')" 2>/dev/null || echo "scapy:   NOT importable"

echo
echo "[*] where is snort.lua?  (monitoring_agent.py expects /usr/local/etc/snort/snort.lua)"
echo "    if the path below is different, edit SNORT_CONFIG in monitoring_agent.py to match:"
find / -name snort.lua 2>/dev/null | head -n 5 || echo "    (none found - Snort 3 not installed yet)"

echo
echo "Done."
echo "Next:  echo 'GROQ_API_KEY=gsk_your_key_here' > .env   (at the project root)"
echo "Then:  sudo python3 orchestrator.py"
