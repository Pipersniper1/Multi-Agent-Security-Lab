#!/usr/bin/env bash
# setup.sh - one-command installer for the CYB334 multi-agent lab.
# Works on Debian-based Linux: Ubuntu, Kali, and Debian.
#
#   sudo ./setup.sh
#
# Installs Mininet, Open vSwitch, Snort 3, and the Python packages the three
# agents need. It prints a clear CHECK section at the end so you know exactly
# what is ready and what (if anything) still needs attention.

set -u
export DEBIAN_FRONTEND=noninteractive

# --- must be root ------------------------------------------------------------
if [ "$EUID" -ne 0 ]; then
    echo "Please run this with sudo:"
    echo "    sudo ./setup.sh"
    exit 1
fi

# --- must be a Debian-based system (apt) -------------------------------------
if ! command -v apt-get >/dev/null 2>&1; then
    echo "This installer is for Debian-based Linux (Ubuntu, Kali, Debian)."
    echo "On another distro, install these manually, then run the orchestrator:"
    echo "  system : mininet, openvswitch-switch, snort 3, python3, python3-pip, tcpdump"
    echo "  python : requests scapy groq python-dotenv"
    exit 1
fi

echo "==> Updating package lists"
apt-get update -y

echo "==> Installing system packages (mininet, open vswitch, python, tools)"
apt-get install -y mininet openvswitch-switch python3 python3-pip tcpdump git iproute2

echo "==> Starting Open vSwitch"
systemctl enable --now openvswitch-switch 2>/dev/null \
    || service openvswitch-switch start 2>/dev/null || true

echo "==> Installing Python packages (requests, scapy, groq, python-dotenv)"
PYPKGS="requests scapy groq python-dotenv"
if pip3 install $PYPKGS >/tmp/cyb334_pip.log 2>&1; then
    echo "    installed"
elif pip3 install --break-system-packages $PYPKGS >/tmp/cyb334_pip.log 2>&1; then
    echo "    installed (newer Python needs --break-system-packages)"
else
    echo "    !! Python install failed - see /tmp/cyb334_pip.log"
fi

echo "==> Installing Snort 3"
if apt-get install -y snort3 >/dev/null 2>&1; then
    echo "    installed 'snort3' from apt"
elif apt-get install -y snort >/dev/null 2>&1; then
    echo "    installed 'snort' from apt (version checked below)"
else
    echo "    !! Could not install Snort from apt - see README if this happens"
fi

# --- report ------------------------------------------------------------------
echo
echo "========================= CHECK ========================="

command -v mn        >/dev/null 2>&1 && echo "mininet       : OK" || echo "mininet       : MISSING"
command -v ovs-vsctl >/dev/null 2>&1 && echo "open vswitch  : OK" || echo "open vswitch  : MISSING"

if python3 - <<'EOF' >/dev/null 2>&1
import requests, scapy, groq, dotenv
EOF
then
    echo "python deps   : OK"
else
    echo "python deps   : MISSING (see /tmp/cyb334_pip.log)"
fi

if command -v snort >/dev/null 2>&1; then
    if snort -V 2>&1 | grep -q "Version 3"; then
        SV=$(snort -V 2>&1 | grep -oE "Version 3[0-9.]*" | head -n1)
        echo "snort         : OK ($SV)"
    else
        echo "snort         : WRONG VERSION - need Snort 3, not 2.x (see README)"
    fi
else
    echo "snort         : MISSING - need Snort 3 (see README). The lab still runs"
    echo "                the attack without it; only the detection step is skipped."
fi

echo "========================================================="
echo
echo "NEXT STEPS:"
echo "  1) Add your free Groq API key (https://console.groq.com/keys):"
echo "        echo 'GROQ_API_KEY=gsk_your_key_here' > .env"
echo "  2) Run the whole lab:"
echo "        sudo python3 orchestrator.py"
echo
echo "  (Run both commands from this folder - the one holding orchestrator.py.)"
