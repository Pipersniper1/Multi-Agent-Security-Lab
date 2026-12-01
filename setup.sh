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
apt-get install -y mininet openvswitch-switch python3 python3-pip python3-venv tcpdump git iproute2

echo "==> Starting Open vSwitch"
systemctl enable --now openvswitch-switch 2>/dev/null \
    || service openvswitch-switch start 2>/dev/null || true

# pip helper: try a normal install, fall back to --break-system-packages
# (needed on newer Ubuntu/Kali under PEP 668; older pip rejects the flag).
pip_install() {
    pip3 install "$@" >>/tmp/cyb334_pip.log 2>&1 \
        || pip3 install --break-system-packages "$@" >>/tmp/cyb334_pip.log 2>&1
}

echo "==> Installing core Python packages (requests, scapy, groq, python-dotenv)"
if pip_install requests scapy groq python-dotenv; then
    echo "    installed"
else
    echo "    !! Python install failed - see /tmp/cyb334_pip.log"
fi

echo "==> Installing each agent's requirements.txt"
FOUND_REQ=0
while IFS= read -r REQ; do
    FOUND_REQ=1
    echo "    installing $REQ"
    pip_install -r "$REQ" || echo "    !! failed on $REQ (see /tmp/cyb334_pip.log)"
done < <(find . -maxdepth 3 -name requirements.txt 2>/dev/null)
[ "$FOUND_REQ" -eq 0 ] && echo "    (no requirements.txt found - core packages above cover it)"

# --- Snort 3 -----------------------------------------------------------------
# Kali's apt has Snort 3, so that path is instant. Ubuntu's apt only has the old
# Snort 2.9, so when a real Snort 3 isn't present we build it from source (it
# installs under /usr/local). Flags: --skip-snort-build to skip the (~10 min)
# build, --build-snort to force it.
BUILD_SNORT="auto"
for arg in "$@"; do
    case "$arg" in
        --build-snort)      BUILD_SNORT="force" ;;
        --skip-snort-build) BUILD_SNORT="skip" ;;
    esac
done

have_snort3() { command -v snort >/dev/null 2>&1 && snort -V 2>&1 | grep -q "Version 3"; }

build_snort_from_source() {
    echo "    installing build dependencies..."
    apt-get install -y build-essential cmake git autoconf automake libtool \
        pkg-config bison flex libpcap-dev libpcre2-dev libdumbnet-dev \
        zlib1g-dev liblzma-dev libssl-dev libhwloc-dev libluajit-5.1-dev \
        libunwind-dev uuid-dev >>/tmp/cyb334_snort.log 2>&1

    local base=/tmp/cyb334_snort_build
    rm -rf "$base"; mkdir -p "$base"

    echo "    building LibDAQ (Snort 3's packet layer)..."
    if ! ( cd "$base" && git clone --depth 1 https://github.com/snort3/libdaq.git \
           && cd libdaq && ./bootstrap && ./configure && make -j"$(nproc)" \
           && make install ) >>/tmp/cyb334_snort.log 2>&1; then
        echo "    !! LibDAQ build failed - see /tmp/cyb334_snort.log"; return 1
    fi
    ldconfig

    echo "    building Snort 3 (longest step, ~10 min)..."
    export PKG_CONFIG_PATH="/usr/local/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
    if ! ( cd "$base" && git clone --depth 1 https://github.com/snort3/snort3.git \
           && cd snort3 && ./configure_cmake.sh --prefix=/usr/local \
           && cd build && make -j"$(nproc)" && make install ) >>/tmp/cyb334_snort.log 2>&1; then
        echo "    !! Snort 3 build failed - see /tmp/cyb334_snort.log"; return 1
    fi
    ldconfig
    echo "    Snort 3 built and installed."
}

echo "==> Installing Snort 3"
: >/tmp/cyb334_snort.log
if [ "$BUILD_SNORT" != "force" ]; then
    apt-get install -y snort3 >/dev/null 2>&1 || apt-get install -y snort >/dev/null 2>&1 || true
fi

if have_snort3; then
    echo "    Snort 3 present ($(snort -V 2>&1 | grep -oE 'Version 3[0-9.]*' | head -n1))"
elif [ "$BUILD_SNORT" = "skip" ]; then
    echo "    !! Snort 3 not found; source build skipped (--skip-snort-build)."
else
    echo "    Snort 3 not available from apt - building it from source..."
    build_snort_from_source \
        || echo "    !! Source build did not finish (the lab still runs the attack without Snort)."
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
