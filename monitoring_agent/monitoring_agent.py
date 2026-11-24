import subprocess
import sys
import time
import os
import signal
import json
from pathlib import Path


# Monitoring Agent configuration
BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"
ALERT_FILE = LOG_DIR / "alert_json.txt"

SWITCH = "s1"
MIRROR_NAME = "snort-mirror"
SWITCH_PORT = "snort-mirror"
CAPTURE_INTERFACE = "snort-tap"

SNORT_CONFIG = "/usr/local/etc/snort/snort.lua"
ALERT_FIELDS = (
    "timestamp proto src_addr src_port dst_addr "
    "dst_port msg sid pkt_len"
)

# Alert batching configuration
BATCH_INTERVAL = 5
MAX_BATCH_SIZE = 100


# --------------------------------------------------
# Network monitoring setup
# --------------------------------------------------

def run_command(command):
    return subprocess.run(command, check=True)


def interface_exists(name):
    result = subprocess.run(
        ["ip", "link", "show", "dev", name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    return result.returncode == 0


def setup_monitoring():
    print("Configuring network monitoring...", flush=True)

    # Check that the Mininet switch exists.
    result = subprocess.run(
        ["ovs-vsctl", "br-exists", SWITCH]
    )

    if result.returncode != 0:
        raise RuntimeError(f"Mininet switch {SWITCH} was not found.")

    # Check whether the monitoring interfaces exist.
    capture_exists = interface_exists(CAPTURE_INTERFACE)
    switch_exists = interface_exists(SWITCH_PORT)

    if capture_exists != switch_exists:
        raise RuntimeError("Incomplete monitoring interface pair.")

    # Create the virtual Ethernet pair if needed.
    if not capture_exists:
        run_command([
            "ip", "link", "add", CAPTURE_INTERFACE,
            "type", "veth", "peer", "name", SWITCH_PORT
        ])

    # Enable both monitoring interfaces.
    run_command(["ip", "link", "set", CAPTURE_INTERFACE, "up"])
    run_command(["ip", "link", "set", SWITCH_PORT, "up"])

    # Connect the monitoring port to the Mininet switch.
    run_command([
        "ovs-vsctl", "--may-exist", "add-port",
        SWITCH, SWITCH_PORT
    ])

    # Check whether the monitoring mirror already exists.
    result = subprocess.run(
        ["ovs-vsctl", "--data=bare", "--no-heading",
         "--columns=name", "list", "Mirror"],
        capture_output=True,
        text=True,
        check=True
    )

    existing_mirrors = result.stdout.splitlines()

    # Create the mirror if it does not already exist.
    if MIRROR_NAME not in existing_mirrors:
        run_command([
            "ovs-vsctl",
            "--", "--id=@p", "get", "Port", SWITCH_PORT,
            "--", "--id=@m", "create", "Mirror",
            f"name={MIRROR_NAME}",
            "select-all=true",
            "output-port=@p",
            "--", "add", "Bridge", SWITCH, "mirrors", "@m"
        ])

    print("Monitoring configuration completed successfully.")
    print(f"Snort capture interface: {CAPTURE_INTERFACE}")


# --------------------------------------------------
# Fallback attack analysis
# --------------------------------------------------

def analyze_alert(alert):
    message = alert.get("msg", "").lower()

    if "port scan" in message:
        attack_type = "Port Scan"
    elif "syn flood" in message:
        attack_type = "SYN Flood"
    elif "udp flood" in message:
        attack_type = "UDP Flood"
    elif "ip spoofing" in message:
        attack_type = "IP Spoofing"
    elif "icmp" in message:
        attack_type = "ICMP Activity"
    else:
        attack_type = "Unknown"

    return {
        "attack_type": attack_type,
        "source_ip": alert.get("src_addr"),
        "destination_ip": alert.get("dst_addr"),
        "protocol": alert.get("proto")
    }


# --------------------------------------------------
# Snort startup
# --------------------------------------------------

def start_snort():
    print("Starting Snort...", flush=True)

    return subprocess.Popen(
        [
            "snort",
            "-c", SNORT_CONFIG,
            "-R", str(BASE_DIR / "rules" / "local.rules"),
            "-i", CAPTURE_INTERFACE,
            "--daq", "afpacket",
            "-l", str(LOG_DIR),
            "--lua",
            f"alert_json = {{ file = true, fields = '{ALERT_FIELDS}' }}",
            "-A", "alert_json"
        ],
        cwd=BASE_DIR,
        start_new_session=True
    )


# --------------------------------------------------
# Continuous alert collection and batching
# --------------------------------------------------

def monitor_alerts(snort_process):
    alerts = []
    batch_start = None

    print("Monitoring Agent started. Waiting for alerts...", flush=True)

    with open(ALERT_FILE, "r") as file:
        while True:
            # Check that Snort is still running.
            if snort_process.poll() is not None:
                raise RuntimeError("Snort stopped unexpectedly.")

            # Read the next complete alert.
            position = file.tell()
            line = file.readline()

            if line.endswith("\n"):
                try:
                    alert = json.loads(line)

                    # Start the timer when the first alert arrives.
                    if not alerts:
                        batch_start = time.monotonic()

                    # Add the alert to the current batch.
                    alerts.append(alert)

                except json.JSONDecodeError:
                    print("Warning: Invalid JSON alert.", flush=True)

            else:
                file.seek(position)
                time.sleep(0.1)

            # Process the batch when either limit is reached.
            if alerts and (
                time.monotonic() - batch_start >= BATCH_INTERVAL
                or len(alerts) >= MAX_BATCH_SIZE
            ):
                print(f"\nCollected {len(alerts)} Snort alerts:")
                print(json.dumps(alerts, indent=4), flush=True)

                # Reset the batch and collection timer.
                alerts.clear()
                batch_start = None


# --------------------------------------------------
# Agent startup and shutdown
# --------------------------------------------------

def handle_shutdown(signum, frame):
    raise KeyboardInterrupt


def main():
    snort_process = None

    try:
        # Check for root privileges.
        if os.geteuid() != 0:
            print("Error: Run this script using sudo.")
            return 1

        # Prepare the temporary alert log.
        LOG_DIR.mkdir(exist_ok=True)
        ALERT_FILE.write_text("")

        # Configure network monitoring.
        setup_monitoring()

        # Start Snort.
        snort_process = start_snort()

        # Allow Snort time to initialize.
        time.sleep(3)

        if snort_process.poll() is not None:
            raise RuntimeError("Snort failed to start.")

        # Begin continuously collecting alerts.
        monitor_alerts(snort_process)

    except KeyboardInterrupt:
        print("\nStopping Monitoring Agent...")
        return 0

    except (subprocess.CalledProcessError, OSError, RuntimeError) as error:
        print(f"Monitoring Agent error: {error}")
        return 1

    finally:
        # Shut down Snort before exiting.
        if snort_process is not None and snort_process.poll() is None:
            snort_process.terminate()

            try:
                snort_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                snort_process.kill()
                snort_process.wait()

        print("Monitoring Agent stopped.", flush=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, handle_shutdown)
    sys.exit(main())
