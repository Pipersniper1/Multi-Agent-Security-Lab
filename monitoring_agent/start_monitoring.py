import subprocess
import sys
import time
import os
import signal
from pathlib import Path


# Locate the Monitoring Agent directory.
BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"
ALERT_FILE = LOG_DIR / "alert_json.txt"

# Define the Snort configuration and capture interface.
SNORT_CONFIG = "/usr/local/etc/snort/snort.lua"
CAPTURE_INTERFACE = "snort-tap"

# Define the information included in Snort JSON alerts.
ALERT_FIELDS = (
    "timestamp proto src_addr src_port dst_addr "
    "dst_port msg sid pkt_len"
)


def handle_shutdown(signum, frame):
    raise KeyboardInterrupt


def start_monitoring():
    snort_process = None
    analyzer_process = None

    try:
        # Check for root privileges.
        if os.geteuid() != 0:
            print("Error: Run this script using sudo.")
            return 1

        # Create the logs directory if necessary.
        LOG_DIR.mkdir(exist_ok=True)

        # Prepare an empty alert file for this session.
        ALERT_FILE.write_text("")

        # Configure the monitoring interfaces.
        print("Configuring network monitoring...", flush=True)

        subprocess.run(
            [sys.executable, str(BASE_DIR / "setup_monitoring.py")],
            cwd=BASE_DIR,
            check=True
        )

        # Start Snort.
        print("Starting Snort...", flush=True)

        snort_process = subprocess.Popen(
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

        # Allow Snort time to initialize.
        time.sleep(3)

        if snort_process.poll() is not None:
            raise RuntimeError("Snort failed to start.")

        # Start the Python alert analyzer.
        print("Starting alert analyzer...", flush=True)

        analyzer_process = subprocess.Popen(
            [sys.executable, "-u", str(BASE_DIR / "main.py")],
            cwd=BASE_DIR,
            start_new_session=True
        )

        # Continuously check that both processes are running.
        while True:
            if snort_process.poll() is not None:
                raise RuntimeError("Snort stopped unexpectedly.")

            if analyzer_process.poll() is not None:
                raise RuntimeError("Alert analyzer stopped unexpectedly.")

            time.sleep(1)

    except KeyboardInterrupt:
        print("\nStopping Monitoring Agent...", flush=True)
        return 0

    except (subprocess.CalledProcessError, OSError, RuntimeError) as error:
        print(f"Monitoring Agent error: {error}", flush=True)
        return 1

    finally:
        # Stop both child processes before exiting.
        for process in [analyzer_process, snort_process]:
            if process is not None and process.poll() is None:
                process.terminate()

                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

        print("Monitoring Agent stopped.", flush=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, handle_shutdown)
    sys.exit(start_monitoring())
