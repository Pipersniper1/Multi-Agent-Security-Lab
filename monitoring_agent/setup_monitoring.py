import subprocess
import sys


SWITCH = "s1"
MIRROR_NAME = "snort-mirror"
SWITCH_PORT = "snort-mirror"
CAPTURE_INTERFACE = "snort-tap"


def run_command(command):
    return subprocess.run(command, check=True)


def interface_exists(name):
    result = subprocess.run(
        ["ip", "link", "show", "dev", name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False
    )
    return result.returncode == 0


def setup_monitoring():
    # Check that the script is running with root privileges.
    if subprocess.run(["id", "-u"], capture_output=True,
                      text=True, check=True).stdout.strip() != "0":
        print("Error: Run this script using sudo.")
        return False

    # Check that the existing Mininet switch is available.
    result = subprocess.run(
        ["ovs-vsctl", "br-exists", SWITCH],
        check=False
    )

    if result.returncode != 0:
        print(f"Error: Mininet switch {SWITCH} was not found.")
        return False

    # Check whether the monitoring interfaces already exist.
    capture_exists = interface_exists(CAPTURE_INTERFACE)
    switch_exists = interface_exists(SWITCH_PORT)

    if capture_exists != switch_exists:
        print("Error: Only one monitoring interface exists.")
        print("Resolve the incomplete interface pair before continuing.")
        return False

    # Create the virtual Ethernet pair if neither interface exists.
    if not capture_exists:
        run_command([
            "ip", "link", "add", CAPTURE_INTERFACE,
            "type", "veth", "peer", "name", SWITCH_PORT
        ])

    # Enable both monitoring interfaces.
    run_command(["ip", "link", "set", CAPTURE_INTERFACE, "up"])
    run_command(["ip", "link", "set", SWITCH_PORT, "up"])

    # Connect the monitoring port to the existing Mininet switch.
    run_command([
        "ovs-vsctl", "--may-exist", "add-port",
        SWITCH, SWITCH_PORT
    ])

    # Check whether our mirror already exists on this switch.
    result = subprocess.run(
        ["ovs-vsctl", "--data=bare", "--no-heading",
         "--columns=name", "list", "Mirror"],
        capture_output=True,
        text=True,
        check=True
    )

    existing_mirrors = result.stdout.splitlines()

    if MIRROR_NAME not in existing_mirrors:
        # Create a mirror and attach it without removing other mirrors.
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
    return True


if __name__ == "__main__":
    try:
        if not setup_monitoring():
            sys.exit(1)
    except (subprocess.CalledProcessError, OSError) as error:
        print(f"Monitoring setup failed: {error}")
        sys.exit(1)
