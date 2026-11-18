def analyze_alert(alert):
    message = alert.get("msg", "").lower()

    if "port scan" in message:
        attack_type = "Port Scan"
    elif "syn flood" in message:
        attack_type = "SYN Flood"
    elif "udp flood" in message:
        attack_type = "UDP Flood"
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
