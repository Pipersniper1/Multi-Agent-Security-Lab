import json
import time
from ai_analyzer import analyze_alert

with open("logs/alert_json.txt", "r") as file:
    file.seek(0, 2)

    print("Monitoring Agent started. Waiting for alerts...")

    while True:
        line = file.readline()

        if line:
            alert = json.loads(line)

            print("\nNew Snort Alert:")
            print("Alert:", alert.get("msg"))
            print("Source IP:", alert.get("src_addr"))
            print("Destination IP:", alert.get("dst_addr"))
            print("Protocol:", alert.get("proto"))

            result = analyze_alert(alert)

            print("\nMonitoring Agent Analysis:")
            print("Attack Type:", result["attack_type"])
            print("Source IP:", result["source_ip"])
            print("Destination IP:", result["destination_ip"])
            print("--------------------")
        else:
            time.sleep(1)

