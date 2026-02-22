import json
from datetime import datetime

def generate_reports(target, services):
    timestamp = datetime.now().isoformat()

    report = {
        "target": target,
        "scan_time": timestamp,
        "services": services
    }

    with open(f"reports/report_{target}.json", "w") as f:
        json.dump(report, f, indent=4)

    with open(f"reports/report_{target}.html", "w") as f:
        f.write("<html><body>")
        f.write(f"<h1>Scan Report for {target}</h1>")
        f.write(f"<p>Scan Time: {timestamp}</p>")
        f.write("<table border='1'>")
        f.write("<tr><th>Port</th><th>Service</th><th>Version</th><th>CVE</th><th>Severity</th></tr>")

        for s in services:
            f.write(f"<tr><td>{s['port']}</td><td>{s['service']}</td><td>{s['version']}</td><td>{s['cve']}</td><td>{s['severity']}</td></tr>")

        f.write("</table></body></html>")

    print("[+] Reports generated.")
