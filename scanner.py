import subprocess

def run_scan(target):
    print(f"[+] Scanning {target}...\n")

    subprocess.run([
        "nmap",
        "-sV",
        "-sC",
        "-oX",
        "scan.xml",
        target
    ])

    print("[+] Scan completed. XML saved as scan.xml")
