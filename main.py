from scanner import run_scan
from parser import parse_xml
from intel import enrich_with_intel
from reporter import generate_reports
import os

if __name__ == "__main__":
    target = input("Target IP: ")

    if not os.path.exists("reports"):
        os.makedirs("reports")

    run_scan(target)
    services = parse_xml()
    services = enrich_with_intel(services)
    generate_reports(target, services)
