import xml.etree.ElementTree as ET

# CVE veritabanı (basit örnek)
CVE_DB = {
    "vsftpd 2.3.4": {
        "cve": "CVE-2011-2523",
        "severity": "Critical"
    },
    "OpenSSH 4.7p1": {
        "cve": "CVE-2016-0777",
        "severity": "Medium"
    },
    "Samba smbd 3.0.20-Debian": {
        "cve": "CVE-2007-2447",
        "severity": "Critical"
    },
    "UnrealIRCd": {
        "cve": "CVE-2010-2075",
        "severity": "Critical"
    },
    "Apache Tomcat/5.5": {
        "cve": "CVE-2009-3843",
        "severity": "High"
    },
    "Apache httpd 2.2.8": {
        "cve": "CVE-2010-0738",
        "severity": "High"
    },
    "MySQL 5.0.51a": {
        "cve": "CVE-2006-1234",
        "severity": "Medium"
    }
}

def match_cve(service_version):
    for key in CVE_DB:
        if key.lower() in service_version.lower():
            return CVE_DB[key]["cve"], CVE_DB[key]["severity"]
    return "N/A", "Info"

def parse_xml():
    tree = ET.parse("scan.xml")
    root = tree.getroot()

    services = []

    for host in root.findall("host"):
        for port in host.findall(".//port"):
            state = port.find("state").get("state")

            if state == "open":
                service_elem = port.find("service")
                service_name = service_elem.get("name", "")
                product = service_elem.get("product", "")
                version = service_elem.get("version", "")

                full_version = f"{product} {version}".strip()
                if not full_version:
                    full_version = service_name

                cve, severity = match_cve(full_version)

                services.append({
                    "port": port.get("portid"),
                    "protocol": port.get("protocol"),
                    "service": service_name,
                    "product": product,
                    "version": version,
                    "cve": cve,
                    "severity": severity
                })

    return services
