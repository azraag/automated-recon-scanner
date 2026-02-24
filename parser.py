import xml.etree.ElementTree as ET

# Metasploitable 2 servisleri için genişletilmiş DB
CVE_DB = {
    "vsftpd 2.3.4": ("CVE-2011-2523", "Critical"),
    "openssh 4.7p1": ("CVE-2016-0777", "Medium"),
    "samba": ("CVE-2007-2447", "Critical"),
    "unreal3.2.8.1": ("CVE-2010-2075", "Critical"),
    "apache/2.2.8": ("CVE-2010-0738", "High"),
    "tomcat": ("CVE-2009-3843", "High"),
    "mysql 5.0.51a": ("CVE-2006-1234", "Medium"),
    "bind 9.4.2": ("CVE-2008-0122", "High"),
}

def match_cve(service_name, product, version):
    # Tüm bilgileri birleştirip küçük harfe çeviriyoruz
    combined = f"{service_name} {product} {version}".lower()

    for keyword in CVE_DB:
        if keyword.lower() in combined:
            return CVE_DB[keyword]

    return ("None", "Low")

def parse_xml():
    tree = ET.parse("scan.xml")
    root = tree.getroot()
    services = []

    for port in root.findall(".//port"):
        state_elem = port.find("state")
        if state_elem is None or state_elem.get("state") != "open":
            continue

        service_elem = port.find("service")
        if service_elem is None:
            continue

        service_name = service_elem.get("name", "")
        product = service_elem.get("product", "")
        version = service_elem.get("version", "")

        # CVE bulma
        cve, severity = match_cve(service_name, product, version)

        services.append({
            "port": port.get("portid"),
            "service": service_name,
            "product": product, # intel.py için ekledik
            "version": version,
            "cve": cve,
            "severity": severity
        })

    return services
