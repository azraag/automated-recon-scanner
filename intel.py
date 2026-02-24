import json

def enrich_with_intel(services):
    try:
        with open("cve_db.json") as f:
            db = json.load(f)
    except FileNotFoundError:
        print("[!] cve_db.json bulunamadı, mevcut verilerle devam ediliyor.")
        return services

    for service in services:
        # Eğer parser.py zaten bir CVE bulduysa, intel.py ile üzerine yazmaya çalışma
        # Sadece CVE "None" ise JSON'da aramaya başla
        if service.get("cve") == "None":
            full_name = f"{service.get('product', '')} {service.get('version', '')}".strip()
            
            for key in db:
                if key.lower() in full_name.lower():
                    service["cve"] = db[key]["cve"]
                    service["severity"] = db[key]["severity"]
                    break
    return services
