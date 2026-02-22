import json

def enrich_with_intel(services):
    with open("cve_db.json") as f:
        db = json.load(f)

    for service in services:
        full_name = f"{service.get('product')} {service.get('version')}"

        found = False

        for key in db:
            if key in full_name:
                service["cve"] = db[key]["cve"]
                service["severity"] = db[key]["severity"]
                found = True
                break

        if not found:
            service["cve"] = None
            service["severity"] = "Low"

    return services
