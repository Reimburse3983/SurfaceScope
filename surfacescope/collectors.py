"""Read-only public data collection. No connections to discovered web servers."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
import json
import shlex
import time
import httpx
from .core import Asset, assess, in_scope, normalize_domain

CT_URL = "https://crt.sh/"
DNS_URL = "https://dns.google/resolve"
MAX_CT_BYTES = 4_000_000
MAX_ASSETS = 500
SUBDOMAIN_WORKERS = 6
SUBDOMAIN_BUDGET_SECONDS = 120

def _ct(client, domain):
    with client.stream("GET", CT_URL, params={"q": "%." + domain, "output": "json"}) as response:
        response.raise_for_status()
        chunks = bytearray()
        for chunk in response.iter_bytes():
            chunks.extend(chunk)
            if len(chunks) > MAX_CT_BYTES:
                raise ValueError("Certificate response exceeded size limit")
    rows = json.loads(chunks)
    if not isinstance(rows, list):
        raise ValueError("Unexpected certificate response")
    names = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        for name in str(row.get("name_value", "")).splitlines():
            if in_scope(name, domain):
                names.add(normalize_domain(name))
    truncated = len(names) > MAX_ASSETS
    return [asdict(Asset(n, "domain", "crt.sh", "Observed certificate name; not proof of current hosting"))
            for n in sorted(names)[:MAX_ASSETS]], truncated

def _dns_query(client, domain, kind):
    host = "_dmarc." + domain if kind == "DMARC" else domain
    qtype = "TXT" if kind == "DMARC" else kind
    response = client.get(DNS_URL, params={"name": host, "type": qtype})
    response.raise_for_status()
    data = response.json()
    if data.get("Status") not in (0, 3):
        raise ValueError("DNS resolver returned a failure")
    codes = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2, "TXT": 16, "CNAME": 5}
    answers = []
    for answer in data.get("Answer", []):
        if answer.get("type") != codes[qtype]:
            continue
        value = str(answer.get("data", ""))
        if qtype == "TXT":
            try:
                value = "".join(shlex.split(value))
            except ValueError:
                pass
        answers.append(value)
    return {"records": sorted(set(answers)), "status": "nxdomain" if data["Status"] == 3 else "ok"}

def _dns(client, domain, kind):
    return _dns_query(client, domain, kind)["records"]

def _check_subdomain(client, name, deadline):
    """Inspect public DNS only; do not contact or follow URLs on discovered hosts."""
    records, queries = {}, {}
    for kind in ("A", "AAAA", "CNAME"):
        if time.monotonic() >= deadline:
            queries[kind] = "not_checked"
            continue
        try:
            result = _dns_query(client, name, kind)
            records[kind] = result["records"]
            queries[kind] = result["status"]
        except (httpx.HTTPError, ValueError, TypeError, KeyError):
            queries[kind] = "unavailable"
    complete = all(v in ("ok", "nxdomain") for v in queries.values())
    if not complete:
        status = "Not checked" if all(v == "not_checked" for v in queries.values()) else "Partial"
    elif records.get("A") or records.get("AAAA"):
        status = "Address observed"
    elif records.get("CNAME"):
        status = "Alias observed"
    elif all(v == "nxdomain" for v in queries.values()):
        status = "NXDOMAIN observed"
    else:
        status = "No address observed"
    return {"name": name, "status": status, "records": records, "queries": queries, "complete": complete}

def live(domain):
    """Bounded requests to fixed public providers, not arbitrary caller URLs."""
    assets, records, warnings, sources = [], {}, [], {}
    with httpx.Client(timeout=httpx.Timeout(12, connect=5), follow_redirects=False,
                      headers={"User-Agent": "SurfaceScope/0.3 (passive OSINT)"}) as client:
        with ThreadPoolExecutor(max_workers=3) as pool:
            ct = pool.submit(_ct, client, domain)
            jobs = {k: pool.submit(_dns, client, domain, k) for k in ("A", "AAAA", "MX", "NS", "TXT", "DMARC")}
            try:
                assets, truncated = ct.result()
                sources["ct"] = "partial" if truncated else "ok"
                if truncated:
                    warnings.append("Certificate results truncated; removals are not inferred.")
            except (httpx.HTTPError, ValueError, TypeError, KeyError):
                sources["ct"] = "unavailable"
                warnings.append("Certificate provider unavailable; results may be incomplete.")
            for k, job in jobs.items():
                try:
                    records[k] = job.result()
                    sources["dns:" + k] = "ok"
                except (httpx.HTTPError, ValueError, TypeError, KeyError):
                    sources["dns:" + k] = "unavailable"
                    warnings.append(f"DNS {k} lookup failed.")
        # Check every retained, in-scope CT name (exclusive of the root).
        # No guessed labels, service probes, or out-of-scope alias expansion.
        names = sorted({a["name"] for a in assets if a["kind"] == "domain"
                        and a["name"] != domain and in_scope(a["name"], domain)})
        deadline = time.monotonic() + SUBDOMAIN_BUDGET_SECONDS
        with ThreadPoolExecutor(max_workers=SUBDOMAIN_WORKERS) as pool:
            subdomains = list(pool.map(lambda n: _check_subdomain(client, n, deadline), names))
        checked = sum(x["complete"] for x in subdomains)
        sources["subdomains:dns"] = "ok" if checked == len(names) else "partial"
        if checked < len(names):
            warnings.append(f"Subdomain DNS checks complete for {checked} of {len(names)} discovered names; remaining results are incomplete or timed out.")
    # A configured seed is not discovered evidence. Add only observed DNS roots.
    if (records.get("A") or records.get("AAAA")) and not any(a["name"] == domain for a in assets):
        assets.append(asdict(Asset(domain, "domain", "Google Public DNS", "Observed A or AAAA record")))
    for kind in ("A", "AAAA"):
        for addr in records.get(kind, []):
            import ipaddress
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            assets.append(asdict(Asset(str(ip), "ipv" + str(ip.version), "Google Public DNS",
                                       f"Observed {kind} record; ownership not established")))
    return {"assets": assets, "records": records, "findings": assess(domain, records, set(records)),
            "subdomains": subdomains, "subdomain_coverage": {"discovered": len(names), "checked": checked, "discovery_status": sources["ct"], "limit": MAX_ASSETS},
            "warnings": warnings, "sources": sources, "complete": all(v == "ok" for v in sources.values())}
