"""Scope, normalization and assessment logic kept separate from collectors."""
import re
from dataclasses import dataclass, asdict

LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

def normalize_domain(raw: str) -> str:
    value = raw.strip().rstrip(".").lower()
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid domain") from exc
    parts = value.split(".")
    if len(value) > 253 or len(parts) < 2 or not all(LABEL.fullmatch(p) for p in parts) or parts[-1].isdigit():
        raise ValueError("Enter a DNS domain, not a URL, IP address or wildcard")
    return value

def in_scope(name: str, domain: str) -> bool:
    try:
        name = normalize_domain(name)
    except ValueError:
        return False
    return name == domain or name.endswith("." + domain)

@dataclass(frozen=True)
class Asset:
    name: str
    kind: str
    source: str
    evidence: str

@dataclass(frozen=True)
class Finding:
    code: str
    asset: str
    severity: str
    title: str
    evidence: str
    recommendation: str

def assess(domain, records, complete_types):
    """Only report missing records when the corresponding lookup succeeded."""
    out = []
    if "TXT" in complete_types:
        spf = [r for r in records.get("TXT", []) if r.lower().startswith("v=spf1")]
        if not spf:
            out.append(Finding("spf-missing", domain, "medium", "No SPF record observed",
                               "Successful TXT lookup returned no SPF record.",
                               "If this domain sends mail, configure SPF for authorized senders."))
        elif len(spf) > 1:
            out.append(Finding("spf-multiple", domain, "medium", "Multiple SPF records observed",
                               f"{len(spf)} SPF records returned.",
                               "Consolidate into one valid SPF record."))
        elif "+all" in spf[0].lower().split():
            out.append(Finding("spf-open", domain, "high", "SPF permits all senders",
                               spf[0], "Restrict SPF to authorized sending services."))
    if "DMARC" in complete_types:
        dmarc = [r for r in records.get("DMARC", []) if r.lower().startswith("v=dmarc1")]
        if not dmarc:
            out.append(Finding("dmarc-missing", domain, "medium", "No DMARC record observed",
                               "Successful _dmarc TXT lookup returned no DMARC record.",
                               "Review mail flows and introduce an appropriate DMARC policy."))
        elif len(dmarc) == 1:
            tags = dict((k.strip().lower(), v.strip().lower()) for part in dmarc[0].split(";")
                        if "=" in part for k, v in [part.split("=", 1)])
            if tags.get("p") == "none":
                out.append(Finding("dmarc-monitor", domain, "low", "DMARC monitoring-only policy",
                                   dmarc[0], "Review alignment reports before moving toward enforcement."))
    return [asdict(f) for f in out]
