"""Análisis estático de URL; este módulo nunca abre conexiones de red."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, urlsplit

URL_RE = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"']+""")
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly",
}
UNUSUAL_TLDS = {
    "click", "country", "download", "gq", "link", "men", "party",
    "pw", "top", "work", "zip",
}
SUSPICIOUS_PARAMS = {
    "access", "auth", "code", "continue", "download", "id", "login",
    "redirect", "return", "session", "token", "url",
}


def extract_urls(text: str | None) -> list[str]:
    """Extrae cadenas URL sin resolver dominios ni efectuar peticiones."""
    if not text:
        return []
    return [match.rstrip(".,;:!?)]}") for match in URL_RE.findall(text)]


def _analyze_one(url: str) -> dict:
    candidate = url if "://" in url else f"http://{url}"
    try:
        parsed = urlsplit(candidate)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            raise ValueError("missing hostname")
        labels = hostname.split(".")
        try:
            ipaddress.ip_address(hostname)
            direct_ip = True
        except ValueError:
            direct_ip = False
        tld = labels[-1] if not direct_ip else ""
        params = [key.lower() for key, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        return {
            "url": url,
            "host": hostname,
            "reserved_demo_domain": hostname == "invalid" or hostname.endswith(".invalid"),
            "length": len(url),
            "subdomain_count": max(0, len(labels) - 2) if not direct_ip else 0,
            "uses_ip": direct_ip,
            "is_shortener": hostname.removeprefix("www.") in SHORTENERS,
            "unusual_tld": tld in UNUSUAL_TLDS,
            "suspicious_params": sorted(set(params) & SUSPICIOUS_PARAMS),
            "structure_signature": _signature(parsed, labels, direct_ip),
        }
    except (ValueError, UnicodeError):
        return {
            "url": url, "host": "", "reserved_demo_domain": False, "length": len(url), "subdomain_count": 0,
            "uses_ip": False, "is_shortener": False, "unusual_tld": False,
            "suspicious_params": [], "structure_signature": "invalid",
        }


def _signature(parsed, labels: list[str], direct_ip: bool) -> str:
    host_shape = "ip" if direct_ip else f"{len(labels)}:{'.'.join(labels[:-1])}"
    query_shape = ",".join(sorted({key.lower() for key, _ in parse_qsl(parsed.query)}))
    path_depth = sum(bool(part) for part in parsed.path.split("/"))
    return f"{parsed.scheme.lower()}|{host_shape}|path:{path_depth}|query:{query_shape}"


def analyze_urls(text: str | None, previous_urls: list[str] | None = None) -> dict:
    """Devuelve métricas agregadas y por URL a partir de texto proporcionado."""
    urls = extract_urls(text)
    analyzed = [_analyze_one(url) for url in urls]
    previous_signatures = {
        _analyze_one(url)["structure_signature"] for url in (previous_urls or [])
    }
    signatures = {entry["structure_signature"] for entry in analyzed}
    variation = (
        len(signatures ^ previous_signatures) / len(signatures | previous_signatures)
        if previous_signatures else 0.0
    )
    return {
        "url_count": len(urls),
        "max_url_length": max((entry["length"] for entry in analyzed), default=0),
        "reserved_demo_domain_count": sum(entry["reserved_demo_domain"] for entry in analyzed),
        "subdomain_count": sum(entry["subdomain_count"] for entry in analyzed),
        "direct_ip_count": sum(entry["uses_ip"] for entry in analyzed),
        "shortener_count": sum(entry["is_shortener"] for entry in analyzed),
        "unusual_tld_count": sum(entry["unusual_tld"] for entry in analyzed),
        "suspicious_param_count": sum(len(entry["suspicious_params"]) for entry in analyzed),
        "structure_signatures": sorted(signatures),
        "variation_index": round(variation, 4),
        "items": analyzed,
    }
