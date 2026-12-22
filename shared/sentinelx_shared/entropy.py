"""String entropy and DNS query indicators used by rule and ML pipelines."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits/char) for a string. Returns 0.0 for empty input."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def dns_query_metrics(query: str) -> dict[str, float | int | str]:
    """Extract deterministic DNS tunneling indicators from a domain query string."""
    cleaned = query.strip().rstrip(".").lower()
    if not cleaned:
        return {
            "query_len": 0,
            "label_count": 0,
            "max_label_len": 0,
            "subdomain": "",
            "subdomain_len": 0,
            "subdomain_entropy": 0.0,
            "full_entropy": 0.0,
            "digit_ratio": 0.0,
            "base_domain": "",
        }

    labels = [lbl for lbl in cleaned.split(".") if lbl]
    base_domain = ".".join(labels[-2:]) if len(labels) >= 2 else cleaned
    subdomain = ".".join(labels[:-2]) if len(labels) > 2 else ""
    target_for_digits = subdomain if subdomain else cleaned
    digits = sum(1 for ch in target_for_digits if ch.isdigit())
    digit_ratio = digits / len(target_for_digits) if target_for_digits else 0.0

    return {
        "query_len": len(cleaned),
        "label_count": len(labels),
        "max_label_len": max((len(lbl) for lbl in labels), default=0),
        "subdomain": subdomain,
        "subdomain_len": len(subdomain),
        "subdomain_entropy": round(shannon_entropy(subdomain), 4),
        "full_entropy": round(shannon_entropy(cleaned), 4),
        "digit_ratio": round(digit_ratio, 4),
        "base_domain": base_domain,
    }
