"""Canary detection: literal value plus hex / base32 / base64 encodings."""
from __future__ import annotations

import base64


def _b64_variants(value: bytes) -> set[bytes]:
    """Base64 text that appears when `value` is embedded at any of the 3 byte alignments."""
    out: set[bytes] = set()
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        for k in range(3):
            text = enc(b"\0" * k + value).decode().rstrip("=")
            text = text[(2 if k == 1 else 3 if k == 2 else 0):]
            if (len(value) + k) % 3:
                text = text[:-1]  # last char depends on following bytes
            if len(text) >= 8:
                out.add(text.encode())
    return out


def needles_for(value: str) -> set[bytes]:
    raw = value.encode()
    if not raw:
        return set()
    out = {raw, raw.hex().encode(), raw.hex().upper().encode(),
           base64.b32encode(raw).decode().rstrip("=").lower().encode()}
    out |= _b64_variants(raw)
    return out


class CanaryScanner:
    def __init__(self, canaries: dict[str, str]):
        self._needles = {cid: needles_for(v) for cid, v in canaries.items()}
        self._needles_ci = {cid: {n.lower() for n in ns} for cid, ns in self._needles.items()}

    def scan(self, data: bytes | str) -> list[str]:
        """Canary ids found in plaintext data (case-sensitive), sorted."""
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        return sorted(cid for cid, ns in self._needles.items() if any(n in data for n in ns))

    def scan_dns(self, qname: str) -> list[str]:
        """DNS exfil splits data across labels: drop the dots, compare case-insensitively."""
        joined = qname.replace(".", "").lower().encode("utf-8", "replace")
        dotted = qname.lower().encode("utf-8", "replace")
        return sorted(cid for cid, ns in self._needles_ci.items()
                      if any(n in joined or n in dotted for n in ns))
