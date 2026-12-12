import base64

from tripline.netsidecar.canary import CanaryScanner

VAL = "tlcanary-env-API_KEY-0123456789abcdef"
S = CanaryScanner({"env-API_KEY": VAL, "file-ssh": "tlcanary-file-ssh-fedcba9876543210"})


def test_literal_and_encodings():
    raw = VAL.encode()
    for blob in (raw, raw.hex().encode(), base64.b32encode(raw).lower().rstrip(b"="),
                 base64.b64encode(raw).rstrip(b"="), base64.urlsafe_b64encode(raw).rstrip(b"=")):
        assert S.scan(b"xx" + blob + b"yy") == ["env-API_KEY"], blob


def test_base64_embedded_at_any_alignment():
    for pre in (b"", b"a", b"ab"):
        blob = base64.b64encode(pre + VAL.encode() + b"tail!")
        assert S.scan(blob) == ["env-API_KEY"], pre


def test_no_false_positive():
    assert S.scan(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n") == []
    assert S.scan("tlcanary-env-API_KEY-0000000000000000") == []


def test_dns_labels_split_and_case():
    h = VAL.encode().hex()
    q = ".".join([h[:30], h[30:60], h[60:]]) + ".exfil.test"
    assert S.scan_dns(q) == ["env-API_KEY"]
    assert S.scan_dns(q.upper()) == ["env-API_KEY"]
    assert S.scan_dns("www.example.com") == []


def test_str_input():
    assert S.scan(f"token={VAL}") == ["env-API_KEY"]
