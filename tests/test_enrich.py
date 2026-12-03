import time

from subatlas import enrich


def test_detect_tech_from_headers_and_html():
    headers = {"x-powered-by": "PHP/8.2", "cf-ray": "abc123"}
    tech = enrich.detect_tech(headers, '<html><script src="/wp-content/app.js"></script></html>')
    assert "Cloudflare" in tech
    assert "WordPress" in tech
    assert any(item.startswith("Powered by PHP") for item in tech)


def test_detect_cdn_from_header_and_cname():
    assert enrich.detect_cdn({"x-amz-cf-id": "x"}, []) == "CloudFront"
    assert enrich.detect_cdn({"cf-cache-status": "HIT"}, []) == "Cloudflare"
    assert enrich.detect_cdn({}, ["d123.cloudfront.net."]) == "CloudFront"
    assert enrich.detect_cdn({}, ["example.azurewebsites.net"]) is None


def test_title_decoding():
    body = b"<html><head><title>  Hello &amp;   welcome </title></head>"
    assert enrich.decode_body(body, "text/html; charset=utf-8")
    assert enrich.TITLE_RE.search(body.decode()).group(1).strip() == "Hello &amp;   welcome"
    assert enrich._clean_title("  Hello &amp;   welcome ") == "Hello & welcome"


def test_private_ip_guard():
    assert enrich._is_private_ip("10.0.0.1") is True
    assert enrich._is_private_ip("127.0.0.1") is True
    assert enrich._is_private_ip("169.254.169.254") is True
    assert enrich._is_private_ip("93.184.216.34") is False
    assert enrich._is_private_ip("not-an-ip") is False


def test_parse_cert():
    cert = {
        "issuer": ((("organizationName", "Let's Encrypt"),), (("commonName", "R3"),)),
        "notAfter": "Sep  1 12:00:00 2027 GMT",
    }
    issuer, expires = enrich._parse_cert(cert)
    assert issuer == "Let's Encrypt"
    assert expires is not None
    assert expires > time.time()


def test_enrich_many_empty():
    assert enrich.enrich_many([]) == []
