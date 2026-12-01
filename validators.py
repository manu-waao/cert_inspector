import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from cert_fetcher import FetchResult
from cert_parser import CertDetails

PASS, WARN, FAIL, INFO = "PASS", "WARN", "FAIL", "INFO"
MAX_PUBLIC_LIFETIME_DAYS = 398  


@dataclass
class CheckResult:
    name: str
    status: str
    summary: str
    explanation: str


def check_issuer(d: CertDetails) -> CheckResult:
    why = ("The issuer is the Certificate Authority (CA) that signed this certificate. "
           "Browsers only trust certificates whose signature leads back to a CA in their trust store.")
    if d.self_signed:
        return CheckResult("Issuer", FAIL, "Self-signed: issuer equals subject",
                           why + " A self-signed certificate vouches only for itself, so nobody else can confirm it.")
    country = f" ({d.issuer_country})" if d.issuer_country else ""
    return CheckResult("Issuer", PASS, f"{d.issuer_display}{country}  [CN={d.issuer_cn}]", why)


def check_validity(d: CertDetails, now: Optional[datetime] = None,
                   warn_days: int = 30) -> CheckResult:
    now = now or datetime.now(timezone.utc)
    why = ("A certificate is only valid between notBefore and notAfter (UTC). Short lifetimes "
           "limit the damage if a private key leaks, so public certificates are renewed often.")
    if d.not_before is None or d.not_after is None:
        return CheckResult("Validity", WARN, "Validity dates unavailable", why)

    window = f"{d.not_before:%Y-%m-%d %H:%M} -> {d.not_after:%Y-%m-%d %H:%M} UTC"
    lifetime = (d.not_after - d.not_before).days
    left = d.not_after - now

    if now < d.not_before:
        return CheckResult("Validity", FAIL, f"NOT YET VALID  ({window})",
                           why + " The start date is still in the future (or your clock is wrong).")
    if left < timedelta(0):
        return CheckResult("Validity", FAIL, f"EXPIRED {abs(left.days)} day(s) ago  ({window})",
                           why + " Browsers show ERR_CERT_DATE_INVALID for this.")
    if left.days < warn_days:
        return CheckResult("Validity", WARN, f"Expires in {left.days} day(s)  ({window})", why)
    if lifetime > MAX_PUBLIC_LIFETIME_DAYS:
        return CheckResult("Validity", WARN, f"{left.days} days left but lifetime {lifetime} d is unusually long  ({window})", why)
    return CheckResult("Validity", PASS, f"{left.days} day(s) remaining of {lifetime}  ({window})", why)


def hostname_matches(pattern: str, host: str) -> bool:
    """Match a certificate DNS name (may start with '*.') against a hostname."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern == host:
        return True
    if pattern.startswith("*."):
        p_rest = pattern[2:]
        h_label, _, h_rest = host.partition(".")
        return bool(h_label) and h_rest == p_rest
    return False


def check_hostname(host: str, d: CertDetails) -> CheckResult:
    why = ("The hostname you typed must appear in the certificate's Subject Alternative Names (SAN). "
           "This stops a valid certificate for evil.com being used to impersonate bank.com.")
    try:                                                 
        ip = ipaddress.ip_address(host)
        ok = str(ip) in d.ip_addresses
        covered = d.ip_addresses
    except ValueError:
        ok = any(hostname_matches(name, host) for name in d.dns_names)
        covered = d.dns_names
    preview = ", ".join(covered[:6]) + (f" (+{len(covered) - 6} more)" if len(covered) > 6 else "")
    if ok:
        return CheckResult("Hostname", PASS, f"'{host}' is covered by SAN: {preview}", why)
    if not covered:
        return CheckResult("Hostname", FAIL, "Certificate has no SAN entries", why)
    return CheckResult("Hostname", FAIL, f"'{host}' NOT in SAN list: {preview}",
                       why + " Browsers show ERR_CERT_COMMON_NAME_INVALID.")


def check_trust(fetch: FetchResult) -> CheckResult:
    why = ("Python's ssl module walked the chain leaf -> intermediate -> root and checked every "
           "signature, date and the hostname against the operating system's trusted root CAs.")
    if fetch.verified:
        return CheckResult("Trust", PASS, "Chain verified against system trust store", why)
    return CheckResult("Trust", FAIL, f"Verification failed: {fetch.verify_error}", why)


def check_key_and_signature(d: CertDetails) -> Optional[CheckResult]:
    if not d.key_type:
        return None
    why = "Weak keys or hashes (MD5, SHA-1, RSA < 2048) can be broken, letting attackers forge certificates."
    algo = (d.signature_algorithm or "").lower()
    label = f"{d.key_type}-{d.key_size}" + (f" ({d.key_curve})" if d.key_curve else "")
    summary = f"{label}, signed with {d.signature_algorithm}"
    if "md5" in algo or "sha1" in algo:
        return CheckResult("Key/Signature", FAIL, summary + " - broken hash", why)
    if d.key_type in ("RSA", "DSA") and (d.key_size or 0) < 2048:
        return CheckResult("Key/Signature", FAIL, summary + " - key too short", why)
    if d.key_type == "ECDSA" and (d.key_size or 0) < 256:
        return CheckResult("Key/Signature", FAIL, summary + " - curve too small", why)
    return CheckResult("Key/Signature", PASS, summary, why)


def check_tls_version(fetch: FetchResult) -> Optional[CheckResult]:
    if not fetch.tls_version:
        return None
    why = "TLS 1.3 is the modern protocol; SSL 2/3 and TLS 1.0/1.1 are deprecated because of known attacks."
    summary = f"{fetch.tls_version}, cipher {fetch.cipher_name} ({fetch.cipher_bits}-bit)"
    status = PASS if fetch.tls_version in ("TLSv1.3", "TLSv1.2") else FAIL
    return CheckResult("Protocol", status, summary, why)


def cross_check_parsers(a: Optional[CertDetails], b: Optional[CertDetails]) -> List[CheckResult]:
    """Compare ssl-module data with cryptography data for issuer, dates and SANs."""
    why = "Two independent parsers reading the same certificate must agree."
    if a is None or b is None:
        return [CheckResult("Cross-check", INFO,
                            "Skipped: need both the ssl-module dict (verified handshake) and the cryptography library", why)]
    rows = []
    same_issuer = (a.issuer_org, a.issuer_cn) == (b.issuer_org, b.issuer_cn)
    rows.append(CheckResult("Cross: issuer", PASS if same_issuer else FAIL,
                            f"ssl='{a.issuer_display}'  vs  x509='{b.issuer_display}'", why))
    same_dates = (a.not_before == b.not_before) and (a.not_after == b.not_after)
    rows.append(CheckResult("Cross: dates", PASS if same_dates else FAIL,
                            f"notAfter ssl={a.not_after:%Y-%m-%d %H:%M:%S}  x509={b.not_after:%Y-%m-%d %H:%M:%S}", why))
    same_san = set(map(str.lower, a.dns_names)) == set(map(str.lower, b.dns_names))
    rows.append(CheckResult("Cross: SANs", PASS if same_san else FAIL,
                            f"{len(a.dns_names)} names (ssl) vs {len(b.dns_names)} names (x509)", why))
    return rows


def compare_with_browser(d: CertDetails, expect_issuer: Optional[str],
                         expect_expiry: Optional[str]) -> List[CheckResult]:
    """Compare against values the student read in the browser's certificate viewer."""
    rows = []
    if expect_issuer:
        found = [v for v in (d.issuer_org, d.issuer_cn) if v]
        ok = any(expect_issuer.lower() in v.lower() or v.lower() in expect_issuer.lower() for v in found)
        rows.append(CheckResult("Browser: issuer", PASS if ok else FAIL,
                                f"browser='{expect_issuer}'  script='{d.issuer_display}'",
                                "Issuer shown under 'Issued By' in the browser certificate viewer."))
    if expect_expiry:
        try:
            want = datetime.strptime(expect_expiry, "%Y-%m-%d").date()
        except ValueError:
            rows.append(CheckResult("Browser: expiry", WARN, "Use YYYY-MM-DD for --expect-expiry", ""))
            return rows
        diff = abs((d.not_after.date() - want).days) if d.not_after else 999
        rows.append(CheckResult("Browser: expiry", PASS if diff <= 1 else FAIL,
                                f"browser={want}  script={d.not_after:%Y-%m-%d} UTC (diff {diff} d)",
                                "Browsers display local time; the certificate stores UTC, so one day of drift is normal."))
    return rows


def overall_verdict(results: List[CheckResult]) -> str:
    statuses = {r.status for r in results}
    if FAIL in statuses:
        return FAIL
    return WARN if WARN in statuses else PASS


def run_all_checks(fetch: FetchResult, ssl_view: Optional[CertDetails],
                   x509_view: Optional[CertDetails], warn_days: int = 30) -> List[CheckResult]:
    """Run every check using the richest certificate view available."""
    main = x509_view or ssl_view
    if main is None:
        return [check_trust(fetch)]
    results = [check_issuer(main), check_validity(main, warn_days=warn_days),
               check_hostname(fetch.host, main), check_trust(fetch)]
    for extra in (check_key_and_signature(main), check_tls_version(fetch)):
        if extra:
            results.append(extra)
    return results
