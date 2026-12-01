#!/usr/bin/env python3
import argparse
import json
import os
import sys
from dataclasses import asdict
from datetime import date, datetime, timezone
from typing import List, Optional, Tuple
from urllib.parse import urlparse

from cert_fetcher import FetchResult, fetch_certificate
from cert_parser import HAS_CRYPTO, CertDetails, parse_chain, parse_der, parse_stdlib_dict
from validators import (FAIL, INFO, PASS, WARN, CheckResult, compare_with_browser,
                        cross_check_parsers, overall_verdict, run_all_checks)


if os.name == "nt":
    os.system("")       
USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
COLORS = {PASS: "\033[92m", WARN: "\033[93m", FAIL: "\033[91m", INFO: "\033[96m",
          "BOLD": "\033[1m", "DIM": "\033[2m", "END": "\033[0m"}


def paint(text: str, key: str) -> str:
    return f"{COLORS[key]}{text}{COLORS['END']}" if USE_COLOR else text


def parse_target(raw: str, default_port: int) -> Tuple[str, int]:
    raw = raw.strip()
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    host = parsed.hostname
    if not host:
        raise ValueError(f"Cannot understand target: {raw!r}")
    return host, parsed.port or default_port


def line(char: str = "-", width: int = 78) -> str:
    return char * width


def print_header(fetch: FetchResult) -> None:
    print("\n" + line("="))
    print(paint(f" TLS CERTIFICATE REPORT  -  {fetch.host}:{fetch.port}", "BOLD"))
    print(line("="))
    print(f" Inspected at   : {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC")
    if fetch.ip_address:
        print(f" Server IP      : {fetch.ip_address}")


def print_connection(fetch: FetchResult) -> None:
    print("\n" + paint("[ CONNECTION ]", "BOLD"))
    print(f"  TLS version   : {fetch.tls_version}")
    print(f"  Cipher suite  : {fetch.cipher_name} ({fetch.cipher_bits}-bit)")
    print(f"  Handshake time: {fetch.handshake_ms} ms")


def print_certificate(d: CertDetails) -> None:
    print("\n" + paint(f"[ CERTIFICATE DETAILS ]  (source: {d.source})", "BOLD"))
    rows = [
        ("Subject (CN)", d.subject_cn),
        ("Subject (Org)", d.subject_org),
        ("Issuer (Org)", d.issuer_org),
        ("Issuer (CN)", d.issuer_cn),
        ("Valid from", f"{d.not_before:%Y-%m-%d %H:%M:%S} UTC" if d.not_before else None),
        ("Valid until", f"{d.not_after:%Y-%m-%d %H:%M:%S} UTC" if d.not_after else None),
        ("Serial number", d.serial_number),
        ("X.509 version", f"v{d.version}" if d.version else None),
        ("Public key", f"{d.key_type} {d.key_size}-bit" + (f" ({d.key_curve})" if d.key_curve else "") if d.key_type else None),
        ("Signature algo", d.signature_algorithm),
        ("SHA-256 print", d.sha256_fingerprint),
        ("Is a CA cert?", {True: "Yes", False: "No (leaf / end-entity)"}.get(d.is_ca)),
        ("Key usage", ", ".join(d.key_usage) or None),
        ("Extended usage", ", ".join(d.extended_key_usage) or None),
        ("OCSP responder", ", ".join(d.ocsp_urls) or None),
    ]
    for label, value in rows:
        if value:
            print(f"  {label:<15}: {value}")
    shown = d.dns_names[:12]
    print(f"  {'SAN DNS names':<15}: {', '.join(shown)}" + (f"  (+{len(d.dns_names) - 12} more)" if len(d.dns_names) > 12 else ""))
    if d.ip_addresses:
        print(f"  {'SAN IPs':<15}: {', '.join(d.ip_addresses)}")


def print_chain(chain: List[CertDetails]) -> None:
    print("\n" + paint("[ CERTIFICATE CHAIN SENT BY SERVER ]", "BOLD"))
    if not chain:
        print("  (chain not available: needs Python 3.10+ and the cryptography package)")
        return
    for i, cert in enumerate(chain):
        role = "Leaf (website)" if i == 0 else ("Root CA" if cert.self_signed else "Intermediate CA")
        pad = "   " * i
        print(f"  {pad}{'└─ ' if i else ''}[{i}] {role}: {cert.subject_cn or cert.subject_org}")
        print(f"  {pad}{'   ' if i else ''}    issued by: {cert.issuer_cn or cert.issuer_org}  | expires {cert.not_after:%Y-%m-%d}")


def print_checks(title: str, results: List[CheckResult], explain: bool) -> None:
    print("\n" + paint(f"[ {title} ]", "BOLD"))
    for r in results:
        print(f"  {paint(f'[{r.status}]', r.status)} {r.name:<16} {r.summary}")
        if explain and r.explanation:
            print(paint(f"         why: {r.explanation}", "DIM"))


def print_browser_checklist(host: str) -> None:
    print("\n" + paint("[ MANUAL CHECKLIST: VERIFY IN YOUR BROWSER ]", "BOLD"))
    steps = [
        f"Open https://{host} in Chrome / Edge / Firefox.",
        "Click the padlock / site-information icon left of the address bar.",
        "Choose 'Connection is secure'  ->  'Certificate is valid' (Firefox: 'More information').",
        "Compare 'Issued By' with the Issuer line above.",
        "Compare 'Valid from / to' with the dates above (browser shows LOCAL time).",
        "Open the 'Details' tab -> 'Subject Alternative Name' and compare with the SAN list.",
        "Tip: re-run with  --expect-issuer \"<name>\"  --expect-expiry YYYY-MM-DD  to auto-compare.",
    ]
    for number, text in enumerate(steps, 1):
        print(f"  [ ] {number}. {text}")



def _json_default(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.hex()
    raise TypeError(f"not serialisable: {type(value)}")


def build_json(fetch: FetchResult, details: Optional[CertDetails],
               results: List[CheckResult], verdict: str) -> dict:
    meta = asdict(fetch)
    for heavy in ("peer_cert_der", "chain_der", "peer_cert_dict"):
        meta.pop(heavy, None)
    return {"connection": meta,
            "certificate": asdict(details) if details else None,
            "checks": [asdict(r) for r in results],
            "verdict": verdict}


def inspect_target(host: str, port: int, args) -> Tuple[str, dict]:
    fetch = fetch_certificate(host, port, timeout=args.timeout, cafile=args.cafile)

    if args.json:
        pass                                     
    else:
        print_header(fetch)

    if fetch.connect_error and not fetch.peer_cert_der:
        if not args.json:
            print(paint(f"\n  [FAIL] Could not complete a TLS handshake: {fetch.connect_error}", FAIL))
            print("  Check the hostname, your internet connection, firewall/proxy and the port.")
        return FAIL, {"host": host, "error": fetch.connect_error, "verdict": FAIL}

    ssl_view = parse_stdlib_dict(fetch.peer_cert_dict)      
    x509_view = parse_der(fetch.peer_cert_der)              
    main_view = x509_view or ssl_view

    results = run_all_checks(fetch, ssl_view, x509_view, warn_days=args.warn_days)
    cross = cross_check_parsers(ssl_view, x509_view)
    browser = compare_with_browser(main_view, args.expect_issuer, args.expect_expiry) if main_view else []
    verdict = overall_verdict(results + [c for c in cross if c.status != INFO] + browser)

    if args.json:
        return verdict, build_json(fetch, main_view, results + cross + browser, verdict)

    print_connection(fetch)
    if main_view:
        print_certificate(main_view)
    if not HAS_CRYPTO:
        print(paint("\n  Note: install 'cryptography' (pip install cryptography) for key, "
                    "signature and chain details.", "INFO"))
    if args.chain:
        print_chain(parse_chain(fetch.chain_der))
    print_checks("CHECKS", results, explain=not args.brief)
    print_checks("INDEPENDENT VERIFICATION", cross + browser, explain=False)
    if args.checklist:
        print_browser_checklist(host)

    print("\n" + line("-"))
    print(f" VERDICT for {host}: {paint(verdict, verdict)}", end="")
    if verdict == PASS:
        print("  - identity proven, safe to trust this connection.")
    elif verdict == WARN:
        print("  - trusted, but review the warnings above.")
    else:
        print("  - DO NOT trust this connection (see failed checks).")
    print(line("-"))
    return verdict, build_json(fetch, main_view, results + cross + browser, verdict)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Inspect the TLS certificate of public HTTPS websites.",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=__doc__.split("Examples:")[1].rstrip() if "Examples:" in __doc__ else "")
    p.add_argument("targets", nargs="*", default=["www.google.com"],
                   help="hostnames or URLs (default: www.google.com)")
    p.add_argument("-p", "--port", type=int, default=443, help="port (default 443)")
    p.add_argument("-t", "--timeout", type=float, default=8.0, help="seconds (default 8)")
    p.add_argument("--cafile", help="custom CA bundle (PEM) instead of the system store")
    p.add_argument("--chain", action="store_true", help="show the certificate chain")
    p.add_argument("--brief", action="store_true", help="hide the 'why' explanations")
    p.add_argument("--checklist", action="store_true", help="print the manual browser checklist")
    p.add_argument("--warn-days", type=int, default=30, help="warn when expiring within N days")
    p.add_argument("--expect-issuer", help="issuer name you saw in the browser")
    p.add_argument("--expect-expiry", help="expiry date (YYYY-MM-DD) you saw in the browser")
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")
    p.add_argument("--save", metavar="FILE", help="also save the JSON report to FILE")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    verdicts, reports = [], []
    for raw in args.targets:
        try:
            host, port = parse_target(raw, args.port)
        except ValueError as err:
            print(paint(f"[FAIL] {err}", FAIL), file=sys.stderr)
            verdicts.append(FAIL)
            continue
        verdict, report = inspect_target(host, port, args)
        verdicts.append(verdict)
        reports.append(report)

    if args.json:
        print(json.dumps(reports if len(reports) != 1 else reports[0], indent=2, default=_json_default))
    if args.save:
        with open(args.save, "w", encoding="utf-8") as fh:
            json.dump(reports, fh, indent=2, default=_json_default)
        if not args.json:
            print(f"\nReport saved to {args.save}")
    return 1 if FAIL in verdicts else 0


if __name__ == "__main__":
    sys.exit(main())
