import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID
    HAS_CRYPTO = True
except ImportError:      
    HAS_CRYPTO = False


@dataclass
class CertDetails:
    source: str = ""                       
    subject_cn: Optional[str] = None
    subject_org: Optional[str] = None
    issuer_cn: Optional[str] = None
    issuer_org: Optional[str] = None
    issuer_country: Optional[str] = None
    serial_number: Optional[str] = None
    version: Optional[int] = None
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    dns_names: List[str] = field(default_factory=list)
    ip_addresses: List[str] = field(default_factory=list)
    signature_algorithm: Optional[str] = None
    key_type: Optional[str] = None
    key_size: Optional[int] = None
    key_curve: Optional[str] = None
    sha256_fingerprint: Optional[str] = None
    is_ca: Optional[bool] = None
    self_signed: Optional[bool] = None
    key_usage: List[str] = field(default_factory=list)
    extended_key_usage: List[str] = field(default_factory=list)
    ocsp_urls: List[str] = field(default_factory=list)
    ca_issuer_urls: List[str] = field(default_factory=list)

    @property
    def issuer_display(self) -> str:
        return self.issuer_org or self.issuer_cn or "Unknown issuer"

def _flatten(rdn_sequence) -> dict:
    flat = {}
    for rdn in rdn_sequence or ():
        for key, value in rdn:
            flat.setdefault(key, value)
    return flat


def _ssl_time(text: Optional[str]) -> Optional[datetime]:
    if not text:
        return None
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(text), timezone.utc)


def parse_stdlib_dict(cert: dict) -> Optional[CertDetails]:
    if not cert:
        return None
    subject, issuer = _flatten(cert.get("subject")), _flatten(cert.get("issuer"))
    sans = cert.get("subjectAltName", ())
    return CertDetails(
        source="ssl module",
        subject_cn=subject.get("commonName"),
        subject_org=subject.get("organizationName"),
        issuer_cn=issuer.get("commonName"),
        issuer_org=issuer.get("organizationName"),
        issuer_country=issuer.get("countryName"),
        serial_number=cert.get("serialNumber"),
        version=cert.get("version"),
        not_before=_ssl_time(cert.get("notBefore")),
        not_after=_ssl_time(cert.get("notAfter")),
        dns_names=[v for k, v in sans if k == "DNS"],
        ip_addresses=[v for k, v in sans if k == "IP Address"],
        self_signed=(subject == issuer) if subject else None,
    )


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _name_attr(name, oid) -> Optional[str]:
    found = name.get_attributes_for_oid(oid)
    return found[0].value if found else None


def _describe_public_key(public_key):
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size, None
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "ECDSA", public_key.key_size, public_key.curve.name
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, None
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 456, None
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size, None
    return type(public_key).__name__, None, None


def _extension(cert, ext_class):
    try:
        return cert.extensions.get_extension_for_class(ext_class).value
    except x509.ExtensionNotFound:
        return None


def parse_der(der: bytes) -> Optional[CertDetails]:
    if not HAS_CRYPTO or not der:
        return None
    cert = x509.load_der_x509_certificate(der)
    key_type, key_size, curve = _describe_public_key(cert.public_key())

    details = CertDetails(
        source="cryptography (DER)",
        subject_cn=_name_attr(cert.subject, NameOID.COMMON_NAME),
        subject_org=_name_attr(cert.subject, NameOID.ORGANIZATION_NAME),
        issuer_cn=_name_attr(cert.issuer, NameOID.COMMON_NAME),
        issuer_org=_name_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        issuer_country=_name_attr(cert.issuer, NameOID.COUNTRY_NAME),
        serial_number=format(cert.serial_number, "X"),
        version=cert.version.value + 1,                     
        signature_algorithm=getattr(cert.signature_algorithm_oid, "_name",
                                    cert.signature_algorithm_oid.dotted_string),
        key_type=key_type, key_size=key_size, key_curve=curve,
        sha256_fingerprint=":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256())),
        self_signed=(cert.issuer == cert.subject),
    )
    nb = getattr(cert, "not_valid_before_utc", None) or _as_utc(cert.not_valid_before)
    na = getattr(cert, "not_valid_after_utc", None) or _as_utc(cert.not_valid_after)
    details.not_before, details.not_after = nb, na

    san = _extension(cert, x509.SubjectAlternativeName)
    if san is not None:
        details.dns_names = san.get_values_for_type(x509.DNSName)
        details.ip_addresses = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]

    basic = _extension(cert, x509.BasicConstraints)
    details.is_ca = basic.ca if basic is not None else False

    usage = _extension(cert, x509.KeyUsage)
    if usage is not None:
        names = ["digital_signature", "key_encipherment", "key_agreement",
                 "key_cert_sign", "crl_sign"]
        details.key_usage = [n for n in names if getattr(usage, n, False)]

    eku = _extension(cert, x509.ExtendedKeyUsage)
    if eku is not None:
        details.extended_key_usage = [getattr(o, "_name", o.dotted_string) for o in eku]

    aia = _extension(cert, x509.AuthorityInformationAccess)
    if aia is not None:
        for item in aia:
            if item.access_method == AuthorityInformationAccessOID.OCSP:
                details.ocsp_urls.append(item.access_location.value)
            elif item.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                details.ca_issuer_urls.append(item.access_location.value)
    return details


def parse_chain(chain_der: List[bytes]) -> List[CertDetails]:
    parsed = (parse_der(d) for d in chain_der)
    return [c for c in parsed if c is not None]
