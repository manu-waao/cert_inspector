import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import List, Optional

try:                      
    import _ssl           
except ImportError:       
    _ssl = None


@dataclass
class FetchResult:
    host: str
    port: int
    ip_address: Optional[str] = None
    tls_version: Optional[str] = None
    cipher_name: Optional[str] = None
    cipher_bits: Optional[int] = None
    handshake_ms: Optional[float] = None
    peer_cert_dict: dict = field(default_factory=dict)
    peer_cert_der: Optional[bytes] = None
    chain_der: List[bytes] = field(default_factory=list)
    verified: bool = False
    verify_error: Optional[str] = None
    verify_code: Optional[int] = None
    connect_error: Optional[str] = None


def build_context(verify: bool = True, cafile: Optional[str] = None) -> ssl.SSLContext:
    if verify:
        ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False          
        ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2 
    return ctx


def _cert_object_to_der(cert_obj) -> Optional[bytes]:
    if isinstance(cert_obj, bytes):
        return cert_obj
    try:
        return cert_obj.public_bytes(_ssl.ENCODING_DER)
    except Exception:
        return None


def extract_chain(tls: ssl.SSLSocket) -> List[bytes]:
    holders = (tls, getattr(tls, "_sslobj", None))
    for holder in holders:
        if holder is None:
            continue
        for method in ("get_verified_chain", "get_unverified_chain"):
            func = getattr(holder, method, None)
            if func is None:
                continue
            try:
                raw = func()
            except Exception:
                continue
            ders = [d for d in (_cert_object_to_der(c) for c in (raw or [])) if d]
            if ders:
                return ders
    return []


def _handshake(host: str, port: int, timeout: float, ctx: ssl.SSLContext,
               result: FetchResult) -> None:
    started = time.perf_counter()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        result.ip_address = sock.getpeername()[0]
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            result.handshake_ms = round((time.perf_counter() - started) * 1000, 1)
            result.tls_version = tls.version()
            cipher = tls.cipher()                     
            if cipher:
                result.cipher_name, _, result.cipher_bits = cipher
            result.peer_cert_der = tls.getpeercert(binary_form=True)
            result.peer_cert_dict = tls.getpeercert() or {}  
            result.chain_der = extract_chain(tls)


def fetch_certificate(host: str, port: int = 443, timeout: float = 8.0, cafile: Optional[str] = None) -> FetchResult:
    result = FetchResult(host=host, port=port)
    try:
        _handshake(host, port, timeout, build_context(True, cafile), result)
        result.verified = True
        return result
    except ssl.SSLCertVerificationError as err:
        result.verified = False
        result.verify_error = err.verify_message or str(err)
        result.verify_code = err.verify_code
    except (ssl.SSLError, socket.timeout, OSError) as err:
        result.connect_error = f"{type(err).__name__}: {err}"
        return result

    try:
        _handshake(host, port, timeout, build_context(False), result)
    except (ssl.SSLError, socket.timeout, OSError) as err:
        result.connect_error = f"{type(err).__name__}: {err}"
    return result
