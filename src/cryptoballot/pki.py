"""Week 15: Mini PKI (X.509 certificates, CSR, CRL) built on the `cryptography` library.
Week 13: all identity keys are ECDSA on NIST P-256 (SECP256R1)."""
import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

UTC = datetime.timezone.utc


def now() -> datetime.datetime:
    return datetime.datetime.now(UTC)


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CryptoBallot"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def common_name(cert) -> str:
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def make_csr(key, cn: str):
    return x509.CertificateSigningRequestBuilder().subject_name(_name(cn)).sign(key, hashes.SHA256())


def not_after(cert):
    return getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=UTC)


def not_before(cert):
    return getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=UTC)


def fingerprint(cert) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def cert_to_pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def cert_from_pem(pem: str):
    return x509.load_pem_x509_certificate(pem.encode())


def key_to_pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def key_from_pem(pem: str):
    return serialization.load_pem_private_key(pem.encode(), password=None)


def pub_bytes(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


class CertificateAuthority:
    """A tiny root CA: self-signed certificate, signs CSRs, keeps a revocation list."""

    def __init__(self, cn="CryptoBallot Root CA", key=None, cert=None, revoked=None):
        self.revoked = dict(revoked or {})  # serial(int) -> iso datetime string
        if key is None:
            self.key = new_key()
            t = now()
            name = _name(cn)
            self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                         .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                         .not_valid_before(t - datetime.timedelta(minutes=1))
                         .not_valid_after(t + datetime.timedelta(days=3650))
                         .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                         .sign(self.key, hashes.SHA256()))
        else:
            self.key, self.cert = key, cert

    def issue(self, csr, days=365):
        if not csr.is_signature_valid:
            raise ValueError("CSR signature invalid (proof of possession failed)")
        t = now()
        return (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(self.cert.subject)
                .public_key(csr.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(t - datetime.timedelta(minutes=1))
                .not_valid_after(t + datetime.timedelta(days=days))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(self.key, hashes.SHA256()))

    def revoke(self, cert):
        self.revoked[cert.serial_number] = now().replace(microsecond=0).isoformat()

    def build_crl(self):
        t = now()
        b = (x509.CertificateRevocationListBuilder().issuer_name(self.cert.subject)
             .last_update(t).next_update(t + datetime.timedelta(days=7)))
        for serial, when in self.revoked.items():
            rc = (x509.RevokedCertificateBuilder().serial_number(serial)
                  .revocation_date(datetime.datetime.fromisoformat(when)).build())
            b = b.add_revoked_certificate(rc)
        return b.sign(private_key=self.key, algorithm=hashes.SHA256())


def validate_certificate(cert, ca_cert, crl=None, at=None):
    """Return (ok, reason). Checks issuer, signature, validity window and CRL."""
    at = at or now()
    try:
        if cert.issuer != ca_cert.subject:
            return False, "issuer is not the trusted CA"
        ca_cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                    ec.ECDSA(cert.signature_hash_algorithm))
    except InvalidSignature:
        return False, "certificate not signed by the trusted CA (forged / rogue CA)"
    except Exception as ex:
        return False, f"certificate unreadable ({type(ex).__name__})"
    if at < not_before(cert) or at > not_after(cert):
        return False, "certificate expired or not yet valid"
    if crl is not None:
        if not crl.is_signature_valid(ca_cert.public_key()):
            return False, "CRL signature invalid"
        if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
            return False, "certificate has been REVOKED (listed in CRL)"
    return True, "ok"
