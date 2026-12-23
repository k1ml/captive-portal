"""Issue X.509 client certificates for 802.1X (EAP-TLS)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.conf import settings

from portal.models import IssuedCertificate


def is_configured():
    """Check whether we have a CA to issue certificates with."""
    return bool(settings.WIFI_CA_CERT_FILE and settings.WIFI_CA_KEY_FILE)


def load_ca():
    """Load the CA certificate and private key."""
    password = settings.WIFI_CA_KEY_PASSWORD
    cert = x509.load_pem_x509_certificate(Path(settings.WIFI_CA_CERT_FILE).read_bytes())
    key = serialization.load_pem_private_key(
        Path(settings.WIFI_CA_KEY_FILE).read_bytes(),
        password.encode() if password else None,
    )
    return cert, key


def issue_certificate(user, common_name, passphrase):
    """
    Generate a private key and certificate for a user, and record its serial number.

    Returns a PKCS#12 file, encrypted with the passphrase. The private key is not kept.
    """
    ca_cert, ca_key = load_ca()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    # A certificate can't outlive its issuer:
    expires = min(now + timedelta(days=settings.WIFI_CERT_VALID_DAYS), ca_cert.not_valid_after_utc)

    cert = (
        x509
        .CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))  # allow for clock skew
        .not_valid_after(expires)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(common_name)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    # Some operating systems can't import PKCS#12 files that use modern (AES) encryption. 3DES is acceptable here
    # because the passphrase is long and random.
    encryption = (
        serialization.PrivateFormat.PKCS12
        .encryption_builder()
        .kdf_rounds(50000)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(passphrase.encode())
    )
    bundle = pkcs12.serialize_key_and_certificates(common_name.encode(), key, cert, [ca_cert], encryption)

    IssuedCertificate.objects.create(
        user=user,
        common_name=common_name,
        serial_number=f"{cert.serial_number:x}",
        datetime_expires=expires,
    )
    return bundle
