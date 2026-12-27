"""Generate configuration profiles for Apple devices (iPhone, iPad and Mac) to join the Wi-Fi network."""

import plistlib
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from django.conf import settings

PEAP = 25


def is_configured():
    """
    Check whether we know enough about the network to generate a profile.

    It must identify the RADIUS server, either by its CA or by its name. Otherwise devices would ask the user whether to
    trust whichever server they find.
    """
    server = settings.RADIUS_CA_CERT_FILE if settings.APPLE_PROFILE_INCLUDE_CA else settings.RADIUS_SERVER_NAMES
    return bool(settings.WIFI_SSID and server)


def wifi_profile(username):
    """
    Return a .mobileconfig file that sets up the network, and trusts only our RADIUS server.

    It doesn't contain the password, because we don't know it. The device asks for it instead.

    See https://developer.apple.com/documentation/devicemanagement/wifi
    """
    ssid = settings.WIFI_SSID

    def payload_ids(name):
        # Always use the same IDs, so that installing a new profile replaces the old one:
        payload_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"wifi-portal:{ssid}:{username}:{name}")).upper()
        return {
            "PayloadIdentifier": f"wifi-portal.{payload_uuid}",
            "PayloadUUID": payload_uuid,
            "PayloadVersion": 1,
        }

    certs = []
    if settings.APPLE_PROFILE_INCLUDE_CA:
        certs = x509.load_pem_x509_certificates(Path(settings.RADIUS_CA_CERT_FILE).read_bytes())
    cert_payloads = []
    for index, cert in enumerate(certs):
        names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        is_root = cert.subject == cert.issuer
        cert_payloads.append({
            **payload_ids(f"ca-{index}"),
            "PayloadType": "com.apple.security.root" if is_root else "com.apple.security.pkcs1",
            "PayloadDisplayName": names[0].value if names else "RADIUS server CA",
            "PayloadContent": cert.public_bytes(Encoding.DER),
        })

    eap = {
        "AcceptEAPTypes": [PEAP],
        "UserName": username,
    }
    if cert_payloads:
        eap["PayloadCertificateAnchorUUID"] = [payload["PayloadUUID"] for payload in cert_payloads]
    if settings.RADIUS_SERVER_NAMES:
        eap["TLSTrustedServerNames"] = settings.RADIUS_SERVER_NAMES

    wifi_payload = {
        **payload_ids("wifi"),
        "PayloadType": "com.apple.wifi.managed",
        "PayloadDisplayName": f"Wi-Fi ({ssid})",
        "SSID_STR": ssid,
        "AutoJoin": True,
        "EncryptionType": "WPA2",  # also allows WPA3
        "EAPClientConfiguration": eap,
    }
    return plistlib.dumps({
        **payload_ids("profile"),
        "PayloadType": "Configuration",
        "PayloadDisplayName": settings.WIFI_NETWORK_NAME,
        "PayloadDescription": f"Connects to {ssid} as {username}.",
        "PayloadContent": [*cert_payloads, wifi_payload],
    })
