"""Generate QR codes for joining the Wi-Fi network."""

import re

import segno


def wifi_payload(ssid, username, password):
    """
    Encode the network details in the format that phones expect.

    See https://github.com/zxing/zxing/wiki/Barcode-Contents#wi-fi-network-config-android-ios-11
    """
    fields = {
        "T": "WPA2-EAP",
        "S": ssid,
        "E": "PEAP",
        "PH2": "MSCHAPV2",
        "I": username,
        "P": password,
    }
    return "WIFI:" + "".join(f"{k}:{re.sub(r'([\\;,:"])', r'\\\1', v)};" for k, v in fields.items()) + ";"


def wifi_qr_svg(ssid, username, password):
    """Return a QR code as an SVG element, to embed in a page. It contains the password, so it must not be cached."""
    code = segno.make(wifi_payload(ssid, username, password), encoding="utf-8", micro=False)
    return code.svg_inline(scale=5, light="white")
