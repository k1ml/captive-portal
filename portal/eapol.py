"""Test credentials against the real RADIUS server, by running eapol_test (from wpa_supplicant)."""

import enum
import logging
import re
import socket
import subprocess
import tempfile
from pathlib import Path

from django.conf import settings

# How many seconds to wait for the whole login, and then for eapol_test itself. Both must be less than gunicorn's worker
# timeout, which is 30 by default:
LOGIN_TIMEOUT = 10
PROCESS_TIMEOUT = 15

logger = logging.getLogger(__name__)


class Result(enum.Enum):
    """The result of a test."""

    ACCEPTED = enum.auto()
    REJECTED = enum.auto()
    UNTRUSTED_SERVER = enum.auto()  # we refused to log in, because of the server's certificate
    NO_RESPONSE = enum.auto()
    ERROR = enum.auto()  # we couldn't run the test properly. The reason is in the log


def is_configured():
    """Check whether we know how to connect to the RADIUS server."""
    return bool(settings.RADIUS_HOST and settings.RADIUS_SECRET)


def test_password(username, password):
    """Try to log in with a password (PEAP/MSCHAPv2)."""
    return run({
        "eap": "PEAP",
        "identity": quote(username),
        "password": quote(password),
        "phase2": quote("auth=MSCHAPV2"),
    })


def test_certificate(username, bundle, passphrase):
    """Try to log in with a certificate and private key (EAP-TLS), from the contents of a PKCS#12 file."""
    with tempfile.TemporaryDirectory() as directory:  # which only we can read
        path = Path(directory, "client.p12")
        path.write_bytes(bundle)
        return run({
            "eap": "TLS",
            "identity": quote(username),
            "private_key": quote(str(path)),
            "private_key_passwd": quote(passphrase),
        })


# Stop pytest from thinking that these are tests, if they are imported into a test module:
test_password.__test__ = test_certificate.__test__ = False


def quote(value):
    """Encode a string for the configuration file, as hex so that it can't contain any special characters."""
    return value.encode().hex()


def server_checks():
    """Return the settings to check the server's certificate, as users' devices should do."""
    if not settings.RADIUS_CA_CERT_FILE:
        return {}
    checks = {"ca_cert": quote(str(Path(settings.RADIUS_CA_CERT_FILE).resolve(strict=True)))}
    names = settings.RADIUS_SERVER_NAMES
    if any(name.startswith("*.") for name in names):  # only domain_suffix_match can do wildcards
        checks["domain_suffix_match"] = quote(";".join(name.removeprefix("*.") for name in names))
    elif names:
        checks["domain_match"] = quote(";".join(names))
    return checks


def run(network):
    """Run eapol_test with some network settings, and return the Result."""
    try:
        network = {"key_mgmt": "IEEE8021X", "eapol_flags": "0", **network, **server_checks()}
        lines = "".join(f"    {name}={value}\n" for name, value in network.items())
        # Only we can read this file, and it's deleted afterwards:
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as config:
            config.write(f"network={{\n{lines}}}\n")
            config.flush()
            process = subprocess.run(
                [
                    "eapol_test",
                    f"-c{config.name}",
                    f"-a{socket.gethostbyname(settings.RADIUS_HOST)}",  # it only accepts IPv4 addresses
                    f"-p{settings.RADIUS_PORT}",
                    f"-s{settings.RADIUS_SECRET}",  # there's no other way to give it the secret
                    f"-t{LOGIN_TIMEOUT}",
                    "-N6:d:2",  # Service-Type = Framed-User, like an access point
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=PROCESS_TIMEOUT,
                check=False,
            )
    except subprocess.TimeoutExpired:  # don't log the exception, because it contains the secret
        logger.error("eapol_test didn't finish within %s seconds", PROCESS_TIMEOUT)
        return Result.ERROR
    except OSError as exc:  # e.g. eapol_test or the CA file is missing, or the hostname is wrong
        logger.error("Failed to run eapol_test: %s", exc)
        return Result.ERROR
    return parse_result(process.returncode, process.stdout)


def parse_result(status, output):
    """
    Work out what happened. Never log or show the whole output, because it contains the user's password.

    The exit status only tells us whether it succeeded, because it's normally the same for every kind of failure.
    """
    if status == 0:
        return Result.ACCEPTED
    # The server also rejects us in this case, because we don't finish logging in:
    if match := re.search(r"CTRL-EVENT-EAP-TLS-CERT-ERROR .*", output):
        logger.warning("The RADIUS server's certificate is not trusted: %s", match[0])
        return Result.UNTRUSTED_SERVER
    if "(Access-Reject)" in output:
        return Result.REJECTED
    if "EAPOL test timed out" in output:
        return Result.NO_RESPONSE
    logger.error("eapol_test failed with status %s", status)
    return Result.ERROR
