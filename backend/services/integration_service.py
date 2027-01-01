"""Encrypted credential storage and guarded outbound integration checks."""

import http.client
import ipaddress
import hashlib
import json
import os
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

from cryptography.fernet import Fernet, InvalidToken


def _cipher():
    key = os.environ.get("THREATLENS_INTEGRATION_ENCRYPTION_KEY", "")
    if not key:
        raise RuntimeError(
            "Set THREATLENS_INTEGRATION_ENCRYPTION_KEY before storing integration credentials"
        )
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as error:
        raise RuntimeError(
            "THREATLENS_INTEGRATION_ENCRYPTION_KEY must be a valid Fernet key"
        ) from error


def encrypt_credential(value):
    return _cipher().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_credential(value):
    try:
        return _cipher().decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeEncodeError) as error:
        raise RuntimeError("Unable to decrypt the stored integration credential") from error


def public_integration(integration):
    result = {
        key: value
        for key, value in integration.items()
        if key not in {"credential_ciphertext", "configuration_fingerprint"}
    }
    result["has_credential"] = bool(integration.get("credential_ciphertext"))
    last_test = integration.get("last_test") or {}
    current_fingerprint = integration_configuration_fingerprint(integration)
    verified = (
        integration.get("enabled", True)
        and bool(integration.get("endpoint"))
        and last_test.get("success") is True
        and last_test.get("configuration_fingerprint") == current_fingerprint
    )
    if not integration.get("enabled", True):
        result["connection_status"] = "Disabled"
    elif verified:
        result["connection_status"] = "Verified"
    elif not integration.get("endpoint"):
        result["connection_status"] = "Not configured"
    else:
        result["connection_status"] = "Unverified"
    if isinstance(last_test, dict):
        result["last_test"] = {
            key: value
            for key, value in last_test.items()
            if key != "configuration_fingerprint"
        }
    return result


def integration_configuration_fingerprint(integration):
    configuration = {
        "endpoint": integration.get("endpoint", ""),
        "credential_ciphertext": integration.get("credential_ciphertext", ""),
    }
    encoded = json.dumps(configuration, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def validate_integration_endpoint(endpoint):
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
    ):
        raise ValueError("Integration endpoint must be an HTTPS URL on port 443")
    return parsed


class _ValidatedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        super().connect()
        peer_address = self.sock.getpeername()[0]
        if not ipaddress.ip_address(peer_address).is_global:
            self.close()
            raise OSError("Integration endpoint resolved to a non-public address")


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self,
        _request,
        _file_pointer,
        _code,
        _message,
        _headers,
        _url,
    ):
        return None


class _ValidatedHTTPSHandler(HTTPSHandler):
    def https_open(self, request):
        return self.do_open(
            _ValidatedHTTPSConnection,
            request,
            context=self._context,
            check_hostname=self._check_hostname,
        )


def test_integration_connection(integration):
    endpoint = integration.get("endpoint", "")
    validate_integration_endpoint(endpoint)

    headers = {"Accept": "application/json"}
    encrypted_credential = integration.get("credential_ciphertext")
    if encrypted_credential:
        headers["Authorization"] = (
            "Bearer " + decrypt_credential(encrypted_credential)
        )

    opener = build_opener(
        _ValidatedHTTPSHandler(context=ssl.create_default_context()),
        _NoRedirectHandler(),
    )
    request = Request(endpoint, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=8) as response:
            status = response.status
    except HTTPError as error:
        status = error.code
    except (URLError, OSError, ValueError, ssl.SSLError) as error:
        return {
            "success": False,
            "status_code": None,
            "message": f"Connection failed: {type(error).__name__}",
        }

    return {
        "success": 200 <= status < 300,
        "status_code": status,
        "message": (
            "Endpoint responded successfully"
            if 200 <= status < 300
            else f"Endpoint returned HTTP {status}"
        ),
    }
