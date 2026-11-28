"""Keyward client SDK for Python 3.9+.

    pip install requests cryptography

Only PUBLIC values go in your application: the app id and the Ed25519 public
key. Every response is signature-checked, so a fake server cannot fake success.
"""
import base64
import json
import os
import time

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class KeywardError(Exception):
    def __init__(self, code, message, data=None, verified=False):
        super().__init__(message)
        self.code = code
        self.data = data
        self.verified = verified  # False when the error response carried no valid signature


class Keyward:
    def __init__(self, base_url, app_id, public_key, version, integrity=None, timeout=15):
        self.base_url = base_url.rstrip("/")
        self.app_id = app_id
        self.version = version
        self.integrity = integrity
        self.timeout = timeout
        self.session_token = None
        self._key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key))

    def call(self, op, **fields):
        nonce = os.urandom(16).hex()
        body = {"app_id": self.app_id, "timestamp": int(time.time()), "nonce": nonce}
        if self.session_token:
            body["session_token"] = self.session_token
        body.update({k: v for k, v in fields.items() if v is not None})
        res = requests.post(f"{self.base_url}/api/v1/client/{op}", json=body, timeout=self.timeout)
        raw = res.content
        verified = False
        signature = res.headers.get("X-Signature")
        if signature:
            try:
                self._key.verify(base64.b64decode(signature), raw)
                verified = True
            except (InvalidSignature, ValueError):
                verified = False
        try:
            data = json.loads(raw)
        except ValueError:
            raise KeywardError("BAD_RESPONSE", "Server returned a malformed response")
        # A response only counts if it is signed by the server AND answers this exact request.
        if verified and data.get("nonce") != nonce:
            verified = False
        if data.get("success") and not verified:
            raise KeywardError("SIGNATURE_INVALID", "Response signature check failed - do not trust this server")
        if not data.get("success"):
            raise KeywardError(data.get("code", "ERROR"), data.get("message", "Request failed"), data.get("data"), verified)
        return data.get("data")

    def init(self):
        data = self.call("init", version=self.version, integrity=self.integrity)
        self.session_token = data["session_token"]
        return data

    def license(self, license_key, hwid=None):
        return self.call("license", license_key=license_key, hwid=hwid)

    def register(self, username, password, license_key, hwid=None):
        return self.call("register", username=username, password=password, license_key=license_key, hwid=hwid)

    def login(self, username, password, hwid=None):
        return self.call("login", username=username, password=password, hwid=hwid)

    def redeem(self, username, password, license_key):
        return self.call("redeem", username=username, password=password, license_key=license_key)

    def check(self):
        """Heartbeat - call periodically; raises KeywardError when the licence is no longer valid."""
        return self.call("check")

    def logout(self):
        result = self.call("logout")
        self.session_token = None
        return result
