import base64
import hashlib
import hmac
import os
import win32crypt


class DpapiHelper:
    """
    Windows Data Protection API (DPAPI) helper for hardware/user-credential backed
    encryption and salted password hashing.
    Matches Android SecurityKeyStoreHelper capabilities.
    """

    DESCRIPTION = "SafeNet Windows Security Protection"

    @classmethod
    def encrypt(cls, plaintext: str) -> str:
        """
        Encrypts plaintext string using Windows DPAPI (CryptProtectData).
        Returns base64 encoded ciphertext string.
        """
        if not plaintext:
            return ""
        data_bytes = plaintext.encode("utf-8")
        # CryptProtectData(data, description, optionalEntropy, reserved, promptStruct, flags)
        encrypted_bytes = win32crypt.CryptProtectData(
            data_bytes,
            cls.DESCRIPTION,
            None,
            None,
            None,
            0
        )
        return base64.b64encode(encrypted_bytes).decode("ascii")

    @classmethod
    def decrypt(cls, ciphertext_b64: str) -> str:
        """
        Decrypts base64 encoded ciphertext string using Windows DPAPI (CryptUnprotectData).
        """
        if not ciphertext_b64:
            return ""
        encrypted_bytes = base64.b64decode(ciphertext_b64.encode("ascii"))
        _, decrypted_bytes = win32crypt.CryptUnprotectData(
            encrypted_bytes,
            None,
            None,
            None,
            0
        )
        return decrypted_bytes.decode("utf-8")

    @staticmethod
    def hash_passcode(passcode: str) -> str:
        """
        Hashes a recovery passcode using SHA-256 with a 16-byte cryptographically secure random salt.
        Returns 'salt_hex:hash_hex' matching Android SafeNet.
        """
        salt = os.urandom(16)
        h = hashlib.sha256()
        h.update(salt)
        h.update(passcode.encode("utf-8"))
        digest = h.hexdigest()
        return f"{salt.hex()}:{digest}"

    @staticmethod
    def verify_passcode(input_passcode: str, stored_hash_with_salt: str) -> bool:
        """
        Verifies an input passcode against a stored salted hash using constant-time comparison.
        """
        if not stored_hash_with_salt or ":" not in stored_hash_with_salt:
            return False
        parts = stored_hash_with_salt.split(":")
        if len(parts) != 2:
            return False

        salt = bytes.fromhex(parts[0])
        expected_digest = parts[1]

        h = hashlib.sha256()
        h.update(salt)
        h.update(input_passcode.encode("utf-8"))
        computed_digest = h.hexdigest()

        return hmac.compare_digest(computed_digest.lower(), expected_digest.lower())
