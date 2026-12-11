
import hashlib
import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptoManager:
    """
    NetGuard cryptographic security module.

    Features:
    1. SHA-256 hashing
    2. AES-256-GCM encryption
    3. AES-GCM authenticated decryption
    4. Data integrity verification
    5. Tampering detection demonstration
    """

    def __init__(self):

        self.key_size = 32
        self.nonce_size = 12

    # -----------------------------------
    # SHA-256 HASHING
    # -----------------------------------

    def calculate_sha256(self, data):

        if isinstance(data, str):
            data = data.encode("utf-8")

        if not isinstance(data, bytes):
            raise TypeError("Input must be text or bytes.")

        return hashlib.sha256(data).hexdigest()

    # -----------------------------------
    # INTEGRITY VERIFICATION
    # -----------------------------------

    def verify_integrity(self, original_hash, received_data):

        received_hash = self.calculate_sha256(received_data)

        return secrets.compare_digest(
            original_hash,
            received_hash
        )

    # -----------------------------------
    # AES-256 KEY GENERATION
    # -----------------------------------

    def generate_key(self):

        return AESGCM.generate_key(bit_length=256)

    # -----------------------------------
    # AES-GCM ENCRYPTION
    # -----------------------------------

    def encrypt_data(self, plaintext, key):

        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")

        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be text or bytes.")

        if not isinstance(key, bytes) or len(key) != self.key_size:
            raise ValueError("AES-256 requires a 32-byte key.")

        nonce = os.urandom(self.nonce_size)

        aes = AESGCM(key)

        ciphertext = aes.encrypt(
            nonce,
            plaintext,
            None
        )

        return {
            "nonce": nonce,
            "ciphertext": ciphertext
        }

    # -----------------------------------
    # AES-GCM DECRYPTION
    # -----------------------------------

    def decrypt_data(self, ciphertext, nonce, key):

        if not isinstance(key, bytes) or len(key) != self.key_size:
            raise ValueError("AES-256 requires a 32-byte key.")

        if not isinstance(nonce, bytes) or len(nonce) != self.nonce_size:
            raise ValueError("AES-GCM requires a 12-byte nonce.")

        aes = AESGCM(key)

        plaintext = aes.decrypt(
            nonce,
            ciphertext,
            None
        )

        return plaintext.decode("utf-8")

    # -----------------------------------
    # TAMPERING DETECTION DEMONSTRATION
    # -----------------------------------

    def demonstrate_tampering_detection(self):

        key = self.generate_key()

        original_message = "NetGuard confidential security message."

        encrypted = self.encrypt_data(
            original_message,
            key
        )

        # Successful decryption
        decrypted = self.decrypt_data(
            encrypted["ciphertext"],
            encrypted["nonce"],
            key
        )

        # Change one byte in the ciphertext
        modified_ciphertext = bytearray(
            encrypted["ciphertext"]
        )

        modified_ciphertext[0] ^= 1

        tampering_detected = False

        try:

            self.decrypt_data(
                bytes(modified_ciphertext),
                encrypted["nonce"],
                key
            )

        except Exception:

            tampering_detected = True

        return {
            "original_message": original_message,
            "decrypted_message": decrypted,
            "successful_decryption": (
                original_message == decrypted
            ),
            "tampering_detected": tampering_detected
        }

    # -----------------------------------
    # FILE HASHING
    # -----------------------------------

    def calculate_file_hash(self, file_path):

        sha256 = hashlib.sha256()

        with open(file_path, "rb") as file:

            while True:

                chunk = file.read(8192)

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    # -----------------------------------
    # MODULE SUMMARY
    # -----------------------------------

    def get_summary(self):

        return {
            "hashing": "SHA-256",
            "encryption": "AES-256-GCM",
            "key_size": "256 bits",
            "nonce_size": "96 bits",
            "integrity_protection": True,
            "tampering_detection": True
        }


if __name__ == "__main__":

    crypto = CryptoManager()

    print("=" * 55)
    print("       NETGUARD CRYPTOGRAPHIC SECURITY")
    print("=" * 55)

    # SHA-256 test
    print("\n1. SHA-256 HASHING")

    message = "NetGuard Cybersecurity Project"

    original_hash = crypto.calculate_sha256(message)

    print("Original message:", message)
    print("SHA-256:", original_hash)

    # Integrity test
    print("\n2. DATA INTEGRITY VERIFICATION")

    valid_result = crypto.verify_integrity(
        original_hash,
        message
    )

    invalid_result = crypto.verify_integrity(
        original_hash,
        "Modified NetGuard message"
    )

    print("Original data integrity:", valid_result)
    print("Modified data integrity:", invalid_result)

    # AES encryption test
    print("\n3. AES-256-GCM ENCRYPTION")

    key = crypto.generate_key()

    encrypted = crypto.encrypt_data(
        message,
        key
    )

    print("Encryption algorithm: AES-256-GCM")
    print("Encrypted data:", encrypted["ciphertext"].hex())

    decrypted = crypto.decrypt_data(
        encrypted["ciphertext"],
        encrypted["nonce"],
        key
    )

    print("Decrypted message:", decrypted)
    print("Encryption test:", decrypted == message)

    # Tampering test
    print("\n4. TAMPERING DETECTION")

    result = crypto.demonstrate_tampering_detection()

    print(
        "Successful decryption:",
        result["successful_decryption"]
    )

    print(
        "Tampering detected:",
        result["tampering_detected"]
    )

    print("\n" + "=" * 55)
    print("Cryptographic security module completed successfully.")
