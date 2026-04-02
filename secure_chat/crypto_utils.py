

import os
import json
import logging
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger("crypto_utils")


# ─────────────────────────────────────────────
#  ECDH Key Exchange
# ─────────────────────────────────────────────

def generate_ecdh_keypair():
   
    private_key = ec.generate_private_key(ec.SECP384R1())
    public_key_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_key, public_key_bytes


def derive_shared_secret(private_key, peer_public_key_bytes):
  
    peer_public_key = serialization.load_pem_public_key(peer_public_key_bytes)
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)

    # HKDF extract-and-expand to get a clean 32-byte key
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,  # in a production system you'd want a proper salt
        info=b"secure-chat-session-key-v1",
    ).derive(shared_secret)

    logger.info("Session key derived via HKDF (SHA-256, 32 bytes)")
    return derived_key


# ─────────────────────────────────────────────
#  AES-256-GCM Authenticated Encryption
# ─────────────────────────────────────────────

def encrypt_message(key, plaintext):
    
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # 96-bit nonce, standard for GCM
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)

    return {
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex()
    }


def decrypt_message(key, nonce_hex, ciphertext_hex):
   
    aesgcm = AESGCM(key)
    nonce = bytes.fromhex(nonce_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")


# ─────────────────────────────────────────────
#  RSA Digital Signatures
# ─────────────────────────────────────────────

def generate_rsa_keypair():
    
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_key, public_key_bytes


def sign_message(private_key, message_bytes):
  
    signature = private_key.sign(
        message_bytes,
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature


def verify_signature(public_key_bytes, message_bytes, signature):
   
    from cryptography.exceptions import InvalidSignature
    public_key = serialization.load_pem_public_key(public_key_bytes)
    try:
        public_key.verify(
            signature,
            message_bytes,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        logger.warning("Signature verification FAILED — possible tampering")
        return False


# ─────────────────────────────────────────────
#  Wire Protocol Helpers
# ─────────────────────────────────────────────

def pack_message(data_dict):
    """Serialize a message dict to bytes for sending over the socket."""
    return json.dumps(data_dict).encode("utf-8")


def unpack_message(raw_bytes):
    """Deserialize bytes received from the socket back into a dict."""
    return json.loads(raw_bytes.decode("utf-8"))
