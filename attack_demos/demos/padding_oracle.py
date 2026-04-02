

import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


BLOCK_SIZE = 16


def pkcs7_pad(data):
    """Apply PKCS7 padding."""
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data):
    """Remove PKCS7 padding. Returns None if padding is invalid."""
    if not data or len(data) % BLOCK_SIZE != 0:
        return None
    pad_byte = data[-1]
    if pad_byte < 1 or pad_byte > BLOCK_SIZE:
        return None
    # check all padding bytes are correct
    for i in range(pad_byte):
        if data[-(i + 1)] != pad_byte:
            return None
    return data[:-pad_byte]


# ─────────────────────────────────────────────
#  Vulnerable Server (leaks padding validity)
# ─────────────────────────────────────────────

class VulnerableServer:
   

    def __init__(self):
        self.key = os.urandom(16)
        self.iv = os.urandom(16)

    def encrypt(self, plaintext):
        """Encrypt a plaintext message. Returns (iv, ciphertext)."""
        padded = pkcs7_pad(plaintext.encode("utf-8"))
        cipher = Cipher(algorithms.AES(self.key), modes.CBC(self.iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
        return self.iv, ciphertext

    def check_padding(self, iv, ciphertext):
        
        cipher = Cipher(algorithms.AES(self.key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        return pkcs7_unpad(plaintext) is not None


def padding_oracle_attack(server, iv, ciphertext):
    
    blocks = [iv]
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        blocks.append(ciphertext[i:i + BLOCK_SIZE])

    recovered = b""
    steps = []

    # attack each block (skip the IV block)
    for block_idx in range(1, len(blocks)):
        prev_block = bytearray(blocks[block_idx - 1])
        current_block = blocks[block_idx]

        # intermediate values — what comes out of the block cipher
        # before the CBC XOR
        intermediate = [0] * BLOCK_SIZE
        recovered_block = bytearray(BLOCK_SIZE)

        # recover each byte, starting from the last (padding position)
        for byte_pos in range(BLOCK_SIZE - 1, -1, -1):
            padding_value = BLOCK_SIZE - byte_pos  # target padding byte

            # set up the modified previous block so that bytes we already
            # know will decrypt to the target padding value
            modified_prev = bytearray(prev_block)
            for k in range(byte_pos + 1, BLOCK_SIZE):
                modified_prev[k] = intermediate[k] ^ padding_value

            # try all 256 possible values for the target byte
            found = False
            for guess in range(256):
                modified_prev[byte_pos] = guess

                if server.check_padding(bytes(modified_prev), current_block):
                    # edge case: when byte_pos is the last byte, we might
                    # get a false positive from valid padding like 0x02 0x02
                    # — flip an earlier byte to check
                    if byte_pos == BLOCK_SIZE - 1:
                        check_prev = bytearray(modified_prev)
                        check_prev[byte_pos - 1] ^= 1
                        if not server.check_padding(bytes(check_prev), current_block):
                            continue

                    intermediate[byte_pos] = guess ^ padding_value
                    recovered_block[byte_pos] = intermediate[byte_pos] ^ prev_block[byte_pos]
                    found = True

                    steps.append({
                        "block": block_idx,
                        "byte": byte_pos,
                        "guess": guess,
                        "recovered_byte": chr(recovered_block[byte_pos])
                            if 32 <= recovered_block[byte_pos] < 127 else f"0x{recovered_block[byte_pos]:02x}",
                        "queries": guess + 1  # how many tries it took
                    })
                    break

            if not found:
                steps.append({
                    "block": block_idx,
                    "byte": byte_pos,
                    "error": "Could not find valid padding"
                })

        recovered += bytes(recovered_block)

    # strip PKCS7 padding from result
    plaintext = pkcs7_unpad(recovered)
    if plaintext is None:
        plaintext = recovered  # return raw if unpadding fails

    return plaintext, steps


# ─────────────────────────────────────────────
#  Secure version using AEAD (no oracle possible)
# ─────────────────────────────────────────────

class SecureServer:
   

    def __init__(self):
        self.key = os.urandom(16)

    def encrypt(self, plaintext):
        aesgcm = AESGCM(self.key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        return nonce, ciphertext

    def decrypt(self, nonce, ciphertext):
        """Decrypt — returns plaintext or None if tampered."""
        aesgcm = AESGCM(self.key)
        try:
            return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")
        except Exception:
            return None

    def is_tamper_proof(self, nonce, ciphertext):
        """Try to decrypt modified ciphertext — should always fail."""
        modified = bytearray(ciphertext)
        modified[0] ^= 1  # flip one bit
        aesgcm = AESGCM(self.key)
        try:
            aesgcm.decrypt(nonce, bytes(modified), None)
            return False  # this should not happen
        except Exception:
            return True  # authentication failed, as expected


def run_padding_oracle_demo(plaintext="This is a secret message!"):
    
    # --- Vulnerable version ---
    vuln_server = VulnerableServer()
    iv, ciphertext = vuln_server.encrypt(plaintext)

    recovered, steps = padding_oracle_attack(vuln_server, iv, ciphertext)

    if isinstance(recovered, bytes):
        recovered_str = recovered.decode("utf-8", errors="replace")
    else:
        recovered_str = str(recovered)

    # --- Secure version ---
    secure = SecureServer()
    nonce, secure_ct = secure.encrypt(plaintext)
    decrypted = secure.decrypt(nonce, secure_ct)
    tamper_blocked = secure.is_tamper_proof(nonce, secure_ct)

    total_queries = sum(s.get("queries", 0) for s in steps)

    return {
        "original_plaintext": plaintext,
        "ciphertext_hex": ciphertext.hex(),
        "recovered_plaintext": recovered_str,
        "attack_succeeded": recovered_str.strip() == plaintext or plaintext in recovered_str,
        "total_oracle_queries": total_queries,
        "num_blocks_attacked": max((s.get("block", 0) for s in steps), default=0),
        "attack_steps": steps,
        "secure_decrypted": decrypted,
        "secure_tamper_blocked": tamper_blocked,
    }


if __name__ == "__main__":
    print("Running Padding Oracle Attack Demo...")
    print("=" * 50)

    result = run_padding_oracle_demo("Attack at dawn! Meet at point B.")

    print(f"\nOriginal:  '{result['original_plaintext']}'")
    print(f"Recovered: '{result['recovered_plaintext']}'")
    print(f"Attack succeeded: {result['attack_succeeded']}")
    print(f"Oracle queries needed: {result['total_oracle_queries']}")
    print(f"\nSecure version (AES-GCM):")
    print(f"  Decrypted correctly: {result['secure_decrypted'] == result['original_plaintext']}")
    print(f"  Tamper detected: {result['secure_tamper_blocked']}")
