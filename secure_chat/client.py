

import socket
import threading
import json
import logging
import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secure_chat.crypto_utils import (
    generate_ecdh_keypair,
    derive_shared_secret,
    generate_rsa_keypair,
    encrypt_message,
    decrypt_message,
    sign_message,
    verify_signature,
)

LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(os.path.join(LOG_DIR, "client.log")),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("client")

MAX_MSG_SIZE = 65536


def recv_json(sock):
    """Receive a length-prefixed JSON message."""
    length_bytes = b""
    while len(length_bytes) < 4:
        chunk = sock.recv(4 - len(length_bytes))
        if not chunk:
            raise ConnectionError("Connection closed")
        length_bytes += chunk

    msg_len = int.from_bytes(length_bytes, "big")
    if msg_len > MAX_MSG_SIZE:
        raise ValueError(f"Message too large: {msg_len}")

    data = b""
    while len(data) < msg_len:
        chunk = sock.recv(min(4096, msg_len - len(data)))
        if not chunk:
            raise ConnectionError("Connection closed")
        data += chunk

    return json.loads(data.decode("utf-8"))


def send_json(sock, obj):
    """Send a length-prefixed JSON message."""
    payload = json.dumps(obj).encode("utf-8")
    sock.sendall(len(payload).to_bytes(4, "big") + payload)


class SecureChatClient:
    """Client that connects to the secure chat server."""

    def __init__(self, host="127.0.0.1", port=5555, nickname="user"):
        self.host = host
        self.port = port
        self.nickname = nickname
        self.sock = None
        self.session_key = None
        self.rsa_private = None
        self.rsa_public_bytes = None
        self.peer_rsa_pub = None
        self.running = False

    def connect_and_handshake(self):
        """Connect to server and perform the cryptographic handshake."""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.host, self.port))
        logger.info(f"Connected to {self.host}:{self.port}")

        # Step 1: receive server's ECDH public key
        msg = recv_json(self.sock)
        if msg["type"] != "ecdh_pubkey":
            raise ValueError(f"Expected ecdh_pubkey, got {msg['type']}")
        server_ecdh_pub = msg["key"].encode("utf-8")
        logger.info("Received server's ECDH public key")

        # generate our own ECDH keypair and send it
        ecdh_private, ecdh_pub_bytes = generate_ecdh_keypair()
        send_json(self.sock, {
            "type": "ecdh_pubkey",
            "key": ecdh_pub_bytes.decode("utf-8")
        })
        logger.info("Sent our ECDH public key")

        # Step 2: derive session key
        self.session_key = derive_shared_secret(ecdh_private, server_ecdh_pub)
        logger.info("Session key derived successfully")

        # Step 3: RSA key exchange
        msg = recv_json(self.sock)
        if msg["type"] != "rsa_pubkey":
            raise ValueError(f"Expected rsa_pubkey, got {msg['type']}")
        self.peer_rsa_pub = msg["key"].encode("utf-8")
        logger.info("Received server's RSA public key")

        self.rsa_private, self.rsa_public_bytes = generate_rsa_keypair()
        send_json(self.sock, {
            "type": "rsa_pubkey",
            "key": self.rsa_public_bytes.decode("utf-8")
        })
        logger.info("Sent our RSA public key")

        # send nickname
        send_json(self.sock, {
            "type": "nickname",
            "name": self.nickname
        })

        self.running = True
        logger.info(f"Handshake complete — secure channel established as '{self.nickname}'")

    def send_encrypted(self, plaintext):
        encrypted = encrypt_message(self.session_key, plaintext)
        sig_data = (encrypted["nonce"] + encrypted["ciphertext"]).encode("utf-8")
        signature = sign_message(self.rsa_private, sig_data)

        send_json(self.sock, {
            "type": "message",
            "nonce": encrypted["nonce"],
            "ciphertext": encrypted["ciphertext"],
            "signature": signature.hex()
        })

    def receive_loop(self):
        while self.running:
            try:
                msg = recv_json(self.sock)
                if msg["type"] == "message":
                    # verify signature
                    sig_data = (msg["nonce"] + msg["ciphertext"]).encode("utf-8")
                    signature = bytes.fromhex(msg["signature"])

                    if not verify_signature(self.peer_rsa_pub, sig_data, signature):
                        print("\n[!] WARNING: Received message with INVALID signature!")
                        continue

                    plaintext = decrypt_message(self.session_key, msg["nonce"], msg["ciphertext"])
                    print(f"\n{plaintext}")
                    print("You: ", end="", flush=True)
                elif msg["type"] == "disconnect":
                    print("\n[Server disconnected]")
                    self.running = False
                    break
            except ConnectionError:
                if self.running:
                    print("\n[Lost connection to server]")
                self.running = False
                break
            except Exception as e:
                if self.running:
                    logger.error(f"Receive error: {e}")
                break

    def run(self):
        try:
            self.connect_and_handshake()
        except Exception as e:
            print(f"Failed to connect: {e}")
            return

        print(f"\n{'='*50}")
        print(f"  Secure Chat — Connected as '{self.nickname}'")
        print(f"  Encryption: AES-256-GCM | Signatures: RSA-PSS")
        print(f"  Key Exchange: ECDH (SECP384R1) + HKDF")
        print(f"  Type 'quit' to exit")
        print(f"{'='*50}\n")

        # start receive thread
        recv_thread = threading.Thread(target=self.receive_loop, daemon=True)
        recv_thread.start()

        try:
            while self.running:
                user_input = input("You: ")
                if not user_input:
                    continue
                if user_input.lower() == "quit":
                    send_json(self.sock, {"type": "disconnect"})
                    break
                self.send_encrypted(user_input)
        except (KeyboardInterrupt, EOFError):
            pass
        finally:
            self.running = False
            try:
                self.sock.close()
            except Exception:
                pass
            print("\nDisconnected.")


def main():
    parser = argparse.ArgumentParser(description="Secure Chat Client")
    parser.add_argument("--host", default="127.0.0.1", help="Server host")
    parser.add_argument("--port", type=int, default=5555, help="Server port")
    parser.add_argument("--nick", default="user", help="Your nickname")
    args = parser.parse_args()

    client = SecureChatClient(host=args.host, port=args.port, nickname=args.nick)
    client.run()


if __name__ == "__main__":
    main()
