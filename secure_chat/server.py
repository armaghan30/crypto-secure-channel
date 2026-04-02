

import socket
import threading
import json
import logging
import argparse
import sys
import os
from datetime import datetime

# add project root to path so imports work when running as module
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

# ─────────────────────────────────────────────
#  Logging setup — we log the full handshake so
#  we can demonstrate the crypto flow later
# ─────────────────────────────────────────────

LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(os.path.join(LOG_DIR, "server.log")),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("server")

# message size limit — 64KB should be plenty for chat
MAX_MSG_SIZE = 65536


def recv_json(sock):
    
    length_bytes = b""
    while len(length_bytes) < 4:
        chunk = sock.recv(4 - len(length_bytes))
        if not chunk:
            raise ConnectionError("Connection closed while reading length")
        length_bytes += chunk

    msg_len = int.from_bytes(length_bytes, "big")
    if msg_len > MAX_MSG_SIZE:
        raise ValueError(f"Message too large: {msg_len} bytes")

    # now read the actual message
    data = b""
    while len(data) < msg_len:
        chunk = sock.recv(min(4096, msg_len - len(data)))
        if not chunk:
            raise ConnectionError("Connection closed while reading message")
        data += chunk

    return json.loads(data.decode("utf-8"))


def send_json(sock, obj):
    """Send a length-prefixed JSON message over a socket."""
    payload = json.dumps(obj).encode("utf-8")
    length_bytes = len(payload).to_bytes(4, "big")
    sock.sendall(length_bytes + payload)


class ClientHandler:
    """Handles a single client connection with full crypto state."""

    def __init__(self, conn, addr, nickname="unknown"):
        self.conn = conn
        self.addr = addr
        self.nickname = nickname
        self.session_key = None
        self.peer_rsa_pub = None
        self.rsa_private = None
        self.rsa_public_bytes = None
        self.active = False

    def perform_handshake(self):
      
        logger.info(f"[{self.addr}] Starting cryptographic handshake...")

        # Step 1: ECDH key exchange
        ecdh_private, ecdh_pub_bytes = generate_ecdh_keypair()
        logger.info(f"[{self.addr}] Generated ECDH keypair (SECP384R1)")

        # send our ECDH public key
        send_json(self.conn, {
            "type": "ecdh_pubkey",
            "key": ecdh_pub_bytes.decode("utf-8")
        })
        logger.info(f"[{self.addr}] Sent ECDH public key to client")

        # receive client's ECDH public key
        msg = recv_json(self.conn)
        if msg["type"] != "ecdh_pubkey":
            raise ValueError(f"Expected ecdh_pubkey, got {msg['type']}")
        client_ecdh_pub = msg["key"].encode("utf-8")
        logger.info(f"[{self.addr}] Received client's ECDH public key")

        # Step 2: derive session key
        self.session_key = derive_shared_secret(ecdh_private, client_ecdh_pub)
        logger.info(f"[{self.addr}] Session key derived (AES-256, via HKDF-SHA256)")

        # Step 3: RSA key exchange for signatures
        self.rsa_private, self.rsa_public_bytes = generate_rsa_keypair()
        logger.info(f"[{self.addr}] Generated RSA-2048 signing keypair")

        send_json(self.conn, {
            "type": "rsa_pubkey",
            "key": self.rsa_public_bytes.decode("utf-8")
        })
        logger.info(f"[{self.addr}] Sent RSA public key to client")

        msg = recv_json(self.conn)
        if msg["type"] != "rsa_pubkey":
            raise ValueError(f"Expected rsa_pubkey, got {msg['type']}")
        self.peer_rsa_pub = msg["key"].encode("utf-8")
        logger.info(f"[{self.addr}] Received client's RSA public key")

        # get nickname
        msg = recv_json(self.conn)
        if msg["type"] == "nickname":
            self.nickname = msg["name"]

        self.active = True
        logger.info(f"[{self.addr}] Handshake complete for '{self.nickname}' — channel is now encrypted")
        return True

    def send_encrypted(self, plaintext):
        """Encrypt, sign, and send a message to this client."""
        encrypted = encrypt_message(self.session_key, plaintext)
        # sign the ciphertext so the recipient can verify it wasn't tampered with
        sig_data = (encrypted["nonce"] + encrypted["ciphertext"]).encode("utf-8")
        signature = sign_message(self.rsa_private, sig_data)

        send_json(self.conn, {
            "type": "message",
            "nonce": encrypted["nonce"],
            "ciphertext": encrypted["ciphertext"],
            "signature": signature.hex()
        })

    def receive_decrypted(self):
        """Receive, verify, and decrypt a message from this client."""
        msg = recv_json(self.conn)

        if msg["type"] == "disconnect":
            return None

        if msg["type"] != "message":
            logger.warning(f"[{self.addr}] Unexpected message type: {msg['type']}")
            return None

        # verify signature first — reject if tampered
        sig_data = (msg["nonce"] + msg["ciphertext"]).encode("utf-8")
        signature = bytes.fromhex(msg["signature"])

        if not verify_signature(self.peer_rsa_pub, sig_data, signature):
            logger.warning(f"[{self.addr}] MESSAGE REJECTED — invalid signature!")
            return "[signature verification failed — message rejected]"

        plaintext = decrypt_message(self.session_key, msg["nonce"], msg["ciphertext"])
        return plaintext


class SecureChatServer:
    """Multi-client secure chat server."""

    def __init__(self, host="127.0.0.1", port=5555):
        self.host = host
        self.port = port
        self.clients = []  # list of ClientHandler objects
        self.lock = threading.Lock()
        self.server_socket = None

    def broadcast(self, message, sender=None):
        """Send a message to all connected clients except the sender."""
        with self.lock:
            for client in self.clients:
                if client != sender and client.active:
                    try:
                        client.send_encrypted(message)
                    except Exception as e:
                        logger.error(f"Failed to send to {client.addr}: {e}")
                        client.active = False

    def handle_client(self, conn, addr):
        """Handle a single client — handshake then message loop."""
        handler = ClientHandler(conn, addr)
        try:
            handler.perform_handshake()
        except Exception as e:
            logger.error(f"[{addr}] Handshake failed: {e}")
            conn.close()
            return

        with self.lock:
            self.clients.append(handler)

        self.broadcast(f"** {handler.nickname} has joined the chat **", sender=handler)
        logger.info(f"[{addr}] {handler.nickname} joined — {len(self.clients)} client(s) connected")

        try:
            while handler.active:
                plaintext = handler.receive_decrypted()
                if plaintext is None:
                    break
                formatted = f"{handler.nickname}: {plaintext}"
                logger.info(f"[{addr}] Message received (decrypted ok)")
                self.broadcast(formatted, sender=handler)
        except (ConnectionError, ConnectionResetError) as e:
            logger.info(f"[{addr}] {handler.nickname} disconnected: {e}")
        except Exception as e:
            logger.error(f"[{addr}] Error: {e}")
        finally:
            handler.active = False
            with self.lock:
                if handler in self.clients:
                    self.clients.remove(handler)
            conn.close()
            self.broadcast(f"** {handler.nickname} has left the chat **")
            logger.info(f"[{addr}] {handler.nickname} disconnected — {len(self.clients)} client(s) remaining")

    def start(self):
        """Start the server and listen for connections."""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)

        logger.info(f"Secure chat server listening on {self.host}:{self.port}")
        logger.info("Waiting for connections...")

        try:
            while True:
                conn, addr = self.server_socket.accept()
                logger.info(f"New connection from {addr}")
                thread = threading.Thread(target=self.handle_client, args=(conn, addr), daemon=True)
                thread.start()
        except KeyboardInterrupt:
            logger.info("Server shutting down...")
        finally:
            self.server_socket.close()


def main():
    parser = argparse.ArgumentParser(description="Secure Chat Server")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind to")
    parser.add_argument("--port", type=int, default=5555, help="Port to listen on")
    args = parser.parse_args()

    server = SecureChatServer(host=args.host, port=args.port)
    server.start()


if __name__ == "__main__":
    main()
