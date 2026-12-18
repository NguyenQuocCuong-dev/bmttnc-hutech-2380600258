import base64
import json

import tornado.ioloop
import tornado.web
import tornado.websocket
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


def encrypt_aes(key: bytes, plaintext: str) -> dict:
    """Encrypt a UTF-8 plaintext string with AES-128-CBC and a random IV."""
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))
    return {
        "algorithm": "AES-128-CBC",
        "iv": base64.b64encode(cipher.iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "encrypted_hex": (cipher.iv + ciphertext).hex(),
    }


def decrypt_aes(key: bytes, encrypted_hex: str) -> str:
    """Decrypt an IV-prefixed AES-CBC hex payload back into UTF-8 plaintext."""
    raw = bytes.fromhex(encrypted_hex)
    iv = raw[:AES.block_size]
    ciphertext = raw[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size).decode("utf-8")


class AESWebSocketHandler(tornado.websocket.WebSocketHandler):
    """WebSocket handler that encrypts incoming messages with AES and returns the result."""

    def check_origin(self, origin: str) -> bool:
        return True

    def open(self) -> None:
        print(f"Client connected: {self.request.remote_ip}")

    def on_message(self, message: str) -> None:
        print(f"Received from client: {message}")
        aes_key = self.application.settings["aes_key"]
        result = encrypt_aes(aes_key, message)
        print(f"Encrypted (AES-128-CBC hex): {result['encrypted_hex']}")
        self.write_message(json.dumps(result))

    def on_close(self) -> None:
        print(f"Client disconnected: {self.request.remote_ip}")


def make_app(aes_key: bytes = None) -> tornado.web.Application:
    """Create the Tornado WebSocket application with an AES key."""
    return tornado.web.Application(
        [(r"/websocket/", AESWebSocketHandler)],
        aes_key=aes_key or get_random_bytes(16),
        websocket_ping_interval=10,
        websocket_ping_timeout=10,
    )


def main(port: int = 8888) -> None:
    app = make_app()
    app.listen(port)
    print(f"WebSocket server listening at ws://localhost:{port}/websocket/")
    print(f"Server AES key (hex): {app.settings['aes_key'].hex()}")
    try:
        tornado.ioloop.IOLoop.current().start()
    except KeyboardInterrupt:
        print("\nServer stopped.")


if __name__ == "__main__":
    main()
