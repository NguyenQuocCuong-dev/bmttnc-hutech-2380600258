import asyncio
import json
import os
import sys
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

PLATFORMS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "platforms"))
if os.path.isdir(PLATFORMS_DIR) and not os.environ.get("QT_QPA_PLATFORM_PLUGIN_PATH"):
    os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = PLATFORMS_DIR

import tornado.httpserver
import tornado.websocket
from PyQt5.QtCore import pyqtSignal
from PyQt5.QtWidgets import QApplication, QMainWindow, QMessageBox

from server import make_app
from ui.tornado_aes import Ui_MainWindow


class TornadoBackgroundRunner:
    """Runs the Tornado WebSocket server and async client on a background asyncio thread."""

    def __init__(self):
        self.loop = None
        self._ready = threading.Event()
        self._http_server = None
        self._conn = None
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5)

    def _run_loop(self) -> None:
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self._ready.set()
        self.loop.run_forever()
        self.loop.close()

    def start_server(self, port: int = 8888, aes_key: bytes = None) -> tuple[bool, str, str]:
        async def _start():
            tornado_app = make_app(aes_key=aes_key)
            key_hex = tornado_app.settings["aes_key"].hex()
            http_server = tornado.httpserver.HTTPServer(tornado_app)
            try:
                http_server.listen(port)
            except OSError as exc:
                return False, f"Port {port} already in use ({exc})", ""
            self._http_server = http_server
            return True, f"Tornado server listening at ws://localhost:{port}/websocket/", key_hex

        future = asyncio.run_coroutine_threadsafe(_start(), self.loop)
        return future.result(timeout=5)

    def connect(self, url: str, on_ok, on_err) -> None:
        async def _connect():
            try:
                if self._conn is not None:
                    self._conn.close()
                    self._conn = None
                conn = await tornado.websocket.websocket_connect(
                    url,
                    ping_interval=10,
                    ping_timeout=10,
                )
                self._conn = conn
                on_ok(f"Connected to {url}")
            except Exception as exc:
                self._conn = None
                on_err(f"Connection failed: {exc}")

        asyncio.run_coroutine_threadsafe(_connect(), self.loop)

    def send(self, message: str, on_response, on_err) -> None:
        async def _send():
            if self._conn is None:
                on_err("Not connected to WebSocket server.")
                return
            try:
                await self._conn.write_message(message)
                raw = await self._conn.read_message()
                if raw is None:
                    self._conn = None
                    on_err("Server closed the connection.")
                    return
                on_response(message, json.loads(raw))
            except Exception as exc:
                on_err(f"WebSocket error: {exc}")

        asyncio.run_coroutine_threadsafe(_send(), self.loop)

    def disconnect(self, on_done) -> None:
        async def _disconnect():
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None
            on_done("Disconnected")

        asyncio.run_coroutine_threadsafe(_disconnect(), self.loop)

    def shutdown(self) -> None:
        async def _shutdown():
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None
            if self._http_server is not None:
                self._http_server.stop()
                await self._http_server.close_all_connections()
                self._http_server = None

        if self.loop is not None and self.loop.is_running():
            try:
                asyncio.run_coroutine_threadsafe(_shutdown(), self.loop).result(timeout=3)
            except Exception:
                pass
            self.loop.call_soon_threadsafe(self.loop.stop)
            self._thread.join(timeout=3)


class TornadoAESApp(QMainWindow):
    """PyQt5 GUI for Tornado WebSocket AES encryption."""

    connected_signal = pyqtSignal(str)
    disconnected_signal = pyqtSignal(str)
    response_signal = pyqtSignal(str, dict)
    error_signal = pyqtSignal(str)

    def __init__(self, port: int = 8888, aes_key: bytes = None):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)
        self.ui.txt_url.setText(f"ws://localhost:{port}/websocket/")

        self.connected = False
        self.last_encrypted_hex = ""

        self.runner = TornadoBackgroundRunner()
        started, server_msg, key_hex = self.runner.start_server(port=port, aes_key=aes_key)

        self.ui.btn_connect.clicked.connect(self.connect_to_server)
        self.ui.btn_disconnect.clicked.connect(self.disconnect_from_server)
        self.ui.btn_send.clicked.connect(self.send_message)
        self.ui.btn_copy.clicked.connect(self.copy_response)
        self.ui.btn_clear.clicked.connect(self.clear_all)

        self.connected_signal.connect(self._on_connected)
        self.disconnected_signal.connect(self._on_disconnected)
        self.response_signal.connect(self._on_response)
        self.error_signal.connect(self._on_error)

        self._set_connected_ui(False)
        self.ui.statusbar.showMessage(server_msg)
        self.ui.txt_response.append(f"[Server] {server_msg}")
        if started and key_hex:
            self.ui.txt_response.append(f"[Server] AES Key (Hex): {key_hex}")

    def _set_connected_ui(self, is_connected: bool) -> None:
        self.connected = is_connected
        self.ui.btn_connect.setEnabled(not is_connected)
        self.ui.btn_disconnect.setEnabled(is_connected)
        self.ui.btn_send.setEnabled(is_connected)

    def connect_to_server(self) -> None:
        url = self.ui.txt_url.text().strip()
        if not url.startswith(("ws://", "wss://")):
            QMessageBox.warning(self, "Invalid URL", "URL must start with ws:// or wss://")
            return
        self.ui.btn_connect.setEnabled(False)
        self.ui.statusbar.showMessage(f"Connecting to {url}...")
        self.runner.connect(
            url,
            on_ok=self.connected_signal.emit,
            on_err=self.error_signal.emit,
        )

    def disconnect_from_server(self) -> None:
        self.runner.disconnect(on_done=self.disconnected_signal.emit)

    def send_message(self) -> None:
        if not self.connected:
            return
        message = self.ui.txt_message.toPlainText().strip()
        if not message:
            QMessageBox.warning(self, "Empty Message", "Please enter a message to encrypt.")
            return
        self.ui.btn_send.setEnabled(False)
        self.ui.statusbar.showMessage("Sending message to Tornado server...")
        self.runner.send(
            message,
            on_response=self.response_signal.emit,
            on_err=self.error_signal.emit,
        )

    def _on_connected(self, status_text: str) -> None:
        self._set_connected_ui(True)
        self.ui.statusbar.showMessage(status_text)
        self.ui.txt_response.append(f"[System] {status_text}")

    def _on_disconnected(self, status_text: str) -> None:
        self._set_connected_ui(False)
        self.ui.statusbar.showMessage(status_text)
        self.ui.txt_response.append(f"[System] {status_text}")

    def _on_response(self, plaintext: str, resp: dict) -> None:
        if self.connected:
            self.ui.btn_send.setEnabled(True)
        self.last_encrypted_hex = resp.get("encrypted_hex", "")
        self.ui.txt_response.append(
            "\n--- Encrypted Response ---\n"
            f"PlainText      : {plaintext}\n"
            f"Algorithm      : {resp.get('algorithm', '')}\n"
            f"IV (Base64)    : {resp.get('iv', '')}\n"
            f"Ciphertext B64 : {resp.get('ciphertext', '')}\n"
            f"Encrypted Hex  : {self.last_encrypted_hex}"
        )
        self.ui.txt_message.clear()
        self.ui.statusbar.showMessage("Received AES encrypted response from server.")

    def _on_error(self, error_text: str) -> None:
        if "Connection failed" in error_text or "closed" in error_text:
            self._set_connected_ui(False)
        elif self.connected:
            self.ui.btn_send.setEnabled(True)
        self.ui.statusbar.showMessage(error_text)
        self.ui.txt_response.append(f"[Error] {error_text}")
        QMessageBox.warning(self, "WebSocket Error", error_text)

    def copy_response(self) -> None:
        text_to_copy = self.last_encrypted_hex or self.ui.txt_response.toPlainText()
        if not text_to_copy:
            self.ui.statusbar.showMessage("Nothing to copy.")
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text_to_copy)
        self.ui.statusbar.showMessage("Copied encrypted output to clipboard.")

    def clear_all(self) -> None:
        self.ui.txt_message.clear()
        self.ui.txt_response.clear()
        self.last_encrypted_hex = ""
        self.ui.statusbar.showMessage("Cleared.")

    def closeEvent(self, event) -> None:
        self.runner.shutdown()
        event.accept()


def main() -> None:
    app = QApplication(sys.argv)
    window = TornadoAESApp()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
