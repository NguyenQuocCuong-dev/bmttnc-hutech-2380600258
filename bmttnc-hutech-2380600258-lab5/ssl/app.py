import os
import socket
import ssl
import sys
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

PLATFORMS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "platforms"))
if os.path.isdir(PLATFORMS_DIR) and not os.environ.get("QT_QPA_PLATFORM_PLUGIN_PATH"):
    os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = PLATFORMS_DIR

from PyQt5.QtCore import pyqtSignal
from PyQt5.QtWidgets import QApplication, QMainWindow, QMessageBox

from ui.ssl_ui import Ui_MainWindow

CERT_FILE = os.path.join(BASE_DIR, "certificates", "server-cert.crt")
KEY_FILE = os.path.join(BASE_DIR, "certificates", "server-key.key")


class SSLApp(QMainWindow):
    """PyQt5 GUI for SSL Server and Client chat."""

    log_signal = pyqtSignal(str)
    client_disconnected_signal = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)

        self.server_running = False
        self.server_socket = None
        self.server_clients = []

        self.client_connected = False
        self.client_ssl_socket = None

        self.log_signal.connect(self.append_log)
        self.client_disconnected_signal.connect(self._on_client_disconnected)

        self.ui.btn_start_server.clicked.connect(self.toggle_server)
        self.ui.btn_connect.clicked.connect(self.toggle_client)
        self.ui.btn_send.clicked.connect(self.send_message)
        self.ui.txt_message.returnPressed.connect(self.send_message)
        self.ui.btn_clear.clicked.connect(self.ui.txt_log.clear)
        self.ui.statusbar.showMessage("Ready - start SSL server or connect as client.")

    def append_log(self, text: str) -> None:
        self.ui.txt_log.append(text)

    def _get_address(self):
        host = self.ui.txt_host.text().strip() or "localhost"
        port = int(self.ui.txt_port.text().strip() or "12345")
        return host, port

    def toggle_server(self) -> None:
        if self.server_running:
            self.stop_server()
        else:
            self.start_server()

    def start_server(self) -> None:
        if not (os.path.isfile(CERT_FILE) and os.path.isfile(KEY_FILE)):
            QMessageBox.warning(
                self,
                "Missing Certificate",
                f"Certificate files not found:\n{CERT_FILE}\n{KEY_FILE}",
            )
            return

        try:
            host, port = self._get_address()
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((host, port))
            srv.listen(5)
            srv.settimeout(1.0)
        except Exception as exc:
            QMessageBox.warning(self, "Server Error", f"Cannot start SSL server:\n{exc}")
            return

        self.server_socket = srv
        self.server_running = True
        self.ui.btn_start_server.setText("Stop Server")
        self.append_log(f"[Server] Listening on {host}:{port} (SSL)...")
        self.ui.statusbar.showMessage(f"SSL Server running on {host}:{port}")

        threading.Thread(target=self._server_accept_loop, daemon=True).start()

    def stop_server(self) -> None:
        self.server_running = False
        if self.server_socket:
            try:
                self.server_socket.close()
            except OSError:
                pass
            self.server_socket = None

        for client in list(self.server_clients):
            try:
                client.close()
            except OSError:
                pass
        self.server_clients.clear()

        self.ui.btn_start_server.setText("Start Server")
        self.append_log("[Server] Stopped.")
        self.ui.statusbar.showMessage("SSL Server stopped.")

    def _server_accept_loop(self) -> None:
        while self.server_running and self.server_socket:
            try:
                client_socket, _ = self.server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
                ssl_socket = context.wrap_socket(client_socket, server_side=True)
            except Exception as exc:
                self.log_signal.emit(f"[Server] SSL handshake failed: {exc}")
                client_socket.close()
                continue

            threading.Thread(
                target=self._handle_client, args=(ssl_socket,), daemon=True
            ).start()

    def _handle_client(self, client_socket) -> None:
        self.server_clients.append(client_socket)
        peer = client_socket.getpeername()
        self.log_signal.emit(f"[Server] Connected: {peer}")
        try:
            while self.server_running:
                data = client_socket.recv(1024)
                if not data:
                    break
                text = data.decode("utf-8", errors="replace")
                self.log_signal.emit(f"[Server Received from {peer}] {text}")
                for client in list(self.server_clients):
                    if client != client_socket:
                        try:
                            client.send(data)
                        except OSError:
                            if client in self.server_clients:
                                self.server_clients.remove(client)
        except OSError:
            pass
        finally:
            if client_socket in self.server_clients:
                self.server_clients.remove(client_socket)
            try:
                client_socket.close()
            except OSError:
                pass
            self.log_signal.emit(f"[Server] Disconnected: {peer}")

    def toggle_client(self) -> None:
        if self.client_connected:
            self.disconnect_client()
        else:
            self.connect_client()

    def connect_client(self) -> None:
        try:
            host, port = self._get_address()
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            ssl_sock = context.wrap_socket(raw_sock, server_hostname=host)
            ssl_sock.connect((host, port))
        except Exception as exc:
            QMessageBox.warning(self, "Client Error", f"Cannot connect to SSL server:\n{exc}")
            return

        self.client_ssl_socket = ssl_sock
        self.client_connected = True
        self.ui.btn_connect.setText("Disconnect")
        self.append_log(f"[Client] Connected to {host}:{port} via SSL.")
        self.ui.statusbar.showMessage(f"Connected to {host}:{port}")

        threading.Thread(target=self._client_receive_loop, daemon=True).start()

    def disconnect_client(self) -> None:
        self.client_connected = False
        if self.client_ssl_socket:
            try:
                self.client_ssl_socket.close()
            except OSError:
                pass
            self.client_ssl_socket = None
        self.ui.btn_connect.setText("Connect Client")
        self.ui.statusbar.showMessage("Client disconnected.")

    def _on_client_disconnected(self) -> None:
        self.disconnect_client()

    def _client_receive_loop(self) -> None:
        try:
            while self.client_connected and self.client_ssl_socket:
                data = self.client_ssl_socket.recv(1024)
                if not data:
                    break
                text = data.decode("utf-8", errors="replace")
                self.log_signal.emit(f"[Client Received] {text}")
        except OSError:
            pass
        finally:
            self.log_signal.emit("[Client] Connection closed.")
            self.client_disconnected_signal.emit()

    def send_message(self) -> None:
        message = self.ui.txt_message.text().strip()
        if not message:
            return
        if not self.client_connected or not self.client_ssl_socket:
            self.ui.statusbar.showMessage("Connect client before sending a message.")
            return
        try:
            self.client_ssl_socket.send(message.encode("utf-8"))
            self.append_log(f"[Client Sent] {message}")
            self.ui.txt_message.clear()
        except Exception as exc:
            self.append_log(f"[Client Error] {exc}")
            self.disconnect_client()

    def closeEvent(self, event) -> None:
        self.disconnect_client()
        if self.server_running:
            self.stop_server()
        event.accept()


def main() -> None:
    app = QApplication(sys.argv)
    window = SSLApp()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
