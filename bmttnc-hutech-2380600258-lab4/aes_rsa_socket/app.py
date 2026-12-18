import os
import socket
import sys
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

PLATFORMS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "platforms"))
if os.path.isdir(PLATFORMS_DIR) and not os.environ.get("QT_QPA_PLATFORM_PLUGIN_PATH"):
    os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = PLATFORMS_DIR

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
from PyQt5.QtCore import pyqtSignal
from PyQt5.QtWidgets import QAction, QApplication, QMainWindow, QMessageBox

from ui.aes_rsa_socket import Ui_MainWindow


def encrypt_message(key: bytes, message: str) -> bytes:
    """Encrypt a UTF-8 message using AES-CBC with a random IV prefix."""
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(message.encode("utf-8"), AES.block_size))
    return cipher.iv + ciphertext


def decrypt_message(key: bytes, encrypted_message: bytes) -> str:
    """Decrypt an IV-prefixed AES-CBC ciphertext into a UTF-8 string."""
    iv = encrypted_message[:AES.block_size]
    ciphertext = encrypted_message[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_message = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return decrypted_message.decode("utf-8")


class AesRsaServer:
    """Embedded multi-client AES-RSA socket server running on background threads."""

    def __init__(self, host: str = "localhost", port: int = 12345, log_callback=None):
        self.host = host
        self.port = port
        self.log_callback = log_callback
        self.server_socket = None
        self.server_key = None
        self.clients = []
        self.clients_lock = threading.Lock()
        self.running = False

    def _log(self, message: str) -> None:
        if self.log_callback:
            self.log_callback(message)
        else:
            print(message)

    def start(self) -> tuple[bool, str]:
        """Generate RSA keys, bind the server socket, and start accepting clients."""
        self.server_key = RSA.generate(2048)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.host, self.port))
            sock.listen(5)
        except OSError as exc:
            sock.close()
            return False, f"Server already running or port {self.port} in use ({exc})"

        self.server_socket = sock
        self.running = True
        accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        accept_thread.start()
        return True, f"Server listening on {self.host}:{self.port}"

    def _accept_loop(self) -> None:
        while self.running and self.server_socket is not None:
            try:
                client_socket, client_address = self.server_socket.accept()
            except OSError:
                break
            client_thread = threading.Thread(
                target=self._handle_client,
                args=(client_socket, client_address),
                daemon=True,
            )
            client_thread.start()

    def _handle_client(self, client_socket: socket.socket, client_address) -> None:
        self._log(f"Connected with {client_address}")
        client_entry = None
        try:
            client_socket.sendall(self.server_key.publickey().export_key(format="PEM"))
            client_pem = client_socket.recv(2048)
            if not client_pem:
                return
            client_received_key = RSA.import_key(client_pem)

            aes_key = get_random_bytes(16)
            cipher_rsa = PKCS1_OAEP.new(client_received_key)
            encrypted_aes_key = cipher_rsa.encrypt(aes_key)
            client_socket.sendall(encrypted_aes_key)

            client_entry = (client_socket, aes_key)
            with self.clients_lock:
                self.clients.append(client_entry)

            while self.running:
                encrypted_message = client_socket.recv(4096)
                if not encrypted_message:
                    break
                decrypted_message = decrypt_message(aes_key, encrypted_message)
                self._log(f"Received from {client_address}: {decrypted_message}")

                if decrypted_message == "exit":
                    break

                with self.clients_lock:
                    targets = list(self.clients)
                for target_socket, target_key in targets:
                    if target_socket is not client_socket:
                        try:
                            target_socket.sendall(encrypt_message(target_key, decrypted_message))
                        except OSError:
                            pass
        except (OSError, ValueError) as exc:
            if self.running:
                self._log(f"Error with {client_address}: {exc}")
        finally:
            if client_entry is not None:
                with self.clients_lock:
                    if client_entry in self.clients:
                        self.clients.remove(client_entry)
            try:
                client_socket.close()
            except OSError:
                pass
            self._log(f"Connection with {client_address} closed")

    def stop(self) -> None:
        """Stop accepting connections and close all active sockets."""
        self.running = False
        if self.server_socket is not None:
            try:
                self.server_socket.close()
            except OSError:
                pass
            self.server_socket = None

        with self.clients_lock:
            active_clients = list(self.clients)
            self.clients.clear()

        for client_socket, _ in active_clients:
            try:
                client_socket.close()
            except OSError:
                pass


class ClientWindow(QMainWindow):
    """PyQt5 GUI client communicating over the AES-RSA socket protocol."""

    log_signal = pyqtSignal(str)
    connected_signal = pyqtSignal(str)
    disconnected_signal = pyqtSignal(str)
    error_signal = pyqtSignal(str)

    def __init__(
        self,
        client_name: str = "Client 1",
        spawn_client_callback=None,
        server_status_msg: str = None,
    ):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)
        self.setWindowTitle(f"AES-RSA Socket - {client_name}")

        self.client_socket = None
        self.aes_key = None
        self.connected = False
        self.spawn_client_callback = spawn_client_callback

        if self.spawn_client_callback is not None:
            client_menu = self.ui.menubar.addMenu("Client")
            new_client_action = QAction("New Client Window", self)
            new_client_action.triggered.connect(self.spawn_client_callback)
            client_menu.addAction(new_client_action)

        self.ui.btn_connect.clicked.connect(self.connect_to_server)
        self.ui.btn_disconnect.clicked.connect(lambda: self.disconnect_from_server(send_exit=True))
        self.ui.btn_send.clicked.connect(self.send_message)
        self.ui.txt_message.returnPressed.connect(self.send_message)
        self.ui.btn_clear.clicked.connect(self.ui.txt_chat.clear)

        self.log_signal.connect(self._append_log)
        self.connected_signal.connect(self._on_connected)
        self.disconnected_signal.connect(self._on_disconnected)
        self.error_signal.connect(self._on_error)

        self._set_connected_ui(False)
        if server_status_msg:
            self.ui.statusbar.showMessage(server_status_msg)
            self._append_log(f"[Server] {server_status_msg}")

    def _set_connected_ui(self, is_connected: bool) -> None:
        self.ui.btn_connect.setEnabled(not is_connected)
        self.ui.btn_disconnect.setEnabled(is_connected)
        self.ui.btn_send.setEnabled(is_connected)

    def _append_log(self, text: str) -> None:
        self.ui.txt_chat.append(text)

    def _on_connected(self, status_text: str) -> None:
        self._set_connected_ui(True)
        self.ui.statusbar.showMessage(status_text)
        self._append_log(f"[System] {status_text}")

    def _on_disconnected(self, status_text: str) -> None:
        self._set_connected_ui(False)
        self.ui.statusbar.showMessage(status_text)
        self._append_log(f"[System] {status_text}")

    def _on_error(self, error_text: str) -> None:
        self._set_connected_ui(False)
        self.ui.statusbar.showMessage("Connection failed")
        self._append_log(f"[Error] {error_text}")
        QMessageBox.warning(self, "Connection Error", error_text)

    def connect_to_server(self) -> None:
        if self.connected:
            return
        host = self.ui.txt_host.text().strip()
        port_text = self.ui.txt_port.text().strip()
        if not host:
            QMessageBox.warning(self, "Invalid Input", "Host cannot be empty.")
            return
        try:
            port = int(port_text)
            if not (1 <= port <= 65535):
                raise ValueError("Port out of range")
        except ValueError:
            QMessageBox.warning(self, "Invalid Port", "Please enter a valid port (1-65535).")
            return

        self.ui.btn_connect.setEnabled(False)
        self._append_log(f"[System] Connecting to {host}:{port}...")
        threading.Thread(
            target=self._connect_worker,
            args=(host, port),
            daemon=True,
        ).start()

    def _connect_worker(self, host: str, port: int) -> None:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((host, port))

            client_key = RSA.generate(2048)
            server_pem = sock.recv(2048)
            if not server_pem:
                raise ConnectionError("Did not receive server public key.")
            RSA.import_key(server_pem)

            sock.sendall(client_key.publickey().export_key(format="PEM"))
            encrypted_aes_key = sock.recv(2048)
            if not encrypted_aes_key:
                raise ConnectionError("Did not receive encrypted AES key.")

            cipher_rsa = PKCS1_OAEP.new(client_key)
            aes_key = cipher_rsa.decrypt(encrypted_aes_key)

            self.client_socket = sock
            self.aes_key = aes_key
            self.connected = True
            self.connected_signal.emit(f"Connected to {host}:{port}")

            recv_thread = threading.Thread(target=self._receive_loop, daemon=True)
            recv_thread.start()
        except Exception as exc:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            self.client_socket = None
            self.aes_key = None
            self.connected = False
            self.error_signal.emit(str(exc))

    def _receive_loop(self) -> None:
        while self.connected and self.client_socket is not None:
            try:
                data = self.client_socket.recv(4096)
                if not data:
                    if self.connected:
                        self.connected = False
                        self._close_client_socket()
                        self.disconnected_signal.emit("Server closed the connection")
                    break
                decrypted = decrypt_message(self.aes_key, data)
                self.log_signal.emit(f"Received: {decrypted}")
            except OSError:
                if self.connected:
                    self.connected = False
                    self._close_client_socket()
                    self.disconnected_signal.emit("Disconnected from server")
                break
            except Exception as exc:
                if self.connected:
                    self.connected = False
                    self._close_client_socket()
                    self.disconnected_signal.emit(f"Receive error: {exc}")
                break

    def _close_client_socket(self) -> None:
        if self.client_socket is not None:
            try:
                self.client_socket.close()
            except OSError:
                pass
            self.client_socket = None
        self.aes_key = None

    def send_message(self) -> None:
        if not self.connected or self.client_socket is None or self.aes_key is None:
            return
        message = self.ui.txt_message.text().strip()
        if not message:
            return
        try:
            encrypted = encrypt_message(self.aes_key, message)
            self.client_socket.sendall(encrypted)
            self._append_log(f"You: {message}")
            self.ui.txt_message.clear()
            if message == "exit":
                self.disconnect_from_server(send_exit=False)
        except OSError as exc:
            self.connected = False
            self._close_client_socket()
            self._on_disconnected(f"Send failed: {exc}")

    def disconnect_from_server(self, send_exit: bool = True) -> None:
        if not self.connected and self.client_socket is None:
            return
        self.connected = False
        if send_exit and self.client_socket is not None and self.aes_key is not None:
            try:
                self.client_socket.sendall(encrypt_message(self.aes_key, "exit"))
            except OSError:
                pass
        self._close_client_socket()
        self._on_disconnected("Disconnected")

    def closeEvent(self, event) -> None:
        self.disconnect_from_server(send_exit=True)
        event.accept()


def main() -> None:
    server = AesRsaServer(host="localhost", port=12345)
    _, status_msg = server.start()
    print(status_msg)

    app = QApplication(sys.argv)
    windows = []

    def spawn_client() -> None:
        idx = len(windows) + 1
        win = ClientWindow(
            client_name=f"Client {idx}",
            spawn_client_callback=spawn_client,
            server_status_msg=status_msg,
        )
        if windows:
            offset = 40 * (len(windows) % 5)
            win.move(win.x() + offset, win.y() + offset)
        windows.append(win)
        win.show()

    spawn_client()
    app.aboutToQuit.connect(server.stop)
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
