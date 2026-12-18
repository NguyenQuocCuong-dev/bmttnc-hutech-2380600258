import os
import sys
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

PLATFORMS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "platforms"))
if os.path.isdir(PLATFORMS_DIR) and not os.environ.get("QT_QPA_PLATFORM_PLUGIN_PATH"):
    os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = PLATFORMS_DIR

from cryptography.hazmat.primitives import serialization
from PyQt5.QtCore import pyqtSignal
from PyQt5.QtWidgets import QApplication, QFileDialog, QMainWindow, QMessageBox

from client import derive_shared_secret, generate_client_key_pair
from server import generate_dh_parameters, generate_server_key_pair
from ui.dh_key_pair import Ui_MainWindow


def _public_key_to_pem(public_key) -> str:
    """Serialize a DH public key to PEM text."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


class DHKeyPairApp(QMainWindow):
    """PyQt5 GUI for Diffie-Hellman server/client key generation and secret exchange."""

    server_generated_signal = pyqtSignal(object, object, str)
    error_signal = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)

        self.server_private_key = None
        self.server_public_key = None
        self.client_private_key = None
        self.client_public_key = None
        self.default_pem_path = os.path.join(BASE_DIR, "server_public_key.pem")

        self.ui.btn_gen_server.clicked.connect(self.generate_server_keys)
        self.ui.btn_load_server.clicked.connect(self.load_server_public_key_dialog)
        self.ui.btn_gen_client.clicked.connect(self.generate_client_keys)
        self.ui.btn_derive_secret.clicked.connect(self.derive_shared_secret_action)
        self.ui.btn_clear.clicked.connect(self.clear_all)

        self.server_generated_signal.connect(self._on_server_generated)
        self.error_signal.connect(self._on_error)

        self.ui.btn_derive_secret.setEnabled(False)
        if os.path.isfile(self.default_pem_path):
            self._load_pem_file(self.default_pem_path)
        else:
            self.ui.statusbar.showMessage("Ready - generate or load a server public key.")

    def generate_server_keys(self) -> None:
        self.ui.btn_gen_server.setEnabled(False)
        self.ui.btn_load_server.setEnabled(False)
        self.ui.statusbar.showMessage("Generating 2048-bit DH parameters & server key pair...")
        threading.Thread(target=self._server_key_worker, daemon=True).start()

    def _server_key_worker(self) -> None:
        try:
            parameters = generate_dh_parameters()
            private_key, public_key = generate_server_key_pair(parameters)
            pem_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            with open(self.default_pem_path, "wb") as pem_file:
                pem_file.write(pem_bytes)
            self.server_generated_signal.emit(private_key, public_key, pem_bytes.decode("utf-8"))
        except Exception as exc:
            self.error_signal.emit(f"Failed to generate server key: {exc}")

    def _on_server_generated(self, private_key, public_key, pem_str: str) -> None:
        self.server_private_key = private_key
        self.server_public_key = public_key
        self.client_private_key = None
        self.client_public_key = None

        self.ui.txt_server_pub.setPlainText(pem_str)
        self.ui.txt_client_pub.clear()
        self.ui.txt_shared_secret.clear()
        self.ui.btn_gen_server.setEnabled(True)
        self.ui.btn_load_server.setEnabled(True)
        self.ui.btn_derive_secret.setEnabled(False)
        self.ui.statusbar.showMessage("Server key pair generated and saved to server_public_key.pem")

    def _on_error(self, message: str) -> None:
        self.ui.btn_gen_server.setEnabled(True)
        self.ui.btn_load_server.setEnabled(True)
        self.ui.statusbar.showMessage("Error")
        QMessageBox.warning(self, "Error", message)

    def load_server_public_key_dialog(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Server Public Key PEM",
            BASE_DIR,
            "PEM Files (*.pem);;All Files (*)",
        )
        if file_path:
            self._load_pem_file(file_path)

    def _load_pem_file(self, file_path: str) -> None:
        try:
            with open(file_path, "rb") as pem_file:
                pem_bytes = pem_file.read()
            public_key = serialization.load_pem_public_key(pem_bytes)
        except Exception as exc:
            QMessageBox.warning(self, "Load Error", f"Could not load PEM public key:\n{exc}")
            return

        self.server_private_key = None
        self.server_public_key = public_key
        self.client_private_key = None
        self.client_public_key = None

        self.ui.txt_server_pub.setPlainText(pem_bytes.decode("utf-8"))
        self.ui.txt_client_pub.clear()
        self.ui.txt_shared_secret.clear()
        self.ui.btn_derive_secret.setEnabled(False)
        self.ui.statusbar.showMessage(f"Loaded server public key from {os.path.basename(file_path)}")

    def generate_client_keys(self) -> None:
        if self.server_public_key is None:
            QMessageBox.warning(self, "Missing Server Key", "Please generate or load a server public key first.")
            return
        try:
            parameters = self.server_public_key.parameters()
            private_key, public_key = generate_client_key_pair(parameters)
        except Exception as exc:
            QMessageBox.warning(self, "Client Key Error", f"Failed to generate client key pair:\n{exc}")
            return

        self.client_private_key = private_key
        self.client_public_key = public_key
        self.ui.txt_client_pub.setPlainText(_public_key_to_pem(public_key))
        self.ui.txt_shared_secret.clear()
        self.ui.btn_derive_secret.setEnabled(True)
        self.ui.statusbar.showMessage("Client key pair generated.")

    def derive_shared_secret_action(self) -> None:
        if self.server_public_key is None or self.client_private_key is None:
            QMessageBox.warning(self, "Missing Keys", "Generate or load server key and generate client key first.")
            return
        try:
            client_secret = derive_shared_secret(self.client_private_key, self.server_public_key)
            output_lines = [f"Client Shared Secret:\n{client_secret.hex()}"]

            if self.server_private_key is not None and self.client_public_key is not None:
                server_secret = self.server_private_key.exchange(self.client_public_key)
                output_lines.append(f"\nServer Shared Secret:\n{server_secret.hex()}")
                output_lines.append(f"\nMatch: {client_secret == server_secret}")

            self.ui.txt_shared_secret.setPlainText("\n".join(output_lines))
            self.ui.statusbar.showMessage("Shared secret derived successfully.")
        except Exception as exc:
            QMessageBox.warning(self, "Exchange Error", f"Failed to derive shared secret:\n{exc}")

    def clear_all(self) -> None:
        self.server_private_key = None
        self.server_public_key = None
        self.client_private_key = None
        self.client_public_key = None
        self.ui.txt_server_pub.clear()
        self.ui.txt_client_pub.clear()
        self.ui.txt_shared_secret.clear()
        self.ui.btn_derive_secret.setEnabled(False)
        self.ui.statusbar.showMessage("Cleared.")


def main() -> None:
    app = QApplication(sys.argv)
    window = DHKeyPairApp()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
