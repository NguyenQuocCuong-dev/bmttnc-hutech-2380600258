import base64
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

PLATFORMS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "platforms"))
if os.path.isdir(PLATFORMS_DIR) and not os.environ.get("QT_QPA_PLATFORM_PLUGIN_PATH"):
    os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = PLATFORMS_DIR

from PyQt5.QtWidgets import QApplication, QMainWindow, QMessageBox

from ui.base64_ui import Ui_MainWindow

DATA_FILE = os.path.join(BASE_DIR, "data.txt")


class Base64App(QMainWindow):
    """PyQt5 GUI for Base64 encryption and decryption."""

    def __init__(self):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)

        self.ui.btn_encrypt.clicked.connect(self.encrypt_and_save)
        self.ui.btn_decrypt_file.clicked.connect(self.decrypt_from_file)
        self.ui.btn_decrypt_input.clicked.connect(self.decrypt_from_input)
        self.ui.btn_copy.clicked.connect(self.copy_output)
        self.ui.btn_clear.clicked.connect(self.clear_all)
        self.ui.statusbar.showMessage("Ready - enter text to Base64 encrypt or decrypt.")

    def encrypt_and_save(self) -> None:
        text = self.ui.txt_input.toPlainText()
        if not text:
            self.ui.statusbar.showMessage("Please enter text to encrypt.")
            return
        encoded_string = base64.b64encode(text.encode("utf-8")).decode("utf-8")
        with open(DATA_FILE, "w", encoding="utf-8") as file:
            file.write(encoded_string)
        self.ui.txt_output.setPlainText(encoded_string)
        self.ui.statusbar.showMessage(f"Encrypted and saved to {DATA_FILE}")

    def decrypt_from_file(self) -> None:
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as file:
                encoded_string = file.read().strip()
            decoded_string = base64.b64decode(encoded_string).decode("utf-8")
            self.ui.txt_output.setPlainText(decoded_string)
            self.ui.statusbar.showMessage("Decrypted successfully from data.txt")
        except Exception as exc:
            QMessageBox.warning(self, "Decrypt Error", f"Failed to decrypt data.txt:\n{exc}")
            self.ui.statusbar.showMessage(f"Error: {exc}")

    def decrypt_from_input(self) -> None:
        encoded_string = self.ui.txt_input.toPlainText().strip()
        if not encoded_string:
            self.ui.statusbar.showMessage("Please enter a Base64 string in Input Text.")
            return
        try:
            decoded_string = base64.b64decode(encoded_string).decode("utf-8")
            self.ui.txt_output.setPlainText(decoded_string)
            self.ui.statusbar.showMessage("Decrypted input successfully.")
        except Exception as exc:
            QMessageBox.warning(self, "Decrypt Error", f"Invalid Base64 input:\n{exc}")
            self.ui.statusbar.showMessage(f"Error: {exc}")

    def copy_output(self) -> None:
        output_text = self.ui.txt_output.toPlainText()
        if not output_text:
            self.ui.statusbar.showMessage("Nothing to copy.")
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(output_text)
        self.ui.statusbar.showMessage("Copied output to clipboard.")

    def clear_all(self) -> None:
        self.ui.txt_input.clear()
        self.ui.txt_output.clear()
        self.ui.statusbar.showMessage("Cleared.")


def main() -> None:
    app = QApplication(sys.argv)
    window = Base64App()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
