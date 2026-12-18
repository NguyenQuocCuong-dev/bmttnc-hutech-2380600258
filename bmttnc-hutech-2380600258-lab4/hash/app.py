import hashlib
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

PLATFORMS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "platforms"))
if os.path.isdir(PLATFORMS_DIR) and not os.environ.get("QT_QPA_PLATFORM_PLUGIN_PATH"):
    os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = PLATFORMS_DIR

from Crypto.Hash import SHA3_256
from PyQt5.QtWidgets import QApplication, QMainWindow

from ui.hash_ui import Ui_MainWindow


def _left_rotate(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def hash_md5_library(text: str) -> str:
    """Compute standard MD5 hex digest via hashlib."""
    md5_hash = hashlib.md5()
    md5_hash.update(text.encode("utf-8"))
    return md5_hash.hexdigest()


def hash_md5_custom(text: str) -> str:
    """Compute MD5-style digest matching md5_hash.py's custom implementation."""
    message = text.encode("utf-8")
    a = 0x67452301
    b = 0xEFCDAB89
    c = 0x98BADCFE
    d = 0x10325476

    original_length = len(message)
    message += b"\x80"
    while len(message) % 64 != 56:
        message += b"\x00"
    message += original_length.to_bytes(8, "little")

    for i in range(0, len(message), 64):
        block = message[i:i + 64]
        words = [int.from_bytes(block[j:j + 4], "little") for j in range(0, 64, 4)]
        a0, b0, c0, d0 = a, b, c, d

        for j in range(64):
            if j < 16:
                f = (b & c) | ((~b) & d)
                g = j
            elif j < 32:
                f = (d & b) | ((~d) & c)
                g = (5 * j + 1) % 16
            elif j < 48:
                f = b ^ c ^ d
                g = (3 * j + 5) % 16
            else:
                f = c ^ (b | (~d))
                g = (7 * j) % 16

            temp = d
            d = c
            c = b
            b = b + _left_rotate((a + f + 0x5A827999 + words[g]) & 0xFFFFFFFF, 3)
            a = temp

        a = (a + a0) & 0xFFFFFFFF
        b = (b + b0) & 0xFFFFFFFF
        c = (c + c0) & 0xFFFFFFFF
        d = (d + d0) & 0xFFFFFFFF

    return "{:08x}{:08x}{:08x}{:08x}".format(a, b, c, d)


def hash_sha256(text: str) -> str:
    """Compute SHA-256 hex digest via hashlib."""
    sha256_hash = hashlib.sha256()
    sha256_hash.update(text.encode("utf-8"))
    return sha256_hash.hexdigest()


def hash_sha3(text: str) -> str:
    """Compute SHA3-256 hex digest via PyCryptodome."""
    sha3_hash = SHA3_256.new()
    sha3_hash.update(text.encode("utf-8"))
    return sha3_hash.hexdigest()


def hash_blake2(text: str) -> str:
    """Compute 64-byte BLAKE2b hex digest via hashlib."""
    blake2_hash = hashlib.blake2b(digest_size=64)
    blake2_hash.update(text.encode("utf-8"))
    return blake2_hash.hexdigest()


class HashApp(QMainWindow):
    """PyQt5 GUI for selecting and running hash algorithms."""

    def __init__(self):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)

        self._algorithms = [
            (self.ui.rb_md5_lib, "MD5 (Library)", hash_md5_library),
            (self.ui.rb_md5_custom, "MD5 (Custom)", hash_md5_custom),
            (self.ui.rb_sha256, "SHA-256", hash_sha256),
            (self.ui.rb_sha3, "SHA-3 (256)", hash_sha3),
            (self.ui.rb_blake2, "BLAKE2b", hash_blake2),
        ]

        self.ui.btn_hash.clicked.connect(self.compute_hash)
        self.ui.btn_copy.clicked.connect(self.copy_output)
        self.ui.btn_clear.clicked.connect(self.clear_all)
        self.ui.statusbar.showMessage("Ready - enter text and choose a hash algorithm.")

    def _selected_algorithm(self):
        for radio_btn, algo_name, hash_fn in self._algorithms:
            if radio_btn.isChecked():
                return algo_name, hash_fn
        return self._algorithms[0][1], self._algorithms[0][2]

    def compute_hash(self) -> None:
        text = self.ui.txt_input.toPlainText()
        algo_name, hash_fn = self._selected_algorithm()
        digest = hash_fn(text)
        self.ui.txt_output.setPlainText(digest)
        self.ui.statusbar.showMessage(f"Hashed with {algo_name} ({len(digest)} hex chars)")

    def copy_output(self) -> None:
        output_text = self.ui.txt_output.toPlainText()
        if not output_text:
            self.ui.statusbar.showMessage("Nothing to copy.")
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(output_text)
        self.ui.statusbar.showMessage("Copied hash output to clipboard.")

    def clear_all(self) -> None:
        self.ui.txt_input.clear()
        self.ui.txt_output.clear()
        self.ui.statusbar.showMessage("Cleared.")


def main() -> None:
    app = QApplication(sys.argv)
    window = HashApp()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
