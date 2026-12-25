import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

PLATFORMS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "platforms"))
if os.path.isdir(PLATFORMS_DIR) and not os.environ.get("QT_QPA_PLATFORM_PLUGIN_PATH"):
    os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = PLATFORMS_DIR

from PIL import Image
from PyQt5.QtWidgets import QApplication, QFileDialog, QMainWindow, QMessageBox

from ui.img_hidden_ui import Ui_MainWindow

DELIMITER = "1111111111111110"


def encode_image_lsb(image_path: str, message: str, output_path: str) -> str:
    img = Image.open(image_path).convert("RGB")
    width, height = img.size
    binary_message = "".join(format(ord(char), "08b") for char in message) + DELIMITER

    capacity = width * height * 3
    if len(binary_message) > capacity:
        raise ValueError("Message is too large for the selected image.")

    data_index = 0
    done = False
    for row in range(height):
        for col in range(width):
            pixel = list(img.getpixel((col, row)))
            for color_channel in range(3):
                if data_index < len(binary_message):
                    pixel[color_channel] = int(
                        format(pixel[color_channel], "08b")[:-1] + binary_message[data_index],
                        2,
                    )
                    data_index += 1
            img.putpixel((col, row), tuple(pixel))
            if data_index >= len(binary_message):
                done = True
                break
        if done:
            break

    img.save(output_path)
    return output_path


def decode_image_lsb(encoded_image_path: str) -> str:
    img = Image.open(encoded_image_path).convert("RGB")
    width, height = img.size
    bits = []

    for row in range(height):
        for col in range(width):
            pixel = img.getpixel((col, row))
            for color_channel in range(3):
                bits.append(format(pixel[color_channel], "08b")[-1])

    binary_message = "".join(bits)
    end_idx = binary_message.find(DELIMITER)
    if end_idx != -1:
        binary_message = binary_message[:end_idx]

    message = ""
    for i in range(0, len(binary_message) - 7, 8):
        char = chr(int(binary_message[i : i + 8], 2))
        if end_idx == -1 and char == "\0":
            break
        message += char
    return message


class ImgHiddenApp(QMainWindow):
    """PyQt5 GUI for LSB Image Steganography."""

    def __init__(self):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)

        default_image = os.path.join(BASE_DIR, "image.jpg")
        if os.path.isfile(default_image):
            self.ui.txt_image_path.setText(default_image)

        self.ui.btn_browse.clicked.connect(self.browse_image)
        self.ui.btn_encrypt.clicked.connect(self.encrypt_image)
        self.ui.btn_decrypt.clicked.connect(self.decrypt_image)
        self.ui.btn_clear.clicked.connect(self.clear_all)
        self.ui.statusbar.showMessage("Ready - select an image to hide or extract a message.")

    def browse_image(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Image",
            BASE_DIR,
            "Images (*.png *.jpg *.jpeg *.bmp);;All Files (*)",
        )
        if file_path:
            self.ui.txt_image_path.setText(file_path)
            self.ui.statusbar.showMessage(f"Selected: {file_path}")

    def encrypt_image(self) -> None:
        image_path = self.ui.txt_image_path.text().strip()
        message = self.ui.txt_message.toPlainText()

        if not image_path or not os.path.isfile(image_path):
            QMessageBox.warning(self, "Missing Image", "Please select a valid image file.")
            return
        if not message:
            QMessageBox.warning(self, "Empty Message", "Please enter a secret message to hide.")
            return

        output_path = os.path.join(BASE_DIR, "encoded_image.png")
        try:
            saved_path = encode_image_lsb(image_path, message, output_path)
            self.ui.txt_output.setPlainText(
                f"Steganography complete.\nEncoded image saved as:\n{saved_path}"
            )
            self.ui.txt_image_path.setText(saved_path)
            self.ui.statusbar.showMessage(f"Saved encoded image to {saved_path}")
        except Exception as exc:
            QMessageBox.warning(self, "Encrypt Error", f"Failed to hide message:\n{exc}")
            self.ui.statusbar.showMessage(f"Error: {exc}")

    def decrypt_image(self) -> None:
        image_path = self.ui.txt_image_path.text().strip()
        if not image_path or not os.path.isfile(image_path):
            QMessageBox.warning(self, "Missing Image", "Please select an encoded image file.")
            return

        try:
            decoded = decode_image_lsb(image_path)
            self.ui.txt_output.setPlainText(decoded)
            self.ui.statusbar.showMessage(f"Decoded message ({len(decoded)} chars).")
        except Exception as exc:
            QMessageBox.warning(self, "Decrypt Error", f"Failed to decode image:\n{exc}")
            self.ui.statusbar.showMessage(f"Error: {exc}")

    def clear_all(self) -> None:
        self.ui.txt_message.clear()
        self.ui.txt_output.clear()
        self.ui.statusbar.showMessage("Cleared.")


def main() -> None:
    app = QApplication(sys.argv)
    window = ImgHiddenApp()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
