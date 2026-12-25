import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

PLATFORMS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "platforms"))
if os.path.isdir(PLATFORMS_DIR) and not os.environ.get("QT_QPA_PLATFORM_PLUGIN_PATH"):
    os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = PLATFORMS_DIR

from PyQt5.QtWidgets import QApplication, QMainWindow, QMessageBox

from blockchain import Blockchain
from ui.blockchain_ui import Ui_MainWindow


class BlockchainApp(QMainWindow):
    """PyQt5 GUI for the Blockchain simulator."""

    def __init__(self):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)

        self.blockchain = Blockchain()

        self.ui.btn_add_tx.clicked.connect(self.add_transaction)
        self.ui.btn_mine.clicked.connect(self.mine_block)
        self.ui.btn_validate.clicked.connect(self.validate_chain)
        self.ui.btn_reset.clicked.connect(self.reset_chain)

        self.refresh_views()
        self.ui.statusbar.showMessage("Ready - add transactions and mine a new block.")

    def add_transaction(self) -> None:
        sender = self.ui.txt_sender.text().strip()
        receiver = self.ui.txt_receiver.text().strip()
        amount_text = self.ui.txt_amount.text().strip()

        if not sender or not receiver or not amount_text:
            QMessageBox.warning(self, "Invalid Input", "Please enter sender, receiver, and amount.")
            return

        try:
            amount = int(amount_text) if amount_text.isdigit() else float(amount_text)
        except ValueError:
            QMessageBox.warning(self, "Invalid Amount", "Amount must be a valid number.")
            return

        next_index = self.blockchain.add_transaction(sender, receiver, amount)
        self.refresh_views()
        self.ui.statusbar.showMessage(
            f"Added transaction ({sender} -> {receiver}: {amount}) for Block #{next_index}"
        )

    def mine_block(self) -> None:
        previous_block = self.blockchain.get_previous_block()
        previous_proof = previous_block.proof
        new_proof = self.blockchain.proof_of_work(previous_proof)
        previous_hash = previous_block.hash
        self.blockchain.add_transaction("Genesis", "Miner", 1)
        new_block = self.blockchain.create_block(new_proof, previous_hash)

        self.refresh_views()
        self.ui.statusbar.showMessage(
            f"Mined Block #{new_block.index} with proof = {new_block.proof}"
        )

    def validate_chain(self) -> None:
        is_valid = self.blockchain.is_chain_valid(self.blockchain.chain)
        status_text = "Is Blockchain Valid: True" if is_valid else "Is Blockchain Valid: False"
        self.ui.statusbar.showMessage(status_text)
        QMessageBox.information(self, "Blockchain Validation", status_text)

    def reset_chain(self) -> None:
        self.blockchain = Blockchain()
        self.refresh_views()
        self.ui.statusbar.showMessage("Blockchain reset to Genesis Block.")

    def refresh_views(self) -> None:
        if not self.blockchain.current_transactions:
            self.ui.txt_pending.setPlainText("(No pending transactions)")
        else:
            pending_lines = [
                f"{idx}. {tx['sender']} -> {tx['receiver']} : {tx['amount']}"
                for idx, tx in enumerate(self.blockchain.current_transactions, start=1)
            ]
            self.ui.txt_pending.setPlainText("\n".join(pending_lines))

        block_lines = []
        for block in self.blockchain.chain:
            block_lines.append(f"Block #{block.index}")
            block_lines.append(f"Timestamp: {block.timestamp}")
            block_lines.append(f"Transactions: {block.transactions}")
            block_lines.append(f"Proof: {block.proof}")
            block_lines.append(f"Previous Hash: {block.previous_hash}")
            block_lines.append(f"Hash: {block.hash}")
            block_lines.append("-" * 50)
        self.ui.txt_chain.setPlainText("\n".join(block_lines))


def main() -> None:
    app = QApplication(sys.argv)
    window = BlockchainApp()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
