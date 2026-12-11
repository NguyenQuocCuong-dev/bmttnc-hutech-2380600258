import os
import rsa

KEYS_DIR = os.path.join(os.path.dirname(__file__), 'keys')
if not os.path.exists(KEYS_DIR):
    os.makedirs(KEYS_DIR)


class RSACipher:
    def __init__(self):
        pass

    def generate_keys(self):
        (public_key, private_key) = rsa.newkeys(1024)
        with open(os.path.join(KEYS_DIR, 'publicKey.pem'), 'wb') as p:
            p.write(public_key.save_pkcs1('PEM'))
        with open(os.path.join(KEYS_DIR, 'privateKey.pem'), 'wb') as p:
            p.write(private_key.save_pkcs1('PEM'))

    def load_keys(self):
        with open(os.path.join(KEYS_DIR, 'publicKey.pem'), 'rb') as p:
            public_key = rsa.PublicKey.load_pkcs1(p.read())
        with open(os.path.join(KEYS_DIR, 'privateKey.pem'), 'rb') as p:
            private_key = rsa.PrivateKey.load_pkcs1(p.read())
        return private_key, public_key

    def encrypt(self, message, key):
        return rsa.encrypt(message.encode('ascii'), key)

    def decrypt(self, ciphertext, key):
        try:
            return rsa.decrypt(ciphertext, key).decode('ascii')
        except rsa.DecryptionError:
            return False

    def sign(self, message, key):
        return rsa.sign(message.encode('ascii'), key, 'SHA-1')

    def verify(self, message, signature, key):
        try:
            return rsa.verify(message.encode('ascii'), signature, key) == 'SHA-1'
        except rsa.VerificationError:
            return False
