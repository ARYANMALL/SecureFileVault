import os
import hashlib
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from cryptography.fernet import Fernet
import base64

LEGACY_SALT = b'salt_123'

def generate_rsa_keypair():
    key = RSA.generate(2048)
    private_pem = key.export_key()
    public_pem = key.publickey().export_key()
    return private_pem, public_pem

def encrypt_private_key_with_password(private_pem: bytes, password: str, salt: bytes = None) -> bytes:
    if salt is None:
        # Backward-compatible default; new users should pass random per-user salt.
        salt = LEGACY_SALT
    kdf = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000, dklen=32)
    fernet_key = base64.urlsafe_b64encode(kdf)
    f = Fernet(fernet_key)
    return f.encrypt(private_pem)

def decrypt_private_key_with_password(encrypted_private_pem: bytes, password: str, salt: bytes = None) -> bytes:
    if salt is None:
        salt = LEGACY_SALT
    kdf = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000, dklen=32)
    fernet_key = base64.urlsafe_b64encode(kdf)
    f = Fernet(fernet_key)
    return f.decrypt(encrypted_private_pem)

def compute_file_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sign_hash(data_hash: str, private_key_pem: bytes) -> bytes:
    key = RSA.import_key(private_key_pem)
    h = SHA256.new(data_hash.encode())
    signature = pkcs1_15.new(key).sign(h)
    return signature

def verify_signature(data_hash: str, signature: bytes, public_key_pem: bytes) -> bool:
    try:
        key = RSA.import_key(public_key_pem)
        h = SHA256.new(data_hash.encode())
        pkcs1_15.new(key).verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False

def encrypt_file_with_aes(file_data: bytes):
    aes_key = get_random_bytes(32)
    nonce = get_random_bytes(12)
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(file_data)
    return {
        'ciphertext': ciphertext,
        'nonce': nonce,
        'tag': tag,
        'aes_key': aes_key
    }

def decrypt_file_with_aes(encrypted_data: dict) -> bytes:
    cipher = AES.new(encrypted_data['aes_key'], AES.MODE_GCM, nonce=encrypted_data['nonce'])
    plaintext = cipher.decrypt_and_verify(encrypted_data['ciphertext'], encrypted_data['tag'])
    return plaintext

def encrypt_aes_key_with_rsa(aes_key: bytes, public_key_pem: bytes) -> bytes:
    rsa_key = RSA.import_key(public_key_pem)
    cipher_rsa = PKCS1_OAEP.new(rsa_key)
    return cipher_rsa.encrypt(aes_key)

def decrypt_aes_key_with_rsa(encrypted_aes_key: bytes, private_key_pem: bytes) -> bytes:
    rsa_key = RSA.import_key(private_key_pem)
    cipher_rsa = PKCS1_OAEP.new(rsa_key)
    return cipher_rsa.decrypt(encrypted_aes_key)