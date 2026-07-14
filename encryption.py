import base64
import json
import os

import boto3
from botocore.exceptions import ClientError

try:
    from Crypto.Cipher import AES, Blowfish, ChaCha20
    from Crypto.PublicKey import RSA
    from Crypto.Cipher import PKCS1_OAEP
    from Crypto.Random import get_random_bytes
except ImportError:
    AES = None
    Blowfish = None
    ChaCha20 = None
    RSA = None
    PKCS1_OAEP = None
    get_random_bytes = None

SUPPORTED_METHODS = ['aes', 'aes256', 'blowfish', 'chacha20', 'rsa']

METHOD_LABELS = {
    'aes':      'AES-GCM (128-bit)',
    'aes256':   'AES-256 (256-bit)',
    'blowfish': 'Blowfish (448-bit)',
    'chacha20': 'ChaCha20 (256-bit)',
    'rsa':      'RSA-2048 + AES (hybrid)',
}


def _sm_client():
    region = os.environ.get('AWS_DEFAULT_REGION', 'us-east-1')
    return boto3.client('secretsmanager', region_name=region)


def store_key_in_secrets_manager(file_id, key_data: dict) -> str:
    secret_name = f'secure-cloud-deploy/{file_id}'
    _sm_client().create_secret(
        Name=secret_name,
        SecretString=json.dumps(key_data),
    )
    return secret_name


def get_key_from_secrets_manager(secret_name: str) -> dict:
    response = _sm_client().get_secret_value(SecretId=secret_name)
    return json.loads(response['SecretString'])


def encrypt_bytes(data, method='aes'):
    method = (method or 'aes').lower()

    if method in ('aes', 'aes256'):
        key = get_random_bytes(32)
        nonce = get_random_bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        key_data = {
            'method': method,
            'key': base64.b64encode(key).decode('ascii'),
            'nonce': base64.b64encode(nonce).decode('ascii'),
            'tag': base64.b64encode(tag).decode('ascii'),
        }
        return base64.b64encode(ciphertext), key_data

    if method == 'blowfish':
        key = get_random_bytes(56)  # max 448-bit key
        iv = get_random_bytes(8)
        # pad data to Blowfish block size (8 bytes)
        pad_len = 8 - (len(data) % 8)
        padded = data + bytes([pad_len] * pad_len)
        cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)
        ciphertext = cipher.encrypt(padded)
        key_data = {
            'method': 'blowfish',
            'key': base64.b64encode(key).decode('ascii'),
            'iv': base64.b64encode(iv).decode('ascii'),
        }
        return base64.b64encode(ciphertext), key_data

    if method == 'chacha20':
        key = get_random_bytes(32)
        nonce = get_random_bytes(12)
        cipher = ChaCha20.new(key=key, nonce=nonce)
        ciphertext = cipher.encrypt(data)
        key_data = {
            'method': 'chacha20',
            'key': base64.b64encode(key).decode('ascii'),
            'nonce': base64.b64encode(nonce).decode('ascii'),
        }
        return base64.b64encode(ciphertext), key_data

    if method == 'rsa':
        rsa_key = RSA.generate(2048)
        aes_key = get_random_bytes(32)
        nonce = get_random_bytes(12)
        aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = aes_cipher.encrypt_and_digest(data)
        rsa_cipher = PKCS1_OAEP.new(rsa_key.publickey())
        encrypted_aes_key = rsa_cipher.encrypt(aes_key)
        key_data = {
            'method': 'rsa',
            'private_key': base64.b64encode(rsa_key.export_key()).decode('ascii'),
            'encrypted_aes_key': base64.b64encode(encrypted_aes_key).decode('ascii'),
            'nonce': base64.b64encode(nonce).decode('ascii'),
            'tag': base64.b64encode(tag).decode('ascii'),
        }
        return base64.b64encode(ciphertext), key_data



def decrypt_bytes(payload_bytes, secret_name: str):
    key_data = get_key_from_secrets_manager(secret_name)
    method = key_data.get('method', 'aes')
    ciphertext = base64.b64decode(payload_bytes.decode('utf-8'))

    if method in ('aes', 'aes256'):
        key = base64.b64decode(key_data['key'])
        nonce = base64.b64decode(key_data['nonce'])
        tag = base64.b64decode(key_data['tag'])
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)

    if method == 'blowfish':
        key = base64.b64decode(key_data['key'])
        iv = base64.b64decode(key_data['iv'])
        cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)
        padded = cipher.decrypt(ciphertext)
        pad_len = padded[-1]
        return padded[:-pad_len]

    if method == 'chacha20':
        key = base64.b64decode(key_data['key'])
        nonce = base64.b64decode(key_data['nonce'])
        cipher = ChaCha20.new(key=key, nonce=nonce)
        return cipher.decrypt(ciphertext)

    if method == 'rsa':
        private_key = RSA.import_key(base64.b64decode(key_data['private_key']))
        encrypted_aes_key = base64.b64decode(key_data['encrypted_aes_key'])
        nonce = base64.b64decode(key_data['nonce'])
        tag = base64.b64decode(key_data['tag'])
        rsa_cipher = PKCS1_OAEP.new(private_key)
        aes_key = rsa_cipher.decrypt(encrypted_aes_key)
        aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        return aes_cipher.decrypt_and_verify(ciphertext, tag)
