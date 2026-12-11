import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PRIVATE_DIR = os.path.join(BASE_DIR, "pki", "private")
PUBLIC_DIR = os.path.join(BASE_DIR, "pki", "public")

def encrypt_pdf(pdf_data, user_id):
    # Find the user's RSA public key
    public_key_path = os.path.join(PUBLIC_DIR, f"user_{user_id}_public.pem")
    
    if not os.path.exists(public_key_path):
        raise FileNotFoundError("RSA public key for the user not found.")
    
    with open(public_key_path, "rb") as key_file:
        public_key = serialization.load_pem_public_key(key_file.read())
        
    # Generate a random AES key
    aes_key = AESGCM.generate_key(bit_length=256)
    
    # Generate a random 12-byte nonce
    nonce = os.urandom(12)
    
    # Encrypt PDF contents using AES-GCM
    aesgcm = AESGCM(aes_key)
    encrypted_pdf = aesgcm.encrypt(nonce, pdf_data, None)
    
    # Protect the AES key using the RSA public key
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # Store nonce before encrypted PDF data
    encrypted_data = nonce + encrypted_pdf
    
    return encrypted_data, encrypted_aes_key

def decrypt_pdf(encrypted_data, encrypted_aes_key, user_id, passphrase):
    # Find the user's RSA private key
    private_key_path = os.path.join(PRIVATE_DIR, f"user_{user_id}_private.pem")
    
    if not os.path.exists(private_key_path):
        raise FileNotFoundError("RSA private key not found.")
    
    with open(private_key_path, "rb") as key_file:
        private_key = serialization.load_pem_private_key(key_file.read(), password=passphrase.encode("utf-8"))
        
    # Recover the AES key using RSA
    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # Separate the nonce and encrypted PDF contents
    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]
    
    # Decrypt the PDF using AES-GCM
    aesgcm = AESGCM(aes_key)
    
    return aesgcm.decrypt(nonce, ciphertext, None)