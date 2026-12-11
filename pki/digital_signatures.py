import os
import getpass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from pyhanko.sign import signers
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.keys import load_cert_from_pemder
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PRIVATE_DIR = os.path.join(BASE_DIR, "pki", "private")
PUBLIC_DIR = os.path.join(BASE_DIR, "pki", "public")
CERT_DIR = os.path.join(BASE_DIR, "pki", "certificates")

def create_user_certificate(user_id, passphrase):
    os.makedirs(CERT_DIR, exist_ok=True)
    
    private_key_path = os.path.join(PRIVATE_DIR, f"user_{user_id}_private.pem")
    
    certificate_path = os.path.join(CERT_DIR, f"user_{user_id}_certificate.pem")

    if os.path.exists(certificate_path):
        raise FileExistsError(f"Certificate already exists.")
    
    with open(private_key_path, "rb") as key_file:
        private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=passphrase.encode("utf-8")
        )
        
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, f"SDMS User {user_id}")
    ])
    
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )
    
    with open(certificate_path, "wb") as cert_file:
        cert_file.write(certificate.public_bytes(serialization.Encoding.PEM))
        
    return certificate_path

def sign_pdf(input_path, output_path, user_id, passphrase):
    private_key_path = os.path.join(PRIVATE_DIR, f"user_{user_id}_private.pem")
    
    certificate_path = os.path.join(CERT_DIR, f"user_{user_id}_certificate.pem")
    
    print("Checking input path:", os.path.abspath(input_path))
    print("File exists:", os.path.isfile(input_path))
    
    if not os.path.isfile(input_path):
        raise FileNotFoundError("Original PDF file not found.")
    
    print("Checking certificate path:", certificate_path)
    print("Certificate exists:", os.path.isfile(certificate_path))
    
    if not os.path.isfile(certificate_path):
        raise FileNotFoundError("User certificate not found.")
    
    signer = signers.SimpleSigner.load(
        private_key_path,
        certificate_path,
        key_passphrase=passphrase.encode("utf-8")
    )
    
    if signer is None:
        raise ValueError("Failed to load signing keys.")
    
    with open(input_path, "rb") as pdf_file:
        writer = IncrementalPdfFileWriter(pdf_file, strict=False)
        
        signed_pdf = signers.sign_pdf(
            writer,
            signers.PdfSignatureMetadata(field_name="Signature1"),
            signer=signer
        )
        
    with open(output_path, "wb") as output_file:
        output_file.write(signed_pdf.getvalue())
        
    return output_path

def verify_pdf(pdf_path, user_id):
    certificate_path = os.path.join(CERT_DIR, f"user_{user_id}_certificate.pem")
    
    if not os.path.isfile(pdf_path):
        raise FileNotFoundError("PDF file not found.")
    
    if not os.path.isfile(certificate_path):
        raise FileNotFoundError("User certificate not found.")
    
    trusted_cert = load_cert_from_pemder(certificate_path)
    
    validation_context = ValidationContext(trust_roots=[trusted_cert], allow_fetching=False)
    
    with open(pdf_path, "rb") as pdf_file:
        reader = PdfFileReader(pdf_file, strict=False)
        
        signatures = reader.embedded_signatures
        
        if not signatures:
            return {
                "valid": False,
                "message": "No digital signatures found."
            }
            
        results = []
        
        for signature in signatures:
            status = validate_pdf_signature(
                signature,
                signer_validation_context=validation_context
            )
            
            results.append({
                "intact": status.intact,
                "valid": status.valid,
                "trusted": status.bottom_line,
                "details": status.pretty_print_details()
            })
            
    return results
    
if __name__ == "__main__":
    user_id = input("Enter user ID: ").strip()
    
    if not user_id.isdigit() or int(user_id) <= 0:
        raise ValueError("User ID must be a positive integer.")
    
    passphrase = getpass.getpass("Enter your private key passphrase: ")
    
    certificate_path = create_user_certificate(int(user_id), passphrase)
    
    print("Certificate generated successfully.")
    print(f"Saved at: {certificate_path}")