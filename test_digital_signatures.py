import os
import getpass
from pki.digital_signatures import sign_pdf, verify_pdf

input_path = input("Enter the path to an original PDF: ").strip().strip('"')
signed_folder = os.path.join("documents", "signed")
os.makedirs(signed_folder, exist_ok=True)

output_path = os.path.abspath(
    os.path.join(signed_folder, "test_signed.pdf")
)

input_path = os.path.abspath(input_path)

passphrase = getpass.getpass("Enter your private-key passphrase: ")

try:
    print("\nInput PDF:", input_path)
    print("Input exists:", os.path.isfile(input_path))

    print("\nTesting PDF signing...")
    sign_pdf(input_path, output_path, 1, passphrase)
    print("PDF signed successfully!")

    print("\nSigned PDF:", output_path)
    print("Signed PDF exists:", os.path.isfile(output_path))

    print("\nTesting signature verification...")
    results = verify_pdf(output_path, 1)

    print("\nSignature verification results:")
    for result in results:
        print("Cryptographic integrity:", result["intact"])
        print("Signature valid:", result["valid"])
        print("Overall validation:", result["trusted"])
        print(result["details"])

except Exception as error:
    print("\nAn error occurred:", repr(error))