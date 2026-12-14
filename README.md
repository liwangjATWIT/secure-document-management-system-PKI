# Secure Document Management System (SDMS) with PKI

## Project Overview
The Secure Document Management System (SDMS) is a web-based application developed using Python and Flask to protect PDF documents through Public Key Infrastructure (PKI) and additional security mechanisms. As more information is stored and shared digitally, protecting documents from unauthorized access, disclosure, and modification has become increasingly important. 

This project addresses these concerns by combining user authentication, hybrid encryption, digital signatures, role-based access control, and audit logging into a centralized document management application. The system allows users to register, log in, upload, encrypt, decrpt, digtally sign, verify, and manage PDF documents. It also provides a separate manager dashboard for reviewing recorded system activities. The application was developed as a small scale prototype for a Secure Software Development course. A healthcare organization is used as a motivation example to demonstrate the importance of protecting sensitive documents. No real patient information is used. 

## Project Objective
The main objectives of this project are:
- Develop a secure PDF document management web application.
- Implement user registration and authentication.
- Protect PDF documents using hybrid encryption.
- Use PKI and RSA key pairs for cryptographic operations.
- Implement digital signatures to verify document integrity and authenticity.
- Apply role-based access control to restrict document access.
- Maintain audit records of important system activities.
- Evaluate the application through functional and security-oriented testing.

## Security Features

### User Authentication
- User registration and login.
- Password hashing before storing account information.
- Session-based authentication.
- Separate permissions for regular users and managers.
- Protected application routes.
- Logout functionality.

### Hybrid PDF Encryption
The application uses hybrid encryption to protect PDF documents.

- AES-256-GCM encrypts the PDF document contents.
- RSA-OAEP with SHA-256 encrypts and protects the AES encryption key.
- Each user has an individual RSA public and private key pair.
- Private keys are protected using user-provided passphrases.
- Decryption requires the corresponding private key and passphrase.

AES-GCM also provides authenticated encryption, allowing the application to detect invalid or modified encrypted data during decryption.

### Digital Signatures and Certificate Verification
The application uses the pyHanko library to support PDF digital signatures.

- Users can digitally sign PDF documents using their RSA private keys.
- Digital signatures help verify document integrity and signer authenticity.
- Signature verification checks whether the signed document has been modified.
- Certificate verification checks trust within the application's configured certificate environment.

The current implementation uses locally configured self-signed certificates rather than certificates issued by an external Certificate Authority.

### Role-Based Access Control
The application provides two account roles:

**Regular Users**
- Upload PDF documents.
- Encrypt and decrypt their documents.
- Digitally sign and verify PDFs.
- Download and manage their own documents.
- Cannot access other users' documents through normal application access.

**Managers**
- Access a separate manager dashboard.
- Review recorded system activities.
- Monitor available audit records.

### Audit Logging
The application includes an audit logging feature to record important activities.

Examples include:
- Successful logins and logouts.
- Document uploads.
- Document downloads and decryption.
- Digital signing activities.

Audit records can include the associated user, document, action details, and timestamp.

## 4. Technologies Used
| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Flask | Web application framework |
| SQLite | Database management |
| HTML | Frontend structure |
| CSS | User interface styling |
| Python Cryptography | Encryption and RSA key management |
| pyHanko | PDF digital signatures and verification |
| AES-256-GCM | PDF encryption |
| RSA-OAEP with SHA-256 | AES key protection |
| PKI | Public and private keys and digital certificates |

## System Architecture
The application follows a centralized web application architecture.

**Frontend**
- HTML and CSS provide the user interface.
- Separate dashboards are available for regular users and managers.

**Backend**
- Python and Flask handle authentication, document operations, encryption, digital signatures, and access permissions.

**Database**
- SQLite stores user account information, document metadata, and audit records.

**Cryptographic Components**
- RSA key pairs and digital certificates support encryption and digital signatures.
- AES-256-GCM protects PDF document contents.
- RSA-OAEP protects the AES encryption keys.

**Document Storage**
- Uploaded PDFs, encrypted documents, and signed documents are stored in separate locations.

## Installation and Setup
Follow these instructions to run the application locally using Visual Studio Code.

### Step 1: Open the Project
Open Visual Studio Code

### Step 2: Create a Virtual Environment
Run the following command in the VS Code terminal:

```powershell
python -m venv .venv
```

### Step 3: Activate the Virtual Environment
For Windows PowerShell:

```powershell
.venv\Scripts\Activate
```

### Step 4: Install the Required Dependencies
Install the project dependencies using:

```powershell
pip install -r requirements.txt
```

### Step 5: Configure the Application
Make sure any required environment variables and application settings are configured.

If the application uses a `.env` file, create it locally and provide the required settings.

Do not upload `.env` files, private RSA keys, or sensitive credentials to a public GitHub repository.

### Step 6: Start the Flask Application
Run:

```powershell
python app.py
```

Once Flask starts successfully, open your browser and navigate to:

```text
http://127.0.0.1:5000
```

The application should now be available locally.

## Demo Accounts and Login Instructions
The following accounts were created for testing and demonstration purposes.

### Regular User Account
| Field | Value |
|---|---|
| Account Type | Regular User |
| Email | user1@gmail.com |
| Password | 12345678 |
| Private Key Passphrase | 12345678 |

The regular user's account password and private-key passphrase are both `12345678`.

### Manager Account
| Field | Value |
|---|---|
| Account Type | Manager |
| Email | manager@gmail.com |
| Password | 01234567 |

The manager account is used to access the separate manager dashboard and review available audit records.

### How to Sign In
1. Start the Flask application using `python app.py`.
2. Open `http://127.0.0.1:5000` in your browser.
3. Navigate to the login page.
4. Enter the email address and password for one of the demo accounts.
5. Click the login button.

After successful authentication:
- The regular user should be redirected to the user dashboard.
- The manager should be redirected to the manager dashboard.

### How to Test the Regular User Account
Sign in using:

```text
Email: user1@gmail.com
Password: 12345678
```

The following features can be tested:
1. Upload a PDF document.
2. Encrypt the uploaded PDF.
3. Decrypt the encrypted PDF using the private-key passphrase.
4. Digitally sign a PDF document.
5. Verify a digital signature.
6. Download documents.
7. Log out and test access restrictions.

### How to Test the Manager Account
Sign in using:

```text
Email: manager@gmail.com
Password: 01234567
```

The following features can be tested:
1. Access the manager dashboard.
2. Review available audit records.
3. View recorded user activities.
4. Log out of the manager dashboard.

**Important:** These accounts are intended only for local testing. Do not use these credentials in a production environment. Remove or change demonstration credentials before publishing the repository publicly.

## Testing and Evaluation
Functional and security-oriented testing was performed to evaluate the main application features.

| Testing Area | Testing Method | Result |
|---|---|---|
| User Registration | Register accounts and test duplicate registration | Passed |
| Authentication | Test valid and invalid login attempts | Passed |
| Session Management | Attempt to access protected pages after logout | Passed |
| PDF Encryption | Encrypt a PDF document | Passed |
| PDF Decryption | Decrypt an encrypted PDF | Passed |
| Digital Signatures | Sign and verify a PDF | Passed |
| Certificate Trust | Verify a signed PDF using the configured certificate | Passed |
| Access Control | Attempt to access another user's documents | Passed |
| Manager Permissions | Access manager dashboard and review audit records | Passed |
| Audit Logging | Review recorded login, logout, upload, and decryption/download activities | Partially Tested |

### Digital Signature Verification Results
The application successfully reported the following verification results during testing:
- Document Integrity: Valid
- Digital Signature: Valid
- Certificate Trust: Trusted

Certificate trust was established within the application's locally configured trust environment.

Additional testing is needed to evaluate document modification scenarios and a wider range of security threats.

## Limitations
The current implementation has several limitations:
- **Certificate Management:** Uses locally configured self-signed certificates instead of an external Certificate Authority.
- **Audit Logging:** Logging coverage needs to be expanded.
- **Key Management:** Private-key storage and management could be improved.
- **Security Protections:** Stronger session protection and CSRF protection are needed.
- **Document Support:** Currently supports PDF documents only.
- **Deployment:** The application is a local prototype and is not production-ready.

## Future Improvements
Potential improvements include:
- Integrating an external Certificate Authority.
- Implementing certificate renewal and revocation.
- Improving private-key storage and management.
- Strengthening session protection and adding CSRF protection.
- Expanding audit logging to capture more detailed system activities.
- Supporting additional document formats, such as Word documents.
- Testing with larger document collections.
- Conducting more extensive security and penetration testing.