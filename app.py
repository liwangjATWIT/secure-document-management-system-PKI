from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from database import get_db_connection, initialize_database
from io import BytesIO
from cryptography.exceptions import InvalidTag
from pki.document_crypto import encrypt_pdf, decrypt_pdf
from pki.digital_signatures import sign_pdf, verify_pdf

import os
import uuid
import shutil
import base64

# Initialize the Flask application
app = Flask(__name__)

# Set a secret key for session management
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "dev-only-change-this-secret"
)

# PDF upload settings
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

UPLOAD_FOLDER = os.path.join(BASE_DIR, "documents", "uploads")
ENCRYPTED_FOLDER = os.path.join(BASE_DIR, "documents", "encrypted")
SIGNED_FOLDER = os.path.join(BASE_DIR, "documents", "signed")

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(ENCRYPTED_FOLDER, exist_ok=True)
os.makedirs(SIGNED_FOLDER, exist_ok=True)

#Initialize the database
initialize_database()

# Record user activity for audit log
def log_activity(user_id, action, document_id=None, details=None):
    connection = get_db_connection()
    try:
        connection.execute(
        """
        INSERT INTO audit_logs (user_id, action, document_id, details)
        VALUES (?, ?, ?, ?)
        """,
        (user_id, action, document_id, details)
        )
        connection.commit()
    finally:
        connection.close()
        
# Manager dashboard
@app.route("/manager-dashboard")
def manager_dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    
    if session.get("role") != "manager":
        abort(403)
        
    connection = get_db_connection()
    
    try:
        logs = connection.execute(
            """
            SELECT
                audit_logs.id,
                users.username,
                audit_logs.action,
                audit_logs.document_id,
                audit_logs.details,
                audit_logs.created_at
            FROM audit_logs
            LEFT JOIN users ON audit_logs.user_id = users.id
            ORDER BY audit_logs.created_at DESC
            """
        ).fetchall()
    finally:
        connection.close()
    
    return render_template("manager_dashboard.html", username=session["username"], logs=logs)


# Home page
@app.route("/")
def home():
    return render_template("index.html")

# User registration
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        
        if not username or not email or not password:
            flash("All fields are required.")
            return redirect(url_for("register"))
        
        if len(password) < 8:
            flash("Password must be at least 8 characters.")
            return redirect(url_for("register"))
        
        password_hash = generate_password_hash(password)
        
        connection = get_db_connection()
        
        try:
            connection.execute(
                """
                INSERT INTO users (username, email, password_hash)
                VALUES (?, ?, ?)
                """,
                (username, email, password_hash)
            )
            
            connection.commit()
            
        except Exception:
            flash("An error occurred: This email may already be registered under an account.")
            return redirect(url_for("register"))
        
        finally:
            connection.close()
            
        flash("Account registration successful! Please log in.")
        return redirect(url_for("login"))
    
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        
        connection = get_db_connection()
        
        user = connection.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()
        
        connection.close()
        
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            log_activity(
                user["id"],
                "Login Successful",
                details="User logged into the system."
            )

            if user["role"] == "manager":
                return redirect(url_for("manager_dashboard"))

            return redirect(url_for("dashboard"))

        flash("Invalid email or password.")
        
    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    
    connection = get_db_connection()
    
    documents = connection.execute(
        """
        SELECT id, original_filename, uploaded_at, is_encrypted, signed_filename, is_signed
        FROM documents
        WHERE user_id = ?
        ORDER BY uploaded_at DESC
        """,
        (session["user_id"],)
    ).fetchall()
    
    connection.close()
    
    return render_template("dashboard.html", username=session["username"], documents=documents)

@app.route("/upload", methods=["GET", "POST"])
def upload_document():
    if "user_id" not in session:
        return redirect(url_for("login"))
    
    if "document" not in request.files:
        flash("Please select a PDF to upload.")
        return redirect(url_for("dashboard"))
    
    file = request.files["document"]
    
    if not file or file.filename == "":
        flash("Please select a file.")
        return redirect(url_for("dashboard"))
    
    # Check file extension
    safe_original_name = secure_filename(file.filename)
    
    if not safe_original_name or not safe_original_name.lower().endswith(".pdf"):
        flash("Only PDF files are allowed.")
        return redirect(url_for("dashboard"))
    
    # Check PDF file signature
    file_header = file.stream.read(5)
    file.stream.seek(0)
    
    if file_header != b"%PDF-":
        flash("The uploaded file is not a valid PDF.")
        return redirect(url_for("dashboard"))
    
    # Generate a unique filename for storage
    stored_filename = f"{uuid.uuid4().hex}.pdf"
    
    upload_path = os.path.join(app.config["UPLOAD_FOLDER"], stored_filename)
    
    # Save the file to the uploads directory
    connection = get_db_connection()
    
    try:
        with open(upload_path, "xb") as destination:
            shutil.copyfileobj(file.stream, destination)
            
            cursor = connection.execute(
                """
                INSERT INTO documents (user_id, original_filename, stored_filename)
                VALUES (?, ?, ?)
                """,
                
                (session["user_id"], safe_original_name, stored_filename)
            )
            
            document_id = cursor.lastrowid
            connection.commit()
            
    except FileExistsError:
        if os.path.exists(upload_path):
            os.remove(upload_path)
            
        flash("An error occurred while uploading the file.")
        return redirect(url_for("dashboard"))
    
    finally:
        connection.close()
        
    log_activity(session["user_id"], "PDF Uploaded", document_id, safe_original_name)
        
    flash("PDF uploaded successfully!")
    return redirect(url_for("dashboard"))

# Download a document
@app.route("/download/<int:document_id>/download")
def download_document(document_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    
    connection = get_db_connection()
    
    document = connection.execute(
        """
        SELECT *
        FROM documents
        WHERE id = ? AND user_id = ?
        """,
        (document_id, session["user_id"])
    ).fetchone()
    
    connection.close()
    
    # Reject if the document does not exist or does not belong to the user
    if document is None:
        abort(404)
        
    # Encrypted documents must be downloaded through decryption
    if document["is_encrypted"]:
        flash("This document is encrypted. Please decrypt it before downloading.")
        return redirect(url_for("dashboard"))
        
    file_path = os.path.join(app.config["UPLOAD_FOLDER"], document['stored_filename'])
    
    if not os.path.exists(file_path):
        abort(404)
        
    # Record successful download initiation in the audit log
    log_activity(session["user_id"], "PDF Downloaded", document["id"], document["original_filename"])
        
    return send_file(file_path, as_attachment=True, download_name=document["original_filename"], mimetype="application/pdf")  

# Encrypt a PDF document
@app.route("/documents/<int:document_id>/encrypt", methods=["POST"])
def encrypt_document(document_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    
    connection = get_db_connection()
    
    document = connection.execute(
        """
        SELECT *
        FROM documents
        WHERE id = ? AND user_id = ?
        """,
        (document_id, session["user_id"])
    ).fetchone()
    
    connection.close()
    
    if document is None:
        abort(404)
        
    if document["is_encrypted"]:
        flash("This document is already encrypted.")
        return redirect(url_for("dashboard"))
    
    original_path = os.path.join(app.config["UPLOAD_FOLDER"], document["stored_filename"])
    
    if not os.path.isfile(original_path):
        abort(404)
        
    encrypted_path = os.path.join(ENCRYPTED_FOLDER, f"{uuid.uuid4().hex}.enc")
    
    try:
        # Read the original PDF data
        with open(original_path, "rb") as pdf_file:
            pdf_data = pdf_file.read()
            
        # Encrypt the PDF data using AES and RSA
        encrypted_data, encrypted_aes_key = encrypt_pdf(pdf_data, session["user_id"])
        
        # Save the encrypted PDF
        with open(encrypted_path, "xb") as encrypted_file:
            encrypted_file.write(encrypted_data)
        
        # Update the database
        connection = get_db_connection()
        
        try:  
            connection.execute(
                """
                UPDATE documents
                SET encrypted_filename = ?,
                    encrypted_key = ?,
                    is_encrypted = 1
                WHERE id = ? AND user_id = ?
                """,
                (
                    os.path.basename(encrypted_path),
                    base64.b64encode(encrypted_aes_key).decode("ascii"),
                    document_id,
                    session["user_id"]
                )
            )
        
            connection.commit()
            
        finally:
            connection.close()
        
        flash("PDF document encrypted successfully!")
        
    except FileNotFoundError:
        if os.path.exists(encrypted_path):
            os.remove(encrypted_path)
            
        flash("Encryption failed: RSA public key could not be found.")
        
    except Exception as e:
        app.logger.exception("PDF encryption failed")
        
        if os.path.exists(encrypted_path):
            os.remove(encrypted_path)
        
        flash(f"An error occurred during encryption: {e}")
        
    return redirect(url_for("dashboard"))

# Decrypt a PDF document
@app.route("/documents/<int:document_id>/decrypt", methods=["POST"])
def decrypt_document(document_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    
    # Find the document belonging to the user
    connection = get_db_connection()
    
    document = connection.execute(
        """
        SELECT *
        FROM documents
        WHERE id = ? AND user_id = ?
        """,
        (document_id, session["user_id"])
    ).fetchone()
    
    connection.close()
    
    if document is None:
        abort(404)
        
    if not document["is_encrypted"]:
        flash("This document is not encrypted.")
        return redirect(url_for("dashboard"))
    
    # Get the private key passphrase
    passphrase = request.form.get("passphrase", "")
    
    if not passphrase:
        flash("Please enter your private key passphrase to decrypt the document.")
        return redirect(url_for("dashboard"))
    
    encrypted_path = os.path.join(ENCRYPTED_FOLDER, document["encrypted_filename"])
    
    if not os.path.isfile(encrypted_path):
        abort(404)
        
    try:
        # Read encrypted PDF data
        with open(encrypted_path, "rb") as encrypted_file:
            encrypted_data = encrypted_file.read()
            
        # Decode the encrypted AES key from the database
        encrypted_aes_key = base64.b64decode(document["encrypted_key"], validate=True)
        
        # Decrypt the PDF data using RSA and AES
        pdf_data = decrypt_pdf(encrypted_data, encrypted_aes_key, session["user_id"], passphrase)
        
        # Record successful decryption and download initiation
        log_activity(session["user_id"], "PDF Decrypted and Downloaded", document["id"], document["original_filename"])
        
        flash("PDF decrypted successfully!")
        
        # Send the decrypted PDF to the user
        return send_file(
            BytesIO(pdf_data),
            as_attachment=True,
            download_name=document["original_filename"],
            mimetype="application/pdf"
        )
        
    except FileNotFoundError:
        flash("Decryption failed: Encrypted document or private key could not be found.")
        
    except ValueError:
        flash("Decryption failed: Invalid private key passphrase or invalid encrypted key.")
        
    except InvalidTag:
        flash("Decryption failed: The encrypted data may have been modified.")
        
    except Exception as e:
        app.logger.exception("PDF decryption failed")
        flash(f"An error occurred during decryption: {e}")
    
    return redirect(url_for("dashboard"))

# Digitally sign a PDF document
@app.route("/documents/<int:document_id>/sign", methods=["POST"])
def sign_document(document_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    
    connection = get_db_connection()
    
    document = connection.execute(
        """
        SELECT *
        FROM documents
        WHERE id = ? AND user_id = ?
        """,
        (document_id, session["user_id"])
    ).fetchone()
    
    connection.close()
    
    if document is None:
        abort(404)
        
    if document["is_encrypted"]:
        flash("Please decrypt the document before signing it.")
        return redirect(url_for("dashboard"))
    
    if document["is_signed"]:
        flash("This document has already been signed.")
        return redirect(url_for("dashboard"))
    
    passphrase = request.form.get("passphrase", "")
    
    if not passphrase:
        flash("Please enter your private key passphrase.")
        return redirect(url_for("dashboard"))
    
    original_path = os.path.join(app.config["UPLOAD_FOLDER"], document["stored_filename"])
    
    signed_filename = f"{uuid.uuid4().hex}.pdf"
    signed_path = os.path.join(SIGNED_FOLDER, signed_filename)
    
    try:
        sign_pdf(original_path, signed_path, session["user_id"], passphrase)
        
        log_activity(session["user_id"], "PDF Signed", document["id"], document["original_filename"])

        connection = get_db_connection()
        
        try:
            connection.execute(
                """
                UPDATE documents
                SET signed_filename = ?, is_signed = 1
                WHERE id = ? AND user_id = ?
                """,
                (signed_filename, document_id, session["user_id"])
            )
            
            connection.commit()
            
        finally:
            connection.close()
            
        flash("PDF document digitally signed successfully!")
        
    except FileNotFoundError:
        if os.path.exists(signed_path):
            os.remove(signed_path)
        flash("Signing failed: Your private key, certificate, or PDF could not be found.")
        
    except ValueError:
        if os.path.exists(signed_path):
            os.remove(signed_path)
        flash("Signing failed: Please check your private key passphrase.")
        
    except Exception as e:
        app.logger.exception("PDF signing failed")
        
        if os.path.exists(signed_path):
            os.remove(signed_path)
        flash(f"An error occurred during signing: {e}")
        
    return redirect(url_for("dashboard"))

# Verify a digitally signed PDF document
@app.route("/documents/<int:document_id>/verify", methods=["POST"])
def verify_document(document_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    
    connection = get_db_connection()
    
    document = connection.execute(
    """
    SELECT *
    FROM documents
    WHERE id = ? AND user_id = ?
    """,
    (document_id, session["user_id"])
    ).fetchone()
    
    connection.close()
    
    if document is None:
        abort(404)
        
    if not document["is_signed"] or not document["signed_filename"]:
        flash("This document has not been digitally signed.")
        return redirect(url_for("dashboard"))
    
    signed_path = os.path.join(SIGNED_FOLDER, os.path.basename(document["signed_filename"]))
    
    if not os.path.isfile(signed_path):
        flash("The signed PDF file could not be found.")
        return redirect(url_for("dashboard"))
    
    try:
        results = verify_pdf(signed_path, session["user_id"])
        
        if isinstance(results, dict):
            flash(results["message"])
            return redirect(url_for("dashboard"))
        
        integrity_ok = all(result["intact"] for result in results)
        signature_ok = all(result["valid"] for result in results)
        
        trusted_ok = all(result["trusted"] for result in results)
        
        flash(
            f"Verification results - "
            f"Integrity: {'Valid' if integrity_ok else 'Invalid'}; "
            f"Signature: {'Valid' if signature_ok else 'Invalid'}; "
            f"Certificate trust: {'Trusted' if trusted_ok else 'Not trusted'}."
        )
        
    except Exception as e:
        app.logger.exception("PDF signature verification failed")
        flash(f"An error occurred while verifying the PDF signature: {e}")

    return redirect(url_for("dashboard"))

# Logout route
@app.route("/logout", methods=["POST"])
def logout():
    if "user_id" in session:
        log_activity(
            session["user_id"],
            "Logout",
            details="User logged out of the system."
        )

    session.clear()
    flash("You have been logged out.")
    return redirect(url_for("login"))
  
# Handle files larger than the upload limit
@app.errorhandler(413)
def file_too_large(error):
    flash("The uploaded file is too large. Maximum size is 10MB.")
    return redirect(url_for("dashboard"))

# Run application
if __name__ == "__main__":
    app.run(debug=True)
