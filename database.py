import sqlite3
import os

DATABASE_PATH = os.path.join(os.path.dirname(__file__), "database.db")

def get_db_connection():
    connection= sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection

def initialize_database():
    connection = get_db_connection()
    
    # User accounts
    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Add role column to existing users table
    existing_user_columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(users)").fetchall()
    }
    
    if "role" not in existing_user_columns:
        connection.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
    
    # Uploaded PDF documents
    connection.execute("""
        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            original_filename TEXT NOT NULL,
            stored_filename TEXT NOT NULL UNIQUE,
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            encrypted_filename TEXT,
            encrypted_key TEXT,
            is_encrypted INTEGER DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    
    # Add missing columns to an existing documents table
    existing_columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(documents)").fetchall()
    }
    
    new_columns = {
        "encrypted_filename": "TEXT",
        "encrypted_key": "TEXT",
        "is_encrypted": "INTEGER DEFAULT 0",
        "signed_filename": "TEXT",
        "is_signed": "INTEGER DEFAULT 0"
    }
    
    for column, data_type in new_columns.items():
        if column not in existing_columns:
            connection.execute(f"ALTER TABLE documents ADD COLUMN {column} {data_type}")
            
    # Audit logs to track user activity
    connection.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            document_id INTEGER,
            details TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (document_id) REFERENCES documents(id)
        )
    """)
            
    connection.commit()
    connection.close()