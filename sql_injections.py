"""
Task 2: Detecting & Preventing Data Leaks Using SQL Injection
----------------------------------------------------------------
A small cloud-based web service that:
1. Blocks SQL injection attacks (by never inserting raw user text into SQL)
2. Encrypts user passwords with AES-256 before storing them
3. Requires a secret "capability code" before accepting any request
4. Is accessible over the internet as a website/API
 
SETUP:
1. pip install flask psycopg2-binary pycryptodome
2. Update DB_CONFIG and CAPABILITY_CODE below
3. Run this script
4. It starts a local web server you can test with a browser or Postman
"""
 
from flask import Flask, request, jsonify
import psycopg2
import hashlib
import base64
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
 
app = Flask(__name__)
 
# -------------------------------------------------
# 1. CLOUD DATABASE CONNECTION (same DB as Task 1)
# -------------------------------------------------
DB_CONFIG = {
    "dsn": "postgresql://postgres.qwzscisltmrwwjpyrepm:YOUR_ACTUAL_PASSWORD@aws-0-ap-northeast-1.pooler.supabase.com:5432/postgres"
}
 
def get_connection():
    return psycopg2.connect(DB_CONFIG["dsn"])
 
 
# -------------------------------------------------
# 2. CAPABILITY CODE (secret access key to the system)
# -------------------------------------------------
# Anyone calling this API must send this exact code, or they get rejected.
CAPABILITY_CODE = "MY-SECRET-CODE-1234"
 
 
# -------------------------------------------------
# 3. AES-256 ENCRYPTION (to protect stored passwords)
# -------------------------------------------------
# AES-256 needs a 32-byte (256-bit) secret key.
# In a real product this would be kept outside the code (in an env variable).
AES_KEY = hashlib.sha256(b"my-super-secret-encryption-key").digest()
 
def encrypt_password(plain_text):
    cipher = AES.new(AES_KEY, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(plain_text.encode())
    # Store nonce + tag + ciphertext together so we can decrypt later if needed
    combined = cipher.nonce + tag + ciphertext
    return base64.b64encode(combined).decode()
 
 
# -------------------------------------------------
# 4. CREATE TABLE (run once)
# -------------------------------------------------
def setup_table():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username TEXT UNIQUE,
            encrypted_password TEXT,
            created_at TIMESTAMP DEFAULT NOW()
        );
    """)
    conn.commit()
    cur.close()
    conn.close()
    print("Users table ready.")
 
 
# -------------------------------------------------
# 5. SIGNUP ENDPOINT (this is what stops SQL injection)
# -------------------------------------------------
@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json()
 
    # ---- Capability code check (layer 1 of security) ----
    if not data or data.get("capability_code") != CAPABILITY_CODE:
        return jsonify({"error": "Unauthorized: invalid capability code"}), 401
 
    username = data.get("username")
    password = data.get("password")
 
    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400
 
    # ---- Encrypt password (layer 2 of security) ----
    encrypted = encrypt_password(password)
 
    conn = get_connection()
    cur = conn.cursor()
    try:
        # IMPORTANT: We use %s placeholders, NOT string formatting like
        # f"INSERT INTO users VALUES ('{username}', ...)".
        # This is what actually prevents SQL injection: the database driver
        # treats "username" and "encrypted" strictly as DATA, never as code,
        # no matter what text the user types in.
        cur.execute(
            "INSERT INTO users (username, encrypted_password) VALUES (%s, %s)",
            (username, encrypted)
        )
        conn.commit()
        return jsonify({"message": f"User '{username}' registered securely."}), 201
    except psycopg2.errors.UniqueViolation:
        conn.rollback()
        return jsonify({"error": "Username already exists"}), 409
    finally:
        cur.close()
        conn.close()
 
 
# -------------------------------------------------
# 6. RUN THE SERVER
# -------------------------------------------------
if __name__ == "__main__":
    setup_table()
    app.run(host="0.0.0.0", port=5000, debug=True)
 
