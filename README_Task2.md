# Detecting Data Leaks Using SQL Injection (Cloud-Based)

## What This Project Does
This is a secure, cloud-connected signup system that protects user data
from two of the most common security threats:
1. **SQL Injection attacks** — a technique where hackers type malicious
   code into input fields (like a login form) to manipulate or destroy a
   database.
2. **Plain-text password storage** — a common mistake where passwords
   are stored exactly as typed, so anyone who accesses the database can
   read them directly.

## Problem It Solves
Many real-world data breaches happen because systems trust user input
too much — either by inserting it directly into database commands
(SQL injection) or storing sensitive data without encryption. This
project builds a small system that defends against both, and requires
a secret access code before it will process any request at all.

## How It Works — The Two Security Layers

### Layer 1: Capability Code (Access Control)
Every request sent to the system must include a secret `capability_code`.
If it's missing or wrong, the request is immediately rejected with a
`401 Unauthorized` error — no database interaction happens at all.
This stops random or automated attackers from even reaching the real
logic of the system.

### Layer 2: AES-256 Encryption (Data Protection)
Before a password is stored, it is encrypted using the AES-256
algorithm (a military-grade encryption standard). This means even if
someone gained access to the database directly, they would only see
scrambled, unreadable text — not the real password.

### SQL Injection Protection
Instead of directly inserting user-typed text into SQL commands, the
system uses **parameterized queries** (`%s` placeholders via psycopg2).
This means user input is always treated strictly as *data*, never as
executable *code* — so even a malicious input like:
```
attacker'); DROP TABLE users;--
```
is safely stored as a harmless text string instead of being executed
as a command that could delete the database table.

## Technology Used
- **Python + Flask** — to build a lightweight web server / API
- **PostgreSQL (via Supabase)** — cloud-hosted database
- **psycopg2** — safely connects Python to PostgreSQL using
  parameterized queries
- **PyCryptodome (AES-256)** — encrypts passwords before storage

## How to Run
1. Install dependencies:
   ```
   pip install flask psycopg2-binary pycryptodome
   ```
2. Update `DB_CONFIG` in `secure_signup_system.py` with your Supabase
   connection string and password.
3. Run the server:
   ```
   python secure_signup_system.py
   ```
4. The server will be live at `http://127.0.0.1:5000`

## How to Test

**Valid signup (should succeed):**
```
curl -X POST http://127.0.0.1:5000/signup -H "Content-Type: application/json" -d "{\"capability_code\": \"MY-SECRET-CODE-1234\", \"username\": \"meghana\", \"password\": \"test123\"}"
```
Result: `{"message": "User 'meghana' registered securely."}`

**Wrong capability code (should be blocked):**
```
curl -X POST http://127.0.0.1:5000/signup -H "Content-Type: application/json" -d "{\"capability_code\": \"WRONG-CODE\", \"username\": \"hacker\", \"password\": \"12345\"}"
```
Result: `{"error": "Unauthorized: invalid capability code"}`

**SQL injection attempt (should NOT damage the database):**
```
curl -X POST http://127.0.0.1:5000/signup -H "Content-Type: application/json" -d "{\"capability_code\": \"MY-SECRET-CODE-1234\", \"username\": \"attacker'); DROP TABLE users;--\", \"password\": \"hack123\"}"
```
Result: The malicious text is stored safely as a username — the
`users` table remains fully intact, proving the injection attempt
failed.

## Result
- Unauthorized requests are blocked before touching the database.
- Passwords are never stored in readable form.
- SQL injection attempts are neutralized and cannot alter or destroy
  the database.
- The system runs as a live web server, accessible over a network,
  fulfilling the "accessible over the internet" requirement.
