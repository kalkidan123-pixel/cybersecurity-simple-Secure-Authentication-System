import sqlite3
import bcrypt
from datetime import datetime

DB = "security_system.db"
MAX_FAILED_ATTEMPTS = 5

def log_event(username, event):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('INSERT INTO logs (username, event) VALUES (?, ?)', (username, event))
    conn.commit()
    conn.close()

def register_user(username, password, role):
    if role not in ('Admin', 'User'):
        print("Role must be Admin or User.")
        return False
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    try:
        c.execute('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)', (username, pw_hash, role))
        conn.commit()
        log_event(username, "Registered with role {}".format(role))
        print("Registration successful.")
        return True
    except sqlite3.IntegrityError:
        print("Username already exists.")
        return False
    finally:
        conn.close()

def authenticate_user(username, password):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('SELECT password_hash, failed_attempts, locked FROM users WHERE username=?', (username,))
    user = c.fetchone()
    conn.close()
    if not user:
        log_event(username, "Login failed (username not found).")
        print("User not found.")
        return False, None
    pw_hash, failed_attempts, locked = user
    if locked:
        log_event(username, "Login failed (account locked).")
        print("Account is locked due to multiple failed attempts.")
        return False, None
    if bcrypt.checkpw(password.encode(), pw_hash):
        reset_failed_attempts(username)
        log_event(username, "Login successful.")
        print("Login successful.")
        role = get_user_role(username)
        return True, role
    else:
        increment_failed_attempts(username)
        print("Incorrect password.")
        log_event(username, "Login failed (incorrect password).")
        return False, None

def increment_failed_attempts(username):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('UPDATE users SET failed_attempts = failed_attempts + 1 WHERE username=?', (username,))
    c.execute('SELECT failed_attempts FROM users WHERE username=?', (username,))
    failed_attempts = c.fetchone()[0]
    if failed_attempts >= MAX_FAILED_ATTEMPTS:
        c.execute('UPDATE users SET locked = 1 WHERE username=?', (username,))
        log_event(username, "Account locked due to failed attempts.")
    conn.commit()
    conn.close()

def reset_failed_attempts(username):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('UPDATE users SET failed_attempts = 0 WHERE username=?', (username,))
    conn.commit()
    conn.close()

def get_user_role(username):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('SELECT role FROM users WHERE username=?', (username,))
    role = c.fetchone()[0]
    conn.close()
    return role

def access_control(username, role):
    if role == "Admin":
        print(f"Welcome, Admin {username}. You have full access.")
        log_event(username, "Accessed Admin features.")
        # Simulate admin-only operation
    elif role == "User":
        print(f"Welcome, User {username}. Limited access granted.")
        log_event(username, "Accessed User features.")
        # Simulate user-only operation
    else:
        print("Invalid role.")

def view_logs():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('SELECT * FROM logs ORDER BY timestamp DESC')
    for row in c.fetchall():
        print(row)
    conn.close()