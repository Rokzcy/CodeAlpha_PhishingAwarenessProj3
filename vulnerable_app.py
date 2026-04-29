"""
=============================================================
  SAMPLE VULNERABLE FLASK APP — FOR SECURITY AUDIT PRACTICE
  ⚠️  DO NOT DEPLOY THIS APP. FOR EDUCATIONAL USE ONLY. ⚠️
=============================================================

This app intentionally contains the following vulnerabilities:
  1. SQL Injection            (in /login and /search)
  2. Hardcoded Secret Key     (app config)
  3. Hardcoded Credentials    (database setup)
  4. Cross-Site Scripting     (in /greet)
  5. Insecure Deserialization (in /load_profile)
  6. Path Traversal           (in /read_file)
  7. Broken Authentication    (in /admin — no proper auth check)
  8. Debug Mode Enabled       (app.run)

Your task: identify, document, and suggest fixes for each one.
"""

from flask import Flask, request, render_template_string, session, redirect
import sqlite3
import pickle
import os

app = Flask(__name__)

# ----------------------------------------------------------------
# VULNERABILITY 1: Hardcoded Secret Key
# The secret key is hardcoded in source code. Anyone who sees this
# file can forge session cookies.
# ----------------------------------------------------------------
app.secret_key = "supersecretkey123"


# ----------------------------------------------------------------
# Database setup — in-memory SQLite with a sample users table
# VULNERABILITY 2: Hardcoded Credentials
# Admin password is hardcoded in plaintext (and not hashed).
# ----------------------------------------------------------------
def init_db():
    conn = sqlite3.connect("users.db")
    c = conn.cursor()
    c.execute("DROP TABLE IF EXISTS users")
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
    c.execute("INSERT INTO users VALUES (1, 'admin', 'admin123', 'admin')")
    c.execute("INSERT INTO users VALUES (2, 'alice', 'password1', 'user')")
    c.execute("INSERT INTO users VALUES (3, 'bob', 'qwerty', 'user')")
    conn.commit()
    conn.close()

init_db()


# ----------------------------------------------------------------
# VULNERABILITY 3: SQL Injection
# User input is directly interpolated into the SQL query string.
# An attacker can input: ' OR '1'='1 to bypass authentication.
# ----------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("users.db")
        c = conn.cursor()

        # ⚠️ VULNERABLE: Direct string interpolation — SQL Injection possible
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        c.execute(query)
        user = c.fetchone()
        conn.close()

        if user:
            session["user"] = user[1]
            session["role"] = user[3]
            return redirect("/dashboard")
        else:
            message = "Invalid credentials."

    return render_template_string("""
        <h2>Login</h2>
        <form method="POST">
            Username: <input name="username"><br>
            Password: <input name="password" type="password"><br>
            <input type="submit" value="Login">
        </form>
        <p>{{ message }}</p>
    """, message=message)


# ----------------------------------------------------------------
# VULNERABILITY 4: Cross-Site Scripting (XSS)
# User input is rendered directly into the HTML without escaping.
# An attacker can inject: <script>alert('XSS')</script>
# ----------------------------------------------------------------
@app.route("/greet")
def greet():
    name = request.args.get("name", "Guest")

    # ⚠️ VULNERABLE: |safe filter disables Jinja2 auto-escaping
    return render_template_string("""
        <h2>Hello, {{ name|safe }}!</h2>
        <p>Welcome to the app.</p>
    """, name=name)


# ----------------------------------------------------------------
# VULNERABILITY 5: SQL Injection (Search)
# Same pattern as login — unsanitized input in a SELECT query.
# ----------------------------------------------------------------
@app.route("/search")
def search():
    query_param = request.args.get("q", "")
    conn = sqlite3.connect("users.db")
    c = conn.cursor()

    # ⚠️ VULNERABLE: SQL Injection via search parameter
    c.execute(f"SELECT username, role FROM users WHERE username LIKE '%{query_param}%'")
    results = c.fetchall()
    conn.close()

    return render_template_string("""
        <h2>Search Results</h2>
        <form method="GET">
            <input name="q" value="{{ q }}">
            <input type="submit" value="Search">
        </form>
        <ul>{% for r in results %}<li>{{ r[0] }} ({{ r[1] }})</li>{% endfor %}</ul>
    """, results=results, q=query_param)


# ----------------------------------------------------------------
# VULNERABILITY 6: Insecure Deserialization
# Pickle can execute arbitrary code when deserializing untrusted data.
# An attacker can craft a malicious pickle payload.
# ----------------------------------------------------------------
@app.route("/load_profile", methods=["POST"])
def load_profile():
    data = request.data  # raw bytes from request body

    # ⚠️ VULNERABLE: Never unpickle data from untrusted sources
    profile = pickle.loads(data)
    return f"Loaded profile for: {profile.get('username', 'unknown')}"


# ----------------------------------------------------------------
# VULNERABILITY 7: Path Traversal
# User-supplied filename is used directly in os.path.join.
# An attacker can request: filename=../../etc/passwd
# ----------------------------------------------------------------
@app.route("/read_file")
def read_file():
    filename = request.args.get("filename", "")
    base_dir = "/tmp/uploads"

    # ⚠️ VULNERABLE: No sanitization — path traversal possible
    filepath = os.path.join(base_dir, filename)

    try:
        with open(filepath, "r") as f:
            content = f.read()
        return f"<pre>{content}</pre>"
    except Exception as e:
        return f"Error: {e}"


# ----------------------------------------------------------------
# VULNERABILITY 8: Broken Authentication / Missing Authorization
# The /admin route only checks if a session key exists,
# but never verifies the user's role server-side.
# A user who manually sets session["role"] can access this.
# ----------------------------------------------------------------
@app.route("/admin")
def admin():
    # ⚠️ VULNERABLE: Only checks if session key exists, not the value
    if "user" in session:
        return f"<h2>Admin Panel</h2><p>Welcome, {session['user']}. All users: see /search</p>"
    return redirect("/login")


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")
    return f"<h2>Dashboard</h2><p>Logged in as: {session['user']} ({session.get('role')})</p>"


@app.route("/")
def index():
    return """
        <h1>Vulnerable Demo App</h1>
        <ul>
            <li><a href="/login">Login (SQL Injection)</a></li>
            <li><a href="/greet?name=World">Greet (XSS)</a></li>
            <li><a href="/search?q=a">Search (SQL Injection)</a></li>
            <li><a href="/read_file?filename=notes.txt">Read File (Path Traversal)</a></li>
            <li><a href="/admin">Admin Panel (Broken Auth)</a></li>
        </ul>
    """


# ----------------------------------------------------------------
# VULNERABILITY 9: Debug Mode Enabled
# Running with debug=True in production exposes an interactive
# debugger that allows remote code execution.
# ----------------------------------------------------------------
if __name__ == "__main__":
    # ⚠️ VULNERABLE: debug=True must never be used in production
    app.run(debug=True)
