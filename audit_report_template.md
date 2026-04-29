# 🔐 Security Audit Report — Vulnerable Flask App
**Auditor:** Gyuzuk Excellence Johnrok
**Date:** Wednesday April 29, 2026
**Language/Framework:** Python / Flask
**Tool(s) Used:** Bandit, Manual Inspection

---

## Executive Summary
This report documents the findings of a manual and static-analysis security review
of a sample Python Flask web application. A total of [X] vulnerabilities were identified,
spanning [X] High, [X] Medium, and [X] Low severity issues.

---

## Methodology
- **Static Analysis:** Bandit (`bandit -r vulnerable_app.py`)
- **Manual Inspection:** Line-by-line review of routes and data handling
- **Reference Standard:** OWASP Top 10 (2021)

---

## Findings

### Finding 1 — SQL Injection
| Field        | Detail |
|-------------|--------|
| **Severity** | 🔴 High |
| **Location** | `/login` route, line ~52; `/search` route, line ~85 |
| **OWASP**    | A03:2021 – Injection |
| **Description** | User-supplied input is directly interpolated into SQL query strings using f-strings, allowing an attacker to manipulate query logic. |
| **Proof of Concept** | Enter `' OR '1'='1` as username to bypass login |

**Vulnerable Code:**
```python
query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
```

**Remediation:**
```python
# Use parameterized queries
query = "SELECT * FROM users WHERE username = ? AND password = ?"
c.execute(query, (username, password))
```

---

### Finding 2 — Hardcoded Secret Key
| Field        | Detail |
|-------------|--------|
| **Severity** | 🔴 High |
| **Location** | Line ~30 |
| **OWASP**    | A02:2021 – Cryptographic Failures |
| **Description** | The Flask secret key is hardcoded in source code. This allows attackers with access to the source to forge session cookies. |

**Vulnerable Code:**
```python
app.secret_key = "supersecretkey123"
```

**Remediation:**
```python
import os
app.secret_key = os.environ.get("SECRET_KEY")  # Set via environment variable
```

---

### Finding 3 — Hardcoded Credentials
| Field        | Detail |
|-------------|--------|
| **Severity** | 🔴 High |
| **Location** | `init_db()` function, line ~38 |
| **OWASP**    | A07:2021 – Identification and Authentication Failures |
| **Description** | Admin password is hardcoded in plaintext and stored without hashing. |

**Remediation:**
```python
from werkzeug.security import generate_password_hash
hashed = generate_password_hash("admin123")
c.execute("INSERT INTO users VALUES (1, 'admin', ?, 'admin')", (hashed,))
```

---

### Finding 4 — Cross-Site Scripting (XSS)
| Field        | Detail |
|-------------|--------|
| **Severity** | 🟠 Medium |
| **Location** | `/greet` route |
| **OWASP**    | A03:2021 – Injection |
| **Description** | The `|safe` Jinja2 filter disables auto-escaping, allowing script injection via the `name` URL parameter. |
| **Proof of Concept** | Visit `/greet?name=<script>alert('XSS')</script>` |

**Vulnerable Code:**
```python
return render_template_string("<h2>Hello, {{ name|safe }}!</h2>", name=name)
```

**Remediation:**
```python
# Remove |safe — Jinja2 auto-escapes by default
return render_template_string("<h2>Hello, {{ name }}!</h2>", name=name)
```

---

### Finding 5 — Insecure Deserialization
| Field        | Detail |
|-------------|--------|
| **Severity** | 🔴 High |
| **Location** | `/load_profile` route |
| **OWASP**    | A08:2021 – Software and Data Integrity Failures |
| **Description** | `pickle.loads()` is called on raw user-supplied request data. A crafted pickle payload can execute arbitrary system commands. |

**Remediation:**
```python
import json
profile = json.loads(request.data)  # Use JSON instead of pickle
```

---

### Finding 6 — Path Traversal
| Field        | Detail |
|-------------|--------|
| **Severity** | 🔴 High |
| **Location** | `/read_file` route |
| **OWASP**    | A01:2021 – Broken Access Control |
| **Description** | User-supplied filename is passed directly to `os.path.join` without validation, enabling directory traversal to read arbitrary files. |
| **Proof of Concept** | `/read_file?filename=../../etc/passwd` |

**Remediation:**
```python
import os
safe_path = os.path.realpath(os.path.join(base_dir, filename))
if not safe_path.startswith(os.path.realpath(base_dir)):
    return "Access denied", 403
```

---

### Finding 7 — Broken Access Control (Admin Route)
| Field        | Detail |
|-------------|--------|
| **Severity** | 🟠 Medium |
| **Location** | `/admin` route |
| **OWASP**    | A01:2021 – Broken Access Control |
| **Description** | The admin check only verifies that a session exists, not the user's role. Any logged-in user can access the admin panel. |

**Remediation:**
```python
if session.get("role") != "admin":
    return "Forbidden", 403
```

---

### Finding 8 — Debug Mode Enabled
| Field        | Detail |
|-------------|--------|
| **Severity** | 🟠 Medium |
| **Location** | `app.run(debug=True)` |
| **OWASP**    | A05:2021 – Security Misconfiguration |
| **Description** | Debug mode exposes an interactive Werkzeug debugger in the browser, allowing remote code execution if triggered in production. |

**Remediation:**
```python
app.run(debug=False)
# Or use environment variable:
app.run(debug=os.environ.get("FLASK_DEBUG", "false") == "true")
```

---

## Summary Table

| # | Vulnerability | Severity | OWASP | Status |
|---|--------------|----------|-------|--------|
| 1 | SQL Injection (login) | 🔴 High | A03 | Open |
| 2 | SQL Injection (search) | 🔴 High | A03 | Open |
| 3 | Hardcoded Secret Key | 🔴 High | A02 | Open |
| 4 | Hardcoded Credentials | 🔴 High | A07 | Open |
| 5 | Cross-Site Scripting | 🟠 Medium | A03 | Open |
| 6 | Insecure Deserialization | 🔴 High | A08 | Open |
| 7 | Path Traversal | 🔴 High | A01 | Open |
| 8 | Broken Access Control | 🟠 Medium | A01 | Open |
| 9 | Debug Mode Enabled | 🟠 Medium | A05 | Open |

---

## Conclusion
The application contains multiple critical vulnerabilities that would allow an attacker
to bypass authentication, execute arbitrary code, and read sensitive files. All findings
should be remediated before any production deployment. Priority should be given to
SQL Injection and Insecure Deserialization issues due to their critical impact.

---

## Running Bandit (Appendix)
```bash
pip install bandit
bandit -r vulnerable_app.py -f txt -o bandit_report.txt
cat bandit_report.txt
```
Attach the Bandit output as Appendix A in your final report.
