#!/usr/bin/env python3
"""
server.py  —  NexusBank CTF Web Server  (4 stages)

STAGES:
  Stage 1: POST /validate      token check
  Stage 2: GET  /portal        hidden HTML comment reveals User-Agent
           GET  /secret        requires correct User-Agent header
  Stage 3: GET  /dashboard     JWT protected — forge with weak secret
  Stage 4: GET  /flag.enc      requires admin JWT — returns XOR flag
           POST /flag          submit decoded flag

INSTALL & RUN:
  pip install flask pyjwt --break-system-packages
  python3 server.py
"""

from flask import Flask, request, jsonify, render_template_string, make_response
import base64, json, hmac, hashlib, jwt as pyjwt

app = Flask(__name__)

# ── Constants (DO NOT share with participants) ─────────────────────────────
VALID_TOKEN  = 1647578392        # CRC32("nexus2024")
SECRET_UA    = "NexusBot/2.0"    # hidden in HTML comment
JWT_SECRET   = "nexus123"        # weak secret — crackable with wordlist
FLAG_XOR_KEY = 0x37
FLAG         = "ACMCTF{r3v_w3b_ch41n_m4st3r}"
ENCODED_FLAG = bytes(ord(c) ^ FLAG_XOR_KEY for c in FLAG)

# ── HOME ───────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>NexusBank Portal</title></head>
<body style="font-family:monospace;background:#0d1117;color:#c9d1d9;padding:40px">
  <h1 style="color:#58a6ff">NexusBank Security Portal</h1>
  <p style="color:#8b949e">Internal assessment system. Authorized personnel only.</p>
  <hr style="border-color:#30363d">
  <p>Step 1: Generate your token using the provided binary</p>
  <p>Step 2: Submit token at <a href="/validate" style="color:#58a6ff">/validate</a></p>
  <!-- dev: secret portal at /portal — requires NexusBot/2.0 user agent -->
</body>
</html>
""")

# ── STAGE 1: Token Validation ──────────────────────────────────────────────
@app.route('/validate', methods=['GET', 'POST'])
def validate():
    if request.method == 'GET':
        return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Token Validation</title></head>
<body style="font-family:monospace;background:#0d1117;color:#c9d1d9;padding:40px">
  <h2 style="color:#58a6ff">Token Validation</h2>
  <form method="POST">
    <input name="token" placeholder="Enter your token"
           style="background:#161b22;color:#c9d1d9;border:1px solid #30363d;
                  padding:8px;width:300px;font-family:monospace">
    <button type="submit"
            style="background:#238636;color:white;border:none;
                   padding:8px 16px;cursor:pointer;margin-left:8px">
      Submit
    </button>
  </form>
  <p style="color:#8b949e;margin-top:20px">
    Run the nexus binary to get your token.
  </p>
</body>
</html>
""")

    token = request.form.get('token', '').strip()
    try:
        if int(token) == VALID_TOKEN:
            return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Token Valid</title></head>
<body style="font-family:monospace;background:#0d1117;color:#c9d1d9;padding:40px">
  <h2 style="color:#3fb950">Token accepted!</h2>
  <p>Well done. The next step is the secret portal.</p>
  <p style="color:#8b949e">Hint: Check the page source of the home page carefully.</p>
  <p>Proceed to: <a href="/portal" style="color:#58a6ff">/portal</a></p>
</body>
</html>
""")
        else:
            return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Invalid</title></head>
<body style="font-family:monospace;background:#0d1117;color:#f85149;padding:40px">
  <h2>Invalid token.</h2>
  <p style="color:#8b949e">Make sure you run the nexus binary and use the exact number it outputs.</p>
  <a href="/validate" style="color:#58a6ff">Try again</a>
</body>
</html>
""")
    except:
        return jsonify({"error": "Token must be a number"}), 400


# ── STAGE 2: Secret Portal ─────────────────────────────────────────────────
@app.route('/portal')
def portal():
    # Check User-Agent — participant finds required UA in HTML comment
    ua = request.headers.get('User-Agent', '')
    if ua != SECRET_UA:
        return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Access Denied</title></head>
<body style="font-family:monospace;background:#0d1117;color:#f85149;padding:40px">
  <h2>Access Denied</h2>
  <p style="color:#8b949e">This portal only accepts requests from authorized clients.</p>
  <p style="color:#8b949e">Hint: The home page knows who is welcome here.</p>
</body>
</html>
"""), 403

    # Correct User-Agent — issue a guest JWT
    guest_payload = {"user": "guest", "role": "user", "exp": 9999999999}
    guest_token = pyjwt.encode(guest_payload, JWT_SECRET, algorithm="HS256")

    resp = make_response(render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Portal</title></head>
<body style="font-family:monospace;background:#0d1117;color:#c9d1d9;padding:40px">
  <h2 style="color:#3fb950">Welcome to the portal.</h2>
  <p>Your session has been initialised.</p>
  <p style="color:#8b949e">Check your cookies. Your role has been set.</p>
  <p>Proceed to: <a href="/dashboard" style="color:#58a6ff">/dashboard</a></p>
</body>
</html>
"""))
    resp.set_cookie('auth', guest_token, httponly=False)
    return resp


# ── STAGE 3: Dashboard (JWT protected) ────────────────────────────────────
@app.route('/dashboard')
def dashboard():
    token = request.cookies.get('auth', '')

    if not token:
        return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Dashboard</title></head>
<body style="font-family:monospace;background:#0d1117;color:#f85149;padding:40px">
  <h2>No session found.</h2>
  <p style="color:#8b949e">Visit /portal first to get a session cookie.</p>
</body>
</html>
"""), 401

    try:
        payload = pyjwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except Exception as e:
        return jsonify({"error": f"Bad JWT: {e}"}), 401

    role = payload.get('role', 'user')
    user = payload.get('user', 'unknown')

    if role != 'admin':
        return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Dashboard</title></head>
<body style="font-family:monospace;background:#0d1117;color:#c9d1d9;padding:40px">
  <h2 style="color:#58a6ff">Dashboard</h2>
  <p>Logged in as: <b>{{ user }}</b> | Role: <b style="color:#f85149">{{ role }}</b></p>
  <hr style="border-color:#30363d">
  <p style="color:#f85149">Admin access required to view the flag.</p>
  <p style="color:#8b949e">Your JWT is in the auth cookie. Can you upgrade your role?</p>
  <p style="color:#8b949e">Hint: The JWT secret might be simpler than you think.</p>
</body>
</html>
""", user=user, role=role)

    # Admin access — show flag.enc download
    return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Admin Dashboard</title></head>
<body style="font-family:monospace;background:#0d1117;color:#c9d1d9;padding:40px">
  <h2 style="color:#3fb950">Admin Dashboard</h2>
  <p>Welcome, <b>{{ user }}</b> | Role: <b style="color:#3fb950">admin</b></p>
  <hr style="border-color:#30363d">
  <p>Encrypted flag file: <a href="/flag.enc" style="color:#58a6ff">/flag.enc</a></p>
  <p style="color:#8b949e">The file is XOR encoded. The key is in the binary you analysed.</p>
  <!-- xor_key = 0x37 (same as seed XOR key shifted by 2) -->
</body>
</html>
""", user=user)


# ── STAGE 4: Encrypted Flag File ──────────────────────────────────────────
@app.route('/flag.enc')
def flag_enc():
    token = request.cookies.get('auth', '')
    if not token:
        return "Unauthorised", 401

    try:
        payload = pyjwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except:
        return "Bad token", 401

    if payload.get('role') != 'admin':
        return "Admin only", 403

    # Return XOR-encoded flag as hex string
    hex_flag = ' '.join(f'{b:02X}' for b in ENCODED_FLAG)
    return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>flag.enc</title></head>
<body style="font-family:monospace;background:#0d1117;color:#c9d1d9;padding:40px">
  <h2 style="color:#58a6ff">flag.enc</h2>
  <pre style="background:#161b22;border:1px solid #30363d;padding:16px;
              color:#79c0ff;font-size:14px">{{ hex_flag }}</pre>
  <p style="color:#8b949e">XOR decode this with the key hidden in the HTML comment above.</p>
  <hr style="border-color:#30363d">
  <p>Submit decoded flag: <a href="/submit" style="color:#58a6ff">/submit</a></p>
</body>
</html>
""", hex_flag=hex_flag)


# ── FINAL: Flag Submission ─────────────────────────────────────────────────
@app.route('/submit', methods=['GET', 'POST'])
def submit():
    if request.method == 'GET':
        return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Submit Flag</title></head>
<body style="font-family:monospace;background:#0d1117;color:#c9d1d9;padding:40px">
  <h2 style="color:#58a6ff">Submit Flag</h2>
  <form method="POST">
    <input name="flag" placeholder="ACMCTF{...}"
           style="background:#161b22;color:#c9d1d9;border:1px solid #30363d;
                  padding:8px;width:400px;font-family:monospace">
    <button type="submit"
            style="background:#238636;color:white;border:none;
                   padding:8px 16px;cursor:pointer;margin-left:8px">
      Submit
    </button>
  </form>
</body>
</html>
""")

    submitted = request.form.get('flag', '').strip()
    if submitted == FLAG:
        return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Correct!</title></head>
<body style="font-family:monospace;background:#0d1117;color:#3fb950;padding:40px">
  <h1>Correct!</h1>
  <p style="font-size:20px">Flag: <b>{{ flag }}</b></p>
  <p style="color:#8b949e">You completed all 4 stages!</p>
</body>
</html>
""", flag=FLAG)
    return render_template_string("""
<!DOCTYPE html>
<html>
<head><title>Wrong</title></head>
<body style="font-family:monospace;background:#0d1117;color:#f85149;padding:40px">
  <h2>Wrong flag. Try again.</h2>
  <a href="/submit" style="color:#58a6ff">Try again</a>
</body>
</html>
"""), 400


if __name__ == '__main__':
    print("=" * 50)
    print("  NexusBank CTF Server")
    print("  http://0.0.0.0:5000")
    print("=" * 50)
    print(f"  Token      : {VALID_TOKEN}")
    print(f"  Secret UA  : {SECRET_UA}")
    print(f"  JWT secret : {JWT_SECRET}")
    print(f"  XOR key    : 0x{FLAG_XOR_KEY:02X}")
    print(f"  Flag       : {FLAG}")
    print("=" * 50)
    import os
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=False, host='0.0.0.0', port=port)
