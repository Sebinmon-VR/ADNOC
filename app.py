import os
from flask import Flask, redirect, url_for, session, render_template, request
from flask_session import Session
from msal import ConfidentialClientApplication
from dotenv import load_dotenv

# Load .env
load_dotenv(override=True)

app = Flask(__name__)
app.secret_key = os.urandom(24)
app.config['SESSION_TYPE'] = 'filesystem'
Session(app)

# Azure AD config
CLIENT_ID = os.getenv("CLIENT_ID")
CLIENT_SECRET = os.getenv("CLIENT_SECRET")
AUTHORITY = os.getenv("AUTHORITY")
REDIRECT_PATH = os.getenv("REDIRECT_PATH")
SCOPE = [os.getenv("SCOPE")]

# Home route -> redirect to login
@app.route("/")
def home():
    return redirect(url_for("login_page"))

# Login page
@app.route("/login")
def login_page():
    return render_template("login.html")

# Handle Azure login
@app.route("/login-azure", methods=["POST"])
def login_azure():
    cca = ConfidentialClientApplication(
        CLIENT_ID, authority=AUTHORITY, client_credential=CLIENT_SECRET
    )
    auth_url = cca.get_authorization_request_url(
        scopes=SCOPE,
        redirect_uri=f"http://localhost:5000{REDIRECT_PATH}"
    )
    return redirect(auth_url)

# Callback route for Azure
@app.route(REDIRECT_PATH)
@app.route(REDIRECT_PATH + "/")  # Handles trailing slash
def authorized():
    from flask import request
    code = request.args.get("code")
    if not code:
        return "Error: No code provided by Azure."

    cca = ConfidentialClientApplication(
        CLIENT_ID, authority=AUTHORITY, client_credential=CLIENT_SECRET
    )
    result = cca.acquire_token_by_authorization_code(
        code,
        scopes=SCOPE,
        redirect_uri=f"http://localhost:5000{REDIRECT_PATH}"
    )

    if "id_token_claims" in result:
        session["user"] = result["id_token_claims"]
        return redirect(url_for("dashboard"))
    else:
        return f"Login failed: {result.get('error_description')}"

# Dashboard
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login_page"))
    name = session["user"].get("name", "User")
    return render_template("dashboard.html", name=name)

# Logout
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_page"))

if __name__ == "__main__":
    app.run(debug=True)
