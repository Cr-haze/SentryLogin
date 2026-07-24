# 🔐 Login System with Multi-Factor Authentication (MFA)

A secure login system built with **Flask**, **SQLite**, **bcrypt**, and **pyotp** that adds an extra layer of security to the login process — requiring both something you *know* (password) and something you *have* (an OTP).

<!-- optional: add a screenshot here -->
<!-- ![Login System Screenshot](preview.jpeg) -->

> **Note:** This is a Flask web app that needs a running Python server, so it can't be hosted as a static "live demo" on GitHub Pages. Run it locally with the steps below, or deploy it to a platform like Render, Railway, or PythonAnywhere for a real live link.

## 📋 Description

A secure login system that requires users to provide something they know (password) and something they have (OTP) to access their account.

## ✨ Features

- 👤 User registration & login
- 🔑 Password hashing (bcrypt)
- 🔢 OTP generation & verification
- ⏱️ Time-based OTP (TOTP) via authenticator apps
- 📧 Email OTP as an alternative second factor
- 🗂️ Session management
- 🚪 Secure logout
- 🚫 Login rate limiting (lockout after 5 failed attempts)

## ⚙️ How It Works

1. User enters username and password
2. System verifies credentials against the bcrypt hash
3. System generates an OTP (TOTP from an authenticator app, or emailed via SMTP)
4. User enters the OTP
5. Access granted to the system

## 🧰 Technologies

| Tool | Purpose |
|---|---|
| Python + Flask | Web application / routing |
| SQLite | User & session data storage |
| bcrypt | Password hashing |
| pyotp | Time-based OTP (TOTP) generation & verification |
| smtplib | Email OTP delivery |
| qrcode | QR code generation for authenticator app setup |

## 🎯 Use Cases

- Secure user authentication
- Banking / fintech applications
- Admin panels & dashboards
- Any system handling sensitive data

## 🛡️ MFA Factors

- **Something you know** → Password
- **Something you have** → OTP (authenticator app or email/device)

## 🎓 What You'll Learn

- User authentication & authorization
- Password hashing & security
- OTP / TOTP implementation
- Email integration
- Session & token management

## ✅ Security Best Practices Used

- Passwords are hashed with bcrypt — never stored in plain text
- Time-based OTP (TOTP) support via `pyotp`
- OTP expiry enforced (default: 5 minutes for email OTP; TOTP uses its own 30s rolling window)
- Login attempts are rate-limited (locks out after 5 failed attempts for 5 minutes)
- Use HTTPS for all communications in production (Flask's built-in dev server is HTTP-only — put it behind a real WSGI server + TLS to deploy)

## 🚀 Getting Started

### Prerequisites

- Python 3.8+

### Installation

```bash
git clone https://github.com/Cr-haze/SentryLogin.git
cd SentryLogin
pip install -r requirements.txt
```

### Configure (optional)

Copy `.env.example` to `.env` and fill in real SMTP credentials if you want actual emails sent for the Email OTP method. If you skip this, OTP codes are printed to the console instead — so the app is fully testable with zero configuration.

```bash
cp .env.example .env
```

### Run

```bash
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

## 🗂️ Project Structure

```
login-mfa/
├── app.py              # Flask routes (register, login, OTP verify, dashboard, logout)
├── db.py                # SQLite persistence layer
├── auth_utils.py         # bcrypt password hashing
├── otp_utils.py            # TOTP + Email OTP logic
├── templates/
│   ├── base.html
│   ├── register.html
│   ├── login.html
│   ├── verify_otp.html
│   └── dashboard.html
├── static/style.css
├── requirements.txt
├── .env.example
└── README.md
```

## 📄 License

MIT License — free to use, modify, and share.
