# Digital Document Verification System

A Flask + SQLite web app to register documents and verify their authenticity.

## Features
- **Issuer accounts** (sign-up → admin approval) register documents (PDF, images, DOC/DOCX, TXT)
- **SHA-256 fingerprinting** of every file + unique 12-char Verification ID
- **Hash-chained ledger**: each record includes the previous record's hash, so DB edits are detectable (Admin → Ledger integrity)
- **Public verification** by ID, by file upload, or both (detects *tampered* files)
- **Revoke / re-activate** documents
- **Public link + QR code** per document (QR needs `qrcode`, optional)
- **Audit log** of every verification attempt (admin view)

## Run
```bash
python -m venv venv
venv\Scripts\activate        # Windows   (Linux/Mac: source venv/bin/activate)
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

Default admin: **admin / admin123** — change it before real use.

## Demo flow
1. Sign up as an issuer → log in as admin → approve it (Admin page)
2. Log in as issuer → *Issue Document* → upload a file
3. Log out → *Verify* → enter ID + upload same file → **Valid**
4. Edit the file slightly and upload again → **Tampered**
5. Revoke it from the document page → **Revoked**

## Structure
```
app.py            routes, DB, hashing, ledger
templates/        Jinja2 pages
static/style.css  styling
uploads/          stored files (created at runtime)
verification.db   SQLite DB (created on first run)
```

## Limitations / ideas
- Add CSRF protection (Flask-WTF) and rate limiting for production
- Add email notifications, PDF digital signatures, or blockchain anchoring
