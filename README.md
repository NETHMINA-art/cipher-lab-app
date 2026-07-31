# CipherLab

A complete encryption website built on Python — Flask for the server, the
`cryptography` library for everything that matters, and a single-page workbench
for text, files, RSA keys, hashes and passwords.

Nothing is written to disk and nothing is logged. Every request is handled in
memory and thrown away.

---

## Run it

```bash
cd cipherlab
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000**

---

## What's inside

```
cipherlab/
├── app.py                 Flask routes and the algorithm catalogue
├── crypto_engine.py       All cryptography — pure functions, no Flask
├── requirements.txt
├── templates/
│   └── index.html         The whole site
└── static/
    ├── css/style.css
    └── js/app.js
```

`crypto_engine.py` has no web dependencies, so you can import it into a script,
a CLI or a different framework without changing a line.

```python
import crypto_engine as ce

token = ce.aes_gcm_encrypt("meet at the usual place", "a-long-passphrase")
print(ce.aes_gcm_decrypt(token, "a-long-passphrase"))
```

---

## Algorithms

| Bench | Algorithm | Notes |
|---|---|---|
| Text | AES-256-GCM | Default. Encrypts and authenticates in one pass. |
| Text | ChaCha20-Poly1305 | Faster where there is no AES hardware. |
| Text | Fernet | AES-128-CBC + HMAC, from the `cryptography` library. |
| Text | AES-256-CBC | Classic block mode, with an HMAC-SHA256 tag added. |
| Text | Caesar, Vigenère | Breakable. Included to show how ciphers evolved. |
| Text | Base64 | Not encryption. Listed so it is never mistaken for it. |
| Keys | RSA-OAEP | 1024–4096 bits, SHA-256 padding. |
| Files | AES-256-GCM | Whole-file, returns a `.clb` download. Limit 25 MB. |
| Hashes | SHA-256/512, SHA3-256, BLAKE2b, SHA-1, MD5 | Optional HMAC key. |
| Passwords | `secrets` module | OS randomness, with an entropy estimate. |

### The output envelope

Password-based results are one Base64 string containing everything decryption
needs:

```
CLB1 | algo_id | salt(16) | nonce(12) | ciphertext+tag
```

A fresh random salt per message means the same text and the same password never
produce the same ciphertext twice.

### Key derivation

Passwords are never used as keys directly. Each one goes through
PBKDF2-HMAC-SHA256 with 240,000 iterations and a random 16-byte salt to produce
a 256-bit key.

---

## API

All endpoints take and return JSON. Errors return HTTP 400 with
`{"ok": false, "error": "..."}`.

| Method | Path | Body |
|---|---|---|
| POST | `/api/encrypt` | `algorithm`, `text`, `password`, `shift` |
| POST | `/api/decrypt` | same |
| POST | `/api/hash` | `text`, `algorithm`, `hmac_key` |
| POST | `/api/rsa/keygen` | `bits` |
| POST | `/api/rsa/encrypt` | `text`, `public_key` |
| POST | `/api/rsa/decrypt` | `text`, `private_key` |
| POST | `/api/file/encrypt` | multipart: `file`, `password` |
| POST | `/api/file/decrypt` | multipart: `file`, `password` |
| GET | `/api/password` | `?length=&symbols=&clear=` |
| POST | `/api/strength` | `password` |

```bash
curl -X POST http://127.0.0.1:5000/api/encrypt \
  -H "Content-Type: application/json" \
  -d '{"algorithm":"aes-gcm","text":"hello","password":"a-long-passphrase"}'
```

---

## Deploying

`app.run(debug=True)` is for development only. In production:

```bash
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:8000 app:app
```

Put it behind HTTPS. Passwords travel in the request body, so without TLS the
encryption on this site protects nothing.

---

## Scope

This is a learning tool and an everyday-privacy tool. The primitives are the
real ones and they are used correctly, but the app itself has not been audited.
For anything whose loss would seriously hurt you, use software that has been.
