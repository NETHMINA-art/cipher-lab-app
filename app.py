"""
CipherLab — Flask web application.

Run:
    pip install -r requirements.txt
    python app.py
Then open http://127.0.0.1:5000
"""

from __future__ import annotations

import io
import os

from flask import Flask, jsonify, render_template, request, send_file

import crypto_engine as ce

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB upload ceiling

ALGORITHMS = [
    {
        "id": "aes-gcm",
        "name": "AES-256-GCM",
        "family": "Symmetric",
        "needs": "password",
        "tag": "Recommended",
        "blurb": "The default for good reason. Encrypts and authenticates in one pass, so tampering is detected instead of silently decrypting to garbage.",
        "detail": "256-bit key from PBKDF2-HMAC-SHA256 · 240,000 iterations · 96-bit nonce",
    },
    {
        "id": "chacha20",
        "name": "ChaCha20-Poly1305",
        "family": "Symmetric",
        "needs": "password",
        "tag": "Fast",
        "blurb": "Built for machines without AES hardware acceleration. Same authenticated guarantees, often quicker on phones and older servers.",
        "detail": "256-bit key · Poly1305 authentication tag · 96-bit nonce",
    },
    {
        "id": "fernet",
        "name": "Fernet",
        "family": "Symmetric",
        "needs": "password",
        "tag": "Batteries included",
        "blurb": "A ready-made recipe from Python's cryptography library. Bundles AES-128-CBC with an HMAC and a timestamp into one token.",
        "detail": "AES-128-CBC + HMAC-SHA256 · URL-safe token · embedded timestamp",
    },
    {
        "id": "aes-cbc",
        "name": "AES-256-CBC",
        "family": "Symmetric",
        "needs": "password",
        "tag": "Classic",
        "blurb": "The block mode most textbooks teach. Shown here with an HMAC bolted on, because CBC alone cannot tell you if a message was edited.",
        "detail": "256-bit key · PKCS7 padding · separate HMAC-SHA256 tag",
    },
    {
        "id": "rsa",
        "name": "RSA-OAEP",
        "family": "Asymmetric",
        "needs": "keypair",
        "tag": "Public key",
        "blurb": "Two different keys. Hand out the public one so anyone can write to you; keep the private one to read what arrives.",
        "detail": "1024 to 4096 bits · OAEP padding with SHA-256",
    },
    {
        "id": "caesar",
        "name": "Caesar shift",
        "family": "Classical",
        "needs": "shift",
        "tag": "Breakable",
        "blurb": "Rotate every letter by a fixed amount. Twenty-five guesses breaks it. Here to show what encryption looked like before keys got long.",
        "detail": "Shift 1 to 25 · letters only · punctuation untouched",
    },
    {
        "id": "vigenere",
        "name": "Vigenere",
        "family": "Classical",
        "needs": "password",
        "tag": "Breakable",
        "blurb": "A Caesar shift that changes with every letter, driven by a repeating keyword. Held up for three centuries, then fell to frequency analysis.",
        "detail": "Keyword-driven shifts · vulnerable to Kasiski examination",
    },
    {
        "id": "base64",
        "name": "Base64",
        "family": "Encoding",
        "needs": "nothing",
        "tag": "Not encryption",
        "blurb": "Reversible by anyone, no key involved. Listed so it is never mistaken for protection — it only makes binary data safe to paste as text.",
        "detail": "RFC 4648 · 4 output characters per 3 input bytes",
    },
]


def fail(message: str, code: int = 400):
    return jsonify({"ok": False, "error": message}), code


@app.route("/")
def index():
    return render_template("index.html", algorithms=ALGORITHMS)


# ---------------------------------------------------------------- text -----

@app.post("/api/encrypt")
def api_encrypt():
    body = request.get_json(silent=True) or {}
    try:
        result = ce.run(
            "encrypt",
            body.get("algorithm", "aes-gcm"),
            body.get("text", ""),
            body.get("password", ""),
            body.get("shift", 3),
        )
    except ce.CryptoError as exc:
        return fail(str(exc))
    return jsonify({"ok": True, "result": result, "length": len(result)})


@app.post("/api/decrypt")
def api_decrypt():
    body = request.get_json(silent=True) or {}
    try:
        result = ce.run(
            "decrypt",
            body.get("algorithm", "aes-gcm"),
            body.get("text", ""),
            body.get("password", ""),
            body.get("shift", 3),
        )
    except ce.CryptoError as exc:
        return fail(str(exc))
    return jsonify({"ok": True, "result": result, "length": len(result)})


# ----------------------------------------------------------------- rsa -----

@app.post("/api/rsa/keygen")
def api_rsa_keygen():
    body = request.get_json(silent=True) or {}
    try:
        pair = ce.rsa_keypair(int(body.get("bits", 2048)))
    except ce.CryptoError as exc:
        return fail(str(exc))
    return jsonify({"ok": True, **pair})


@app.post("/api/rsa/encrypt")
def api_rsa_encrypt():
    body = request.get_json(silent=True) or {}
    try:
        result = ce.rsa_encrypt(body.get("text", ""), body.get("public_key", ""))
    except ce.CryptoError as exc:
        return fail(str(exc))
    return jsonify({"ok": True, "result": result})


@app.post("/api/rsa/decrypt")
def api_rsa_decrypt():
    body = request.get_json(silent=True) or {}
    try:
        result = ce.rsa_decrypt(body.get("text", ""), body.get("private_key", ""))
    except ce.CryptoError as exc:
        return fail(str(exc))
    return jsonify({"ok": True, "result": result})


# ---------------------------------------------------------------- hash -----

@app.post("/api/hash")
def api_hash():
    body = request.get_json(silent=True) or {}
    try:
        result = ce.hash_text(
            body.get("text", ""),
            body.get("algorithm", "sha256"),
            body.get("hmac_key", ""),
        )
    except ce.CryptoError as exc:
        return fail(str(exc))
    return jsonify({"ok": True, **result})


# ---------------------------------------------------------------- file -----

@app.post("/api/file/<action>")
def api_file(action: str):
    if action not in {"encrypt", "decrypt"}:
        return fail("Unknown file action.", 404)
    upload = request.files.get("file")
    password = request.form.get("password", "")
    if upload is None or upload.filename == "":
        return fail("Choose a file first.")
    if not password:
        return fail("A password is required to protect the file.")

    data = upload.read()
    try:
        if action == "encrypt":
            out = ce.encrypt_file_bytes(data, password)
            name = upload.filename + ".clb"
        else:
            out = ce.decrypt_file_bytes(data, password)
            name = upload.filename[:-4] if upload.filename.endswith(".clb") else "decrypted_" + upload.filename
    except ce.CryptoError as exc:
        return fail(str(exc))

    return send_file(
        io.BytesIO(out),
        as_attachment=True,
        download_name=name,
        mimetype="application/octet-stream",
    )


# ------------------------------------------------------------ passwords -----

@app.get("/api/password")
def api_password():
    return jsonify({
        "ok": True,
        **ce.generate_password(
            length=request.args.get("length", 24, type=int),
            symbols=request.args.get("symbols", "true") != "false",
            avoid_ambiguous=request.args.get("clear", "true") != "false",
        ),
    })


@app.post("/api/strength")
def api_strength():
    body = request.get_json(silent=True) or {}
    return jsonify({"ok": True, **ce.strength(body.get("password", ""))})


@app.errorhandler(413)
def too_large(_):
    return fail("That file is over the 25 MB limit.", 413)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
