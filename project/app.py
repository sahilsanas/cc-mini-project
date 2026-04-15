from flask import Flask, render_template, request, redirect, url_for, send_file
from werkzeug.utils import secure_filename
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

import hashlib
import json
import os
import subprocess
import uuid

# Use the current folder as Flask template folder so project/index.html is resolved.
app = Flask(__name__, template_folder=".")

UPLOAD_DIR = "uploads"
METADATA_FILE = "metadata.json"
HDFS_DIR = "/cloud"
HDFS_NAMENODE_URI = "hdfs://52.184.83.92:9000"  # Update with your HDFS namenode URI if needed
BLOCK_SIZE = 1024 * 1024  # 1 MB
PASSPHRASE = "my_super_secret_password"

os.makedirs(UPLOAD_DIR, exist_ok=True)

if not os.path.exists(METADATA_FILE):
    with open(METADATA_FILE, "w", encoding="utf-8") as f:
        json.dump({}, f)

key = hashlib.sha256(PASSPHRASE.encode()).digest()


def run_cmd(cmd: list[str]) -> subprocess.CompletedProcess:
    # Keep stderr/stdout for UI error messages.
    return subprocess.run(cmd, capture_output=True, text=True)


def hdfs_path(path: str) -> str:
    if HDFS_NAMENODE_URI:
        return f"{HDFS_NAMENODE_URI}{path}"
    return path


def load_metadata() -> dict:
    try:
        with open(METADATA_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_metadata(data: dict) -> None:
    with open(METADATA_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


def encrypt_block(data: bytes) -> bytes:
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(pad(data, AES.block_size))


def decrypt_block(data: bytes) -> bytes:
    iv = data[:16]
    ciphertext = data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size)


def ensure_hdfs_dir() -> None:
    run_cmd(["hdfs", "dfs", "-mkdir", "-p", hdfs_path(HDFS_DIR)])


def get_file_list() -> list[dict]:
    metadata = load_metadata()
    items = []
    for original_name, info in metadata.items():
        items.append(
            {
                "name": original_name,
                "blocks": info.get("blocks", 0),
                "prefix": info.get("prefix", ""),
            }
        )
    items.sort(key=lambda x: x["name"].lower())
    return items


@app.route("/")
def home():
    msg = request.args.get("msg", "")
    msg_type = request.args.get("type", "info")
    return render_template(
        "index.html",
        files=get_file_list(),
        message=msg,
        message_type=msg_type,
    )


@app.route("/upload", methods=["POST"])
def upload():
    if "file" not in request.files:
        return redirect(url_for("home", msg="No file selected.", type="error"))

    file = request.files["file"]
    if file.filename == "":
        return redirect(url_for("home", msg="No file selected.", type="error"))

    ensure_hdfs_dir()

    original_name = secure_filename(file.filename)
    if not original_name:
        return redirect(url_for("home", msg="Invalid filename.", type="error"))

    local_original_path = os.path.join(UPLOAD_DIR, original_name)
    file.save(local_original_path)

    prefix = uuid.uuid4().hex
    block_count = 0

    with open(local_original_path, "rb") as f:
        while True:
            chunk = f.read(BLOCK_SIZE)
            if not chunk:
                break

            encrypted = encrypt_block(chunk)
            block_name = f"{prefix}_block_{block_count}.enc"
            local_block_path = os.path.join(UPLOAD_DIR, block_name)

            with open(local_block_path, "wb") as bf:
                bf.write(encrypted)

            remote_block_path = hdfs_path(f"{HDFS_DIR}/{block_name}")
            result = run_cmd(["hdfs", "dfs", "-put", "-f", local_block_path, remote_block_path])
            if result.returncode != 0:
                return redirect(
                    url_for(
                        "home",
                        msg=f"HDFS upload failed: {result.stderr.strip()}",
                        type="error",
                    )
                )

            block_count += 1

            # The encrypted block has been persisted to HDFS; keep local disk clean.
            try:
                os.remove(local_block_path)
            except OSError:
                pass

    metadata = load_metadata()
    metadata[original_name] = {
        "prefix": prefix,
        "blocks": block_count,
    }
    save_metadata(metadata)

    # Avoid leaving a plaintext copy on local disk after a successful upload.
    try:
        os.remove(local_original_path)
    except OSError:
        pass

    return redirect(
        url_for(
            "home",
            msg=(
                f"Uploaded {original_name} successfully as {block_count} encrypted block(s) "
                f"with prefix {prefix}."
            ),
            type="success",
        )
    )


def reconstruct_file(original_name: str) -> str:
    metadata = load_metadata()
    if original_name not in metadata:
        raise FileNotFoundError("File metadata not found.")

    info = metadata[original_name]
    prefix = info["prefix"]
    blocks = int(info["blocks"])

    output_path = os.path.join(UPLOAD_DIR, f"reconstructed_{original_name}")

    with open(output_path, "wb") as out:
        for i in range(blocks):
            block_name = f"{prefix}_block_{i}.enc"
            local_block_path = os.path.join(UPLOAD_DIR, block_name)

            result = run_cmd(["hdfs", "dfs", "-get", "-f", hdfs_path(f"{HDFS_DIR}/{block_name}"), local_block_path])
            if result.returncode != 0:
                raise FileNotFoundError(f"Missing HDFS block: {block_name}")

            with open(local_block_path, "rb") as bf:
                encrypted = bf.read()
            out.write(decrypt_block(encrypted))

    return output_path


@app.route("/download/<path:filename>")
def download(filename):
    filename = secure_filename(filename)
    if not filename:
        return redirect(url_for("home", msg="Invalid filename.", type="error"))

    try:
        file_path = reconstruct_file(filename)
        return send_file(file_path, as_attachment=True, download_name=filename)
    except Exception as e:
        return redirect(url_for("home", msg=f"Download failed: {str(e)}", type="error"))


@app.route("/refresh")
def refresh():
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
