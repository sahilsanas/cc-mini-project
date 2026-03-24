from flask import Flask, request, send_file, send_from_directory
from Crypto.Cipher import AES
import os, hashlib, tempfile, subprocess

app = Flask(__name__)

# HDFS directory
HDFS_DIR = "/cloud"
BLOCK_SIZE = 1024 * 1024 * 1  # 1MB blocks for demo
passphrase = os.environ.get("AES_SECRET_KEY", "default_passphrase")
KEY = hashlib.sha256(passphrase.encode()).digest()
def encrypt_block(data):
    cipher = AES.new(KEY, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce + tag + ciphertext

def decrypt_block(block):
    nonce = block[:16]
    tag = block[16:32]
    ciphertext = block[32:]
    cipher = AES.new(KEY, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

def upload_to_hdfs(local_path, hdfs_path):
    subprocess.run(["hdfs", "dfs", "-put", "-f", local_path, hdfs_path], check=True)

def download_from_hdfs(hdfs_path, local_path):
    subprocess.run(["hdfs", "dfs", "-get", "-f", hdfs_path, local_path], check=True)

@app.route('/')
def index():
    return send_from_directory('.', 'index.html')

@app.route('/upload', methods=['POST'])
def upload_file():
    file = request.files['file']
    filename = file.filename
    temp_blocks = []

    # Split & encrypt blocks
    while True:
        data = file.read(BLOCK_SIZE)
        if not data:
            break
        encrypted = encrypt_block(data)
        temp_file = tempfile.NamedTemporaryFile(delete=False)
        temp_file.write(encrypted)
        temp_file.close()
        temp_blocks.append(temp_file.name)

    # Upload blocks to HDFS
    for idx, block_file in enumerate(temp_blocks):
        hdfs_block_path = f"{HDFS_DIR}/{filename}.block{idx}"
        upload_to_hdfs(block_file, hdfs_block_path)
        os.remove(block_file)

    return {"status": "success", "blocks_uploaded": len(temp_blocks)}

@app.route('/download', methods=['GET'])
def download_file():
    filename = request.args.get('filename')
    block_idx = 0
    decrypted_file_path = f"/tmp/{filename}"
    with open(decrypted_file_path, 'wb') as out_file:
        while True:
            hdfs_block_path = f"{HDFS_DIR}/{filename}.block{block_idx}"
            local_block = f"/tmp/{filename}.block{block_idx}"
            ret = subprocess.run(["hdfs", "dfs", "-test", "-e", hdfs_block_path])
            if ret.returncode != 0:
                break  # No more blocks
            download_from_hdfs(hdfs_block_path, local_block)
            with open(local_block, 'rb') as f:
                decrypted = decrypt_block(f.read())
                out_file.write(decrypted)
            os.remove(local_block)
            block_idx += 1

    return send_file(decrypted_file_path, as_attachment=True)

if __name__ == "__main__":
    app.run(host='0.0.0.0', port=5000)