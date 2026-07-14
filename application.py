import base64
import io
import os
import uuid
from datetime import datetime, timezone

import boto3
import qrcode
from flask import Flask, abort, redirect, render_template, request, send_file, url_for

from encryption import SUPPORTED_METHODS, METHOD_LABELS, decrypt_bytes, encrypt_bytes, store_key_in_secrets_manager

application = Flask(__name__)
app = application
app.config['TEMPLATES_AUTO_RELOAD'] = True
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024


@app.errorhandler(413)
def file_too_large(e):
    return render_template('index.html', methods=SUPPORTED_METHODS, labels=METHOD_LABELS,
                           error='File too large. Maximum size is 50 MB.'), 413

S3_BUCKET = os.environ['S3_BUCKET']
DYNAMODB_TABLE = os.environ['DYNAMODB_TABLE']
AWS_REGION = os.environ.get('AWS_DEFAULT_REGION', 'us-east-1')

s3 = boto3.client('s3', region_name=AWS_REGION)
dynamodb = boto3.resource('dynamodb', region_name=AWS_REGION)
table = dynamodb.Table(DYNAMODB_TABLE)


def get_item(file_id):
    resp = table.get_item(Key={'file_id': file_id})
    return resp.get('Item')


def put_item(item):
    table.put_item(Item=item)


def build_share_urls(file_id):
    base = request.host_url.rstrip('/')
    return {
        'download_url': f'{base}/download/{file_id}',
        'view_url': f'{base}/view/{file_id}',
    }


@app.route('/')
def home():
    return render_template('index.html', methods=SUPPORTED_METHODS, labels=METHOD_LABELS)


@app.route('/files')
def files():
    resp = table.scan()
    file_list = [
        {
            'id': item['file_id'],
            'filename': item.get('filename', 'unknown.bin'),
            'uploaded': item.get('created_at', 'unknown'),
            'method': item.get('method', 'aes'),
            'size': f"{item.get('size', 0)} bytes",
        }
        for item in resp.get('Items', [])
    ]
    file_list.sort(key=lambda i: i['uploaded'], reverse=True)
    return render_template('files.html', files=file_list)


@app.route('/upload', methods=['POST'])
def upload():
    file_obj = request.files.get('file')
    if file_obj is None or file_obj.filename == '':
        return 'No file selected', 400

    method = request.form.get('method', 'aes').lower()
    if method not in SUPPORTED_METHODS:
        method = 'aes'

    data = file_obj.read()
    payload_bytes, key_data = encrypt_bytes(data, method)

    file_id = str(uuid.uuid4())
    s3_key = f'uploads/{file_id}.enc'
    s3.put_object(Bucket=S3_BUCKET, Key=s3_key, Body=payload_bytes)

    secret_name = store_key_in_secrets_manager(file_id, key_data)

    put_item({
        'file_id': file_id,
        'filename': file_obj.filename,
        'method': method,
        's3_key': s3_key,
        'secret_name': secret_name,
        'size': len(payload_bytes),
        'created_at': datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC'),
    })

    return redirect(url_for('success', file_id=file_id))


def generate_qr_base64(url):
    img = qrcode.make(url)
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    return base64.b64encode(buf.getvalue()).decode('ascii')


@app.route('/success')
def success():
    file_id = request.args.get('file_id', '')
    urls = build_share_urls(file_id)
    download_qr = generate_qr_base64(urls['download_url'])
    view_qr = generate_qr_base64(urls['view_url'])
    return render_template(
        'success.html',
        file_id=file_id,
        download_url=urls['download_url'],
        view_url=urls['view_url'],
        download_qr=download_qr,
        view_qr=view_qr,
    )


@app.route('/view/<file_id>')
def view_encrypted(file_id):
    item = get_item(file_id)
    if not item:
        abort(404)

    obj = s3.get_object(Bucket=S3_BUCKET, Key=item['s3_key'])
    payload_bytes = obj['Body'].read()

    hex_content = payload_bytes.hex()
    display_hex = hex_content[:2048]
    chunks = [display_hex[i:i + 64] for i in range(0, len(display_hex), 64)]
    return render_template(
        'view_encrypted.html',
        chunks=chunks,
        file_id=file_id,
        size_bytes=len(payload_bytes),
        truncated=len(hex_content) > 2048,
        filename=item.get('filename', 'encrypted.bin'),
    )


@app.route('/download/<file_id>')
def download(file_id):
    item = get_item(file_id)
    if not item:
        abort(404)

    obj = s3.get_object(Bucket=S3_BUCKET, Key=item['s3_key'])
    payload_bytes = obj['Body'].read()

    data = decrypt_bytes(payload_bytes, item['secret_name'])
    return send_file(io.BytesIO(data), as_attachment=True, download_name=item.get('filename', 'download.bin'))


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
