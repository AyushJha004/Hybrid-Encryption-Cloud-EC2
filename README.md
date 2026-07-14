# Hybrid Encryption Cloud Storage

> © 2026 Ayush Jha. This project is associated with a published research paper and is shared for academic and demonstration purposes only. Unauthorized commercial use, redistribution, or reproduction without permission is prohibited.

A secure file encryption and storage web app deployed on **AWS Elastic Beanstalk**, using multiple hybrid encryption algorithms. Files are encrypted before upload and can only be decrypted on download.

**Live Demo**: http://secure-cloud-env.eba-w997kjcm.us-east-1.elasticbeanstalk.com

**Published Paper**: "Secure Hybrid Encryption Framework for Cloud-Based File Protection and Demand Forecasting on AWS EC2" — *Next-Gen Engineering and Technology (ICNEXT-2026)*

---

## Features

- Upload any file type (up to 50 MB)
- Choose from 5 encryption methods before upload
- Encrypted files stored in **Amazon S3**
- Encryption keys stored securely in **AWS Secrets Manager**
- File metadata tracked in **Amazon DynamoDB**
- QR codes generated for download and view links
- Browse all uploaded files via `/files`

---

## Encryption Methods

| Method | Details |
|---|---|
| AES-GCM (128-bit) | AES in Galois/Counter Mode with 128-bit key |
| AES-256 (256-bit) | AES in Galois/Counter Mode with 256-bit key |
| Blowfish (448-bit) | Blowfish CBC with 448-bit key and PKCS padding |
| ChaCha20 (256-bit) | ChaCha20 stream cipher with 256-bit key |
| RSA-2048 + AES (hybrid) | RSA-2048 encrypts a random AES-256-GCM session key |

---

## Screenshots

### Upload Page
![Upload Page](images/upload.png)

### Encrypted File View
![Encrypted File View](images/encrypted.png)

---

## Architecture

```
User Browser
     │
     ▼
AWS Elastic Beanstalk (EC2 t3.micro)
  └── Flask + Gunicorn
         │
         ├── Amazon S3          → stores encrypted file blobs
         ├── Amazon DynamoDB    → stores file metadata
         └── AWS Secrets Manager → stores encryption keys per file
```

---

## Tech Stack

- **Backend**: Python 3.11, Flask, Gunicorn
- **Encryption**: PyCryptodome (AES-GCM, Blowfish, ChaCha20, RSA, PKCS1_OAEP)
- **Cloud**: AWS Elastic Beanstalk, S3, DynamoDB, Secrets Manager
- **Frontend**: HTML, CSS (glassmorphism dark theme)
- **QR Codes**: Server-side generation via `qrcode[pil]`

---

## Project Structure

```
├── application.py        # Flask app, routes, S3/DynamoDB logic
├── encryption.py         # All encryption/decryption methods
├── templates/
│   ├── index.html        # Upload form
│   ├── success.html      # Post-upload page with QR codes
│   ├── files.html        # File browser
│   └── view_encrypted.html  # Hex view of encrypted content
├── static/
│   └── style.css         # Dark glassmorphism UI
├── Procfile              # gunicorn startup command
├── requirements.txt      # Python dependencies
└── .platform/nginx/      # Nginx upload size config (50MB)
```

---

## Local Setup

```bash
git clone https://github.com/AyushJha004/Hybrid-Encryption-Cloud-EC2.git
cd Hybrid-Encryption-Cloud-EC2
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Set environment variables:
```bash
set S3_BUCKET=your-s3-bucket
set DYNAMODB_TABLE=your-dynamodb-table
set AWS_DEFAULT_REGION=us-east-1
```

Run locally:
```bash
python application.py
```

---

## AWS Deployment

```bash
pip install awsebcli
eb init secure-cloud-deploy --platform python-3.11 --region us-east-1
eb create secure-cloud-env --single --envvars S3_BUCKET=...,DYNAMODB_TABLE=...,AWS_DEFAULT_REGION=us-east-1
eb deploy
```

---

## License

© 2026 Ayush Jha. All rights reserved.

This project is published in association with *"Secure Hybrid Encryption Framework for Cloud-Based File Protection and Demand Forecasting on AWS EC2"* at **Next-Gen Engineering and Technology (ICNEXT-2026)**. You may view and reference this code for academic purposes. Commercial use, redistribution, or derivative works require explicit written permission from the author.
