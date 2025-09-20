# 🔐 ZeroTrace — Ephemeral End-to-End Encrypted Chat

ZeroTrace is a prototype secure chat app with **forward secrecy** and **ephemeral messaging (TTL=60s)**.  
It combines **TweetNaCl (Curve25519 + XSalsa20-Poly1305)** for message encryption with **AES-GCM key wrapping** for private keys.

 ✨ Features
- End-to-end encrypted chat with ephemeral keys
- Messages auto-expire after 60 seconds
- Forward secrecy (new keypair per message)
- Local history secretbox-encrypted
- Passphrase-based key wrapping
- Relay-only server (no plaintext ever stored)

 🏗 Architecture
![Architecture](docs/zerotrace_architecture.png)

 🚀 Getting Started
Clone repo and run:

```bash
 server
cd server
npm install
npm run dev

client
cd ../client
npm install
npm run dev

📜 License
This project is shared for educational/demo purposes.  
No license is granted for reuse without permission.

