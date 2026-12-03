# Aegis

Post-quantum tunnel client. A session uses ML-KEM-1024, ML-DSA-87, ECDH P-384, HKDF-SHA-384, and AES-256-GCM. The prime 145,027,307 is a domain separator bound into the transcript and every record. It is not the encryption key.

Browser, Mail, Maps, Messages, Photos, Store, Music, and Resolver can send only while a session is up. Disconnecting clears the packet list and the byte counter.

This repository is the web client. It does not include an Android package, and a page cannot capture sockets that belong to other installed programs.

```bash
npm install
npm run dev
```

The dev server listens on port 8080.
