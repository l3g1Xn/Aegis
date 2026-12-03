# Aegis

Post-quantum session client. Traffic keys come from ML-KEM-1024, mixed with ECDH P-384, then HKDF-SHA-384 and AES-256-GCM. ML-DSA-87 signs the exit identity. The prime 145,027,307 is a domain separator in the transcript and in every record. It is not the encryption key.

## Web client

Browser, Mail, Maps, Messages, Photos, Store, Music, and Resolver send only while a session is up. Disconnecting clears the packet list and the byte counter. The page cannot capture sockets that belong to other installed programs.

```bash
npm install
npm run dev
```

The dev server listens on port 8080.

## Android

`android/` is a sideload client. The signed package is `aegis.apk` on the GitHub release, next to the source zip GitHub attaches to that release.

The app can ask Android for the VPN slot and can run an on-device ML-KEM-1024 and AES-256-GCM self-test. It does not install a default route, so other apps keep their own sockets. There is no exit server. This is not a Play Store build.

The self-test uses Bouncy Castle `bcprov-jdk18on` 1.80 (`MLKEMParameters.ml_kem_1024`). The release APK was built with Android SDK 34, build-tools 35, min SDK 26, and signed with APK Signature Scheme v2 and v3.
