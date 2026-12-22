# EntChat for Android

EntChat for Android is a native Kotlin and Jetpack Compose client for the EntChat server. It uses the same protocol as the Node client: X3DH key agreement, the Double Ratchet, ChaCha20-Poly1305, 256-byte padding, and TOFU safety numbers. It is wire-compatible with the server and the JS client, so Android and Node users can talk to each other.

```
android/
  core/   pure-JVM protocol module (crypto, encrypted store, ChatClient), shared by app + tests
  app/    Android app: Compose UI, Android Keystore integration, hardening
```

## How it stays compatible with the Node implementation

- **Same crypto library.** Both sides use libsodium, the C library: `libsodium-wrappers` on Node and `lazysodium-android` on Android. The protocol code in `core/` is a line-for-line port of `src/crypto/*.js`, with identical labels, KDF contexts, header layout and associated data (AD).
- **Interop tests** (`core/src/test/.../InteropTest.kt`) run the real Node server with JS clients through `scripts/interop-peer.js`. They check that:
  - KDF outputs and safety numbers match the JS implementation byte for byte;
  - Kotlin can respond to an X3DH session started by JS and decrypt the JS ratchet messages;
  - a **live chat** works in both directions: Kotlin starting a session with JS, JS starting a session with Kotlin, and several DH ratchet steps, with delivery receipts.
- The core module also has unit tests for the protocol itself:
  - RFC 5869 test vectors;
  - forward secrecy and break-in recovery;
  - out-of-order delivery, the skip limit and the size cap on the skipped-key cache;
  - rejection of tampered messages without corrupting state;
  - the encrypted store.

```bash
cd android
./gradlew :core:test           # 20 tests; the interop tests need `node` and `npm ci` in the repo root
./gradlew :app:assembleDebug   # app/build/outputs/apk/debug/app-debug.apk
./gradlew :app:assembleRelease # minified, unsigned: sign it with your release key
```

Requirements: JDK 17 or later, the Android SDK (compileSdk 37), and Gradle 9.7 through the included wrapper. Set `sdk.dir` in `local.properties`.

## Trying it on a phone

```bash
# 1. In the repo root: start a dev server. It creates users alice/bob and an "echobot"
#    that replies to every message.
npm run dev:server

# 2. Phone connected over USB. adb reverse lets the phone reach the laptop with no Wi-Fi setup.
adb reverse tcp:8443 tcp:8443
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

Open **EntChat** and sign in with:
- Server: `http://127.0.0.1:8443`
- Username: `alice`
- Password: `alice-password-1`

Message **echobot** and it replies. Install the app on a second phone as `bob`, or use the Node client, to chat between real users.

> On Xiaomi/MIUI phones, unlock the phone and tap **Install** on the "Install via USB" prompt. Uninstall with `adb uninstall dev.entchat.android.debug`.

## Security design (Android-specific)

| Control | Why |
|---|---|
| **The keystore data key is wrapped by the Android Keystore**: AES-256-GCM, generated in the TEE, or in StrongBox when available, and non-exportable (`security/DeviceKeystore.kt`). | A copied app-data directory (root access, a forensic image) is useless off the device, and there is no password-derived key to brute-force. Ratchet state and history are encrypted with XChaCha20-Poly1305 under this key. |
| **Atomic writes** (`AtomicFile`) | A crash can never leave a half-written ratchet state, which would break sessions. |
| **`allowBackup=false` plus `dataExtractionRules`**; key files live in `noBackupFilesDir` | Keys and history never go to Google cloud backup or a device-to-device transfer. |
| **`FLAG_SECURE`** | Blocks screenshots and screen recording, and hides chat content in the Recents thumbnail. |
| **Release network config**: HTTPS only, *system* CAs only | User-installed or MDM CAs cannot MITM the TLS layer. End-to-end encryption still protects message content if TLS fails. |
| **Debug build only**: cleartext and user CAs allowed | Needed for the LAN dev server. The UI blocks `http://` URLs in release builds. |
| **TOFU pinning, safety-number screen, key-change blocking** | When a contact's identity key changes, sending to them is blocked until the user re-verifies (threat model T2). |
| **Sender and recipient bound inside the ciphertext**, and decryption is transactional | Same guarantees as the Node client. |

## Known limitations (Android)

- **No push notifications.** Messages arrive only while the app is running. Undelivered ciphertext waits on the server, which retains it for 30 days by default. Waking the app would need FCM, sending only a content-free "you have mail" signal, or a foreground service.
- **One account per install at a time.** The app keeps a separate encrypted store per (server, username). Multi-device per account is not supported (see the main README).
- **No app lock.** The Keystore key is not tied to user authentication. A next step is `setUserAuthenticationRequired(true)` plus a biometric prompt, so the keys unlock only after the user authenticates.
- **Memory hygiene.** Keys are zeroed after use where possible, but the JVM may keep copies of them.
- **Release signing** is not configured. Supply a keystore in `app/build.gradle.kts` or sign the APK afterwards.
