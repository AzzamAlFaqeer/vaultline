# Vaultline

An offline, Android-first password manager built with Flutter. Portfolio project. Every credential in the demo is synthetic. It has not been independently audited. Do not trust it with real passwords.

## Demo
[Web demo video (mp4)](docs/vaultline-demo.mp4), 1.3 MB, background music only, no narration. It is a screen recording of the **web demo build**, not a phone. The web build uses the software key simulation and an in-memory store, with synthetic sample entries only. Three toolbar buttons exist only in the web demo: a strength advisor with sample passwords, a button that corrupts one stored entry to show the "unreadable" state, and a button that simulates the app going to the background. The real Android Keystore and biometric prompt are not shown and not verified on a device.

| | | |
|---|---|---|
| ![Copy with clipboard clearing](docs/screenshots/web-copied.png) | ![Breach check result](docs/screenshots/web-breach.png) | ![Strength advisor](docs/screenshots/web-strength.png) |
| ![Corrupted entry shown as unreadable](docs/screenshots/web-corrupt.png) | | |

## Install the debug APK
Download `vaultline-v0.1.0-debug-arm64.apk` from the [v0.1.0 release](https://github.com/AzzamAlFaqeer/vaultline/releases/tag/v0.1.0) and check it against `sha256.txt` from the same release. It is a debug-signed, arm64-only demo build, so Android will ask you to allow installs from your browser or file manager. It is built with the software key simulation, not the real Keystore and biometric path, and real secret entry is disabled. It has not been audited or run on a physical device by the author. Do not put real passwords in it.

## What it does
- Stores entries in a local file. Each entry is encrypted with AES-256-GCM (random 12-byte nonce, record id as authenticated data).
- The vault data key is wrapped by an Android Keystore AES key that is non-exportable and requires user authentication on every use. Unlock passes the cipher to `BiometricPrompt` as a `CryptoObject` (biometric or device PIN).
- Locks on app background and after 60 s idle. Starts locked on every launch. `FLAG_SECURE` hides the app from screenshots and recents. The clipboard clears 30 s after a copy.
- Optional breach check on an explicit tap (never while typing): Pwned Passwords range API, 5-character SHA-1 prefix only, `Add-Padding` on, matched locally. A mock offline mode exists.
- Strength advice runs on-device from simple rules. No AI service ever receives a secret.
- No export, sync, cloud, telemetry or autofill in v1.

## Design deviation
Storage is a single encrypted-record JSON file, not SQLite. The data key (not each record) is wrapped by the Keystore key, so one biometric prompt unlocks the session.

## Verified vs not verified
Results below come from real GitHub Actions runs (run 47548694738, head 034a46e), not from claims.

| Claim | Status |
|---|---|
| `flutter analyze` is clean | CI: "No issues found!" |
| Unit tests (10): encrypt/decrypt round trip, no plaintext in the persisted vault file, failed unlock cannot decrypt, new instance starts locked and `lock()` clears the key, corrupted ciphertext fails cleanly, record moved to another id / wrong key / malformed blob rejected, breach check sends only a 5-char prefix with the padding header | CI: "10 tests passed." |
| Web demo builds | CI: `flutter build web --release` built build/web |
| Debug APK builds | CI: `flutter build apk --debug` built app-debug.apk |
| Emulator integration tests (2 tests, API 33, simulated keys) | CI emulator job: "2 tests passed." Lock and unlock flow, and the persisted vault file check below. Software key simulation only |
| No synthetic secrets in logcat; the persisted vault file is encrypted | Emulator job: logcat grep for the synthetic strings must find nothing. A second integration test saves a synthetic entry through the real file store on the emulator (simulated keys), then asserts the file exists, is non-empty, has no plaintext markers and decrypts again in a fresh instance. See the CI results of the latest run. Pulling the file with adb is not done: the test runner uninstalls the app when it ends |
| Real Android Keystore + BiometricPrompt behaviour | Kotlin code written, **never run on a device or emulator** |
| Hardware-backed key storage | **Not verified** (emulator keys are software-backed) |
| Network capture shows no raw passwords | **Not done.** Only the unit-level request check above |
| Independent security audit | **None** |

Emulator tests use a software key simulation (`--dart-define=VAULTLINE_SIM=true`), so they do not test the Keystore.

## Threat model
Protects against: a copied app data folder, plaintext in logs or backups, a stolen locked phone. Does not protect against: a rooted or compromised device, malware with accessibility access, screen capture while unlocked, or bugs in unaudited code.

## Web demo
The web build uses the software key simulation and an in-memory store. Real secret entry is disabled; it only adds synthetic sample entries. `docs/vaultline-demo.mp4` is a recording of it with background music.

## Run
```
flutter pub get
flutter analyze && flutter test
flutter run            # Android device, minSdk 30
```
Sources: Android Keystore docs (developer.android.com/privacy-and-security/keystore), HIBP API v3 (haveibeenpwned.com/API/v3/).
