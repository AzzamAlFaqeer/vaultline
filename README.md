# Vaultline

An offline, Android-first password manager built with Flutter. Portfolio project. Every credential in the demo is synthetic. It has not been independently audited. Do not trust it with real passwords.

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
| Claim | Status |
|---|---|
| Encrypt/decrypt round trip | Unit test, run |
| No plaintext in the persisted vault file | Unit test, run (title, username and password strings absent) |
| Failed unlock cannot decrypt | Unit test against the simulated key backend, run |
| New instance starts locked; `lock()` clears the key | Unit test, run |
| Corrupted ciphertext fails cleanly (entry shown unreadable, others fine) | Unit test, run |
| Record moved to another id, wrong key, malformed blob all rejected | Unit test, run |
| Breach check sends only a 5-char prefix, padding header, ignores padding rows | Unit test with a mock HTTP client, run |
| Lock on background and reopen on a real emulator | CI emulator job, **defined, not yet run** |
| No secrets in logcat / vault file on emulator | CI emulator job, **defined, not yet run** |
| Real Android Keystore + BiometricPrompt behaviour | Kotlin code written, **never run on a device or emulator** |
| Hardware-backed key storage | **Not verified** (emulator keys are software-backed) |
| Network capture shows no raw passwords | **Not done.** Only the unit-level request check above |
| Independent security audit | **None** |

Emulator tests use a software key simulation (`--dart-define=VAULTLINE_SIM=true`), so they do not test the Keystore.

## Threat model
Protects against: a copied app data folder, plaintext in logs or backups, a stolen locked phone. Does not protect against: a rooted or compromised device, malware with accessibility access, screen capture while unlocked, or bugs in unaudited code.

## Web demo
The web build uses the software key simulation and an in-memory store. Real secret entry is disabled; it only adds synthetic sample entries. `docs/demo-web.mp4` is a silent recording of it.

## Run
```
flutter pub get
flutter analyze && flutter test
flutter run            # Android device, minSdk 30
```
Sources: Android Keystore docs (developer.android.com/privacy-and-security/keystore), HIBP API v3 (haveibeenpwned.com/API/v3/).
