[English](README.md) | [简体中文](README.zh-CN.md)
# AES256-GCM for Android

A small AES-256-GCM encryption tool for Android. Works with both text and files.

📖 **New to cryptography?** Read the illustrated Chinese guide (Mermaid diagrams, rendered PNGs): [How encryption works](docs/CRYPTO_GUIDE.zh-CN.md).

## Features

**Interaction design**
- Fixed single-screen viewport with **no page scrolling**; only the editable input text scrolls inside its own card area
- Top "Encrypt mode / Decrypt mode" tells which side the current input belongs to. **After encryption the app switches to Decrypt mode automatically** and fills the ciphertext as decrypt input (or selects the freshly written BIN in file mode); **after decryption it switches to Encrypt mode automatically** with the plaintext as encrypt input (or selects the freshly written TXT)
- A freshly produced ciphertext is titled "Ciphertext result" while Decrypt mode is selected; a freshly produced plaintext is titled "Plaintext result" under Encrypt mode. Once edited by the user, the title changes back to "…input"
- Each direction keeps its own draft: tap the other mode at the top to return to the original input and edit it, while ciphertext is always shown under Decrypt and plaintext under Encrypt
- The card header switches the source carrier; the "Output to" control at the bottom switches the destination carrier (Text / TXT / BIN). The separate Settings screen and menu were removed
- One primary button whose label states what will happen (e.g. "Encrypt & copy", "Encrypt & save .bin", "Decrypt & save .txt")
- Encryption copies the ciphertext and leaves it ready as decrypt input; decryption leaves plaintext ready as encrypt input for copying, editing, or re-encryption; file mode shows the selected source name and updates the action label accordingly
- With the keyboard open the app enters a focused editing layout: unrelated sections collapse, leaving the active card and primary action above the IME; status/navigation/IME insets are handled

**Text mode**
- Plaintext + password → Base64 ciphertext, ready to paste into any chat app
- Ciphertext + password → plaintext
- One-tap copy, paste, clear; leading/trailing whitespace and newlines in plaintext are preserved

**File mode**
- Only current `CYG2` files are supported: 64 KiB authenticated chunks, streaming, bounded memory, responsive UI; legacy or unknown formats are rejected outright
- Export as `.bin` (ciphertext) or `.txt` (plaintext); text files over 1 MiB are not loaded into the editor
- The source file cannot also be selected as the save destination; direction, modes, selected files and result names survive configuration changes

## Cryptography

- **Key derivation**: PBKDF2-HMAC-SHA256, 600,000 iterations, random 16-byte salt
- **Text mode**: AES-256-GCM, 128-bit tag, random 12-byte IV, one authenticated message
- **File mode**: AES-256-GCM in chunks of at most 64 KiB; a unique nonce per chunk is derived from a random baseNonce and the chunk index; AAD binds the full header, chunk index and final-chunk flag
- **Integrity**: wrong password, tampering, truncation, reordering, replacement or deletion of chunks fails explicitly; plaintext is not written before authentication succeeds
- **Current formats only**: text uses the Base64 format in §1; files accept `CYG2` only. Legacy or unknown headers are rejected before any output, with no legacy decryption branch

## Ciphertext Format

**Text mode (before Base64)**

```
[Salt 16B][IV 12B][ciphertext + GCM tag 16B]
```

**File mode (`CYG2`, the only supported format)**

```
[Magic "CYG2" 4B][Salt 16B][BaseNonce 12B][repeated (ciphertext + GCM tag 16B)]...
```

See [FORMAT.md](FORMAT.md) for the complete chunk/AAD rules and known-answer vectors.

## Security Notes

- **Passphrase strength is the practical limit**: ciphertext can be guessed offline indefinitely; 600,000 PBKDF2 iterations do not save weak passwords or numeric PINs. Use a high-entropy passphrase or random key file.
- The key field is never copied to the clipboard by the app. Manually copying plaintext puts it on the shared system clipboard; on API 28+ the app attempts to clear it after 60 seconds only if it still holds that exact copied plaintext.
- The main screen uses `FLAG_SECURE` to block screenshots/recents thumbnails and the app requests no network permission.
- The tool cannot defend a rooted/compromised device, malicious IMEs or an unlocked device controlled by someone else.
- Lost passwords cannot be recovered: there is no backdoor and no backup.

## Tech Stack

- Kotlin
- AndroidX AppCompat + View Binding
- Kotlin Coroutines
- Minimum Android 8.0 (API 26) — the minimum Android version providing `PBKDF2WithHmacSHA256`
- Application ID / namespace: `io.github.moonlitmirage.aes256`

## Project Layout

```
app/src/main/java/io/github/moonlitmirage/aes256/
├── MainActivity.kt          Main screen, document picker, clipboard cleanup
└── crypto/
    ├── CryptoSpec.kt        Shared parameters + PBKDF2 (clears temporary copies)
    ├── AesGcmCipher.kt      Text encryption
    ├── FileCipher.kt        CYG2-only chunked streaming encryption
    └── Base64Util.kt        Strict RFC 4648 Base64 implementation
```

## Build

```bash
git clone https://github.com/MoonlitMirage/AES256-GCM-for-Android.git
cd AES256-GCM-for-Android
./gradlew assembleDebug
```

Or just open it in Android Studio and hit Run. Pure-JVM unit tests cover Base64, text encryption, file chunking/tampering/truncation/limits, legacy-format rejection and known-answer vectors (19 tests).

## Notes

**Why this exists**

Privacy is a basic right, not a privilege you apply for.

This project turns AES-256-GCM into something an ordinary person can use on Android: type a sentence, get a string of ciphertext, send it. The other side types the same password, and the original text comes back.

**Use it lawfully**

Encryption is neutral. Make sure you have the right to handle the content you send, and follow the laws of your jurisdiction. The author is not responsible for how users apply this tool.

## License

MIT
