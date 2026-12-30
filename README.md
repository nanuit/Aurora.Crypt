# Aurora.Crypt

Encrypts and decrypts texts with AES and a password.

```
dotnet add package Aurora.Crypt
```

Targets: .NET Framework 4.8 and .NET 6 to 10. License: GPL-3.0-or-later.

## Overview

| Class | Purpose |
|---|---|
| `Encryption` | encrypts and decrypts a text, for new code |
| `RijndaelCrypt` | the same methods based on `RijndaelManaged`, for existing code |

Both classes write the same format: a text encrypted with one of them can be decrypted with the other.

## Usage

```csharp
string cipher = Encryption.Encrypt("my secret", "key of the application");
string text = Encryption.Decrypt(cipher, "key of the application");
```

The result is a BASE64 text, so it can be stored in a configuration file. Every call uses a new random salt: the same text gives a different result each time. To compare two encrypted texts, decrypt them.

The methods can be called from several threads at the same time.

## Errors

| Situation | Exception |
|---|---|
| empty text or empty cipher | `ArgumentNullException` |
| the cipher is not BASE64 | `Exception` |
| the cipher is too short | `ArgumentOutOfRangeException` |
| wrong key or changed cipher | usually `CryptographicException`, see below |

## Format

| Part | Content |
|---|---|
| key and initialization vector | PBKDF2 (`Rfc2898DeriveBytes` with its defaults: HMAC-SHA1, 1000 iterations) from the key text and the salt |
| encryption | AES-256, CBC, PKCS7 padding |
| plain text | UTF-8 text followed by the salt as BASE64 |
| result | BASE64 of the encrypted bytes followed by the 16 bytes of the salt |

## Security

- The encryption is only as safe as the key. A key that is part of the program can be read by everyone who has the program: it hides a password in a configuration file from a casual look, but does not protect it against an attacker.
- 1000 iterations are few by today's standards. Use a long random key instead of a short password.
- The cipher is not authenticated. A wrong key is not always recognized: in a test with 2000 wrong keys, 5 returned a meaningless text instead of an exception. Do not use a successful `Decrypt` as a check of a password.
