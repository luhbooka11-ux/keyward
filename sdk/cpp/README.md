# Keyward C++ SDK (Windows x64)

Two drop-in files for adding Keyward license authentication to a native Windows
application. No third-party dependencies — only `winhttp.lib` and `bcrypt.lib`,
both of which ship with Windows.

| File | Purpose |
| --- | --- |
| `keyward.hpp` | Public API (`keyward::authenticate`) + compile-time anti-tamper primitives |
| `keyward.cpp` | WinHTTP transport, embedded Ed25519 response verification, automatic HWID, hardening |
| `example.cpp` | A complete `main()` you can copy |

## 1. Configure

Open `keyward.cpp` and paste your project's **public** values into the `CONFIG`
block at the top (copy them from the dashboard's **Developer Docs** page):

```cpp
#define KEYWARD_BASE_URL   "https://your.keyward.server"
#define KEYWARD_APP_ID     "app_xxxxxxxxxxxxxxxxxxxx"
#define KEYWARD_PUBLIC_KEY "base64-ed25519-public-key"
#define KEYWARD_VERSION    "1.0.0"
```

Nothing secret belongs here. The app ID and public key are meant to be shipped.

## 2. Use it

```cpp
#include "keyward.hpp"

keyward::Result lic = keyward::authenticate("XXXXX-XXXXX-XXXXX-XXXXX");
if (!lic.valid) {
    // wrong key, expired, paused/banned/revoked, OR activated on another device
    printf("Invalid: %s\n", lic.message.c_str());
    return 1;
}
printf("Valid until %s\n", lic.expiry_string().c_str());
```

`Result`: `valid`, `code`, `message`, `plan`, `expires_at` (Unix seconds),
`lifetime`, `signed_response`, plus `expiry_string()` and `remaining_string()`.

## 3. Build

Developer Command Prompt for VS (MSVC):

```bat
cl /std:c++17 /EHsc example.cpp keyward.cpp
```

clang-cl works the same way. Requires C++17. The libraries are pulled in via
`#pragma comment(lib, ...)`, so no extra linker flags are needed.

## How it protects you

- **Signed responses (the real guarantee).** Every reply is verified with an
  embedded Ed25519 check against your public key. A fake server, a patched
  `hosts` file, or a man-in-the-middle **cannot forge a valid result**, because
  it does not hold the server's private key. A reply that is not signed for the
  exact request your client sent is rejected.
- **Server-authoritative decisions.** Expiry, bans, pauses and device binding
  are decided on the server. The client only reports what the server returned.
- **HWID binding.** A stable device fingerprint is computed automatically. A key
  activated on a different machine returns **invalid** (`HWID_MISMATCH`), not a
  "valid but wrong device" result.
- **Hardening.** Compile-time string obfuscation keeps the URL/app-id/key out of
  plain sight in the binary, secrets are wiped from memory after use, and basic
  anti-debug checks run before authentication. These raise the bar; they are
  **not** unbreakable. Never rely on them in place of the signature check or the
  server's own enforcement.

## Verified

Compiles clean under MSVC 2022 (`cl /std:c++17 /W4 /WX`). The embedded Ed25519
verifier and the JSON/base64 paths are self-tested against signatures produced
by the server's own `node:crypto` Ed25519 scheme — build with `/DKEYWARD_SELFTEST`
and run against a vectors file to reproduce.
