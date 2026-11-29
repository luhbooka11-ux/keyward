// ============================================================================
//  Keyward client SDK for Windows x64 (C++17)
//  ---------------------------------------------------------------------------
//  Drop these TWO files into your application:
//      keyward.hpp   (this file — public API + anti-tamper primitives)
//      keyward.cpp   (transport, Ed25519 verification, HWID, hardening)
//
//  Link against:  winhttp.lib  bcrypt.lib      (both ship with Windows)
//  Compile with:  /std:c++17   (MSVC)   or   -std=c++17  (clang-cl)
//
//  Only PUBLIC values are embedded in your binary: the application id and the
//  Ed25519 public key. Every server response is signature-checked against that
//  public key, so a patched hosts file, a proxy, or a fake server CANNOT forge
//  a "valid" result. The licensing decision is always made on the server.
//
//  --- The whole integration, in your main() -------------------------------
//
//      #include "keyward.hpp"
//      #include <cstdio>
//
//      int main() {
//          keyward::Result lic = keyward::authenticate("XXXXX-XXXXX-XXXXX-XXXXX");
//          if (!lic.valid) {                                   // invalid key / wrong device / expired
//              std::printf("License invalid: %s\n", lic.message.c_str());
//              return 1;
//          }
//          std::printf("License valid - expires: %s\n", lic.expiry_string().c_str());
//          // ... your program runs here ...
//          return 0;
//      }
//
//  A wrong key, an expired key, OR a key activated on a DIFFERENT machine all
//  come back as `valid == false` with a short human message in `.message`.
// ============================================================================
#ifndef KEYWARD_HPP
#define KEYWARD_HPP

#include <string>
#include <cstdint>
#include <cstddef>

namespace keyward {

// Result of an authentication attempt. `valid` is the only thing you gate on;
// everything else is for display / logging.
struct Result {
    bool        valid = false;        // true ONLY for a signed, verified "success" from the server
    std::string code;                 // stable machine code: "OK", "KEY_EXPIRED", "HWID_MISMATCH", ...
    std::string message;              // short human-readable explanation (safe to show the user)
    std::string plan;                 // plan name on the key (when valid)
    long long   expires_at = 0;       // Unix seconds the key expires (0 when lifetime or unknown)
    bool        lifetime  = false;    // true = never expires
    bool        signed_response = false; // true = the server's reply was cryptographically verified

    // "2026-12-28 14:30:00", or "Never (lifetime license)", or "Unknown".
    std::string expiry_string() const;
    // "in 29 days", "in 3 hours", "expired", or "" when lifetime/unknown.
    std::string remaining_string() const;
};

// Validate a license key against the Keyward server.
//   - returns valid=true with expiry/plan filled in when the key is good on THIS device
//   - returns valid=false (with a message) for: unknown key, expired, paused, banned,
//     revoked, a key locked to another device (HWID mismatch), rate limiting,
//     an unverifiable server response, or any network failure.
// The device fingerprint (HWID) is computed automatically from this machine.
Result authenticate(const std::string& license_key);

// Same, but supply your own stable per-device identifier (8-256 chars).
Result authenticate(const std::string& license_key, const std::string& hwid_override);

// ---------------------------------------------------------------------------
//  Anti-tamper primitives (kept in the header so they inline at every call
//  site — there is no single spot to patch out). These RAISE THE BAR; they are
//  not unbreakable. The real guarantee is the Ed25519 signature check in the
//  .cpp. Never rely on these alone.
// ---------------------------------------------------------------------------
namespace protect {

// Compile-time XOR-obfuscated string literal. The plaintext never appears in
// the compiled binary; it is reconstructed into a std::string at runtime and
// should be wiped (wipe()) once used.
template <std::size_t N, std::uint32_t Seed>
struct ObfString {
    char data[N];
    constexpr ObfString(const char (&s)[N]) : data{} {
        std::uint32_t k = Seed;
        for (std::size_t i = 0; i < N; ++i) {
            k = k * 1664525u + 1013904223u;               // LCG keystream
            data[i] = static_cast<char>(s[i] ^ static_cast<char>(k >> 24));
        }
    }
    std::string reveal() const {
        constexpr std::size_t len = (N > 0) ? N - 1 : 0;   // drop the NUL terminator
        std::string out;
        out.resize(len);
        std::uint32_t k = Seed;
        for (std::size_t i = 0; i < N; ++i) {
            k = k * 1664525u + 1013904223u;
            char c = static_cast<char>(data[i] ^ static_cast<char>(k >> 24));
            if (i < len) out[i] = c;
        }
        return out;
    }
};

// Overwrite a string's bytes so secrets (session tokens, keys, HWIDs) do not
// linger in process memory. Uses a volatile sink so the compiler cannot elide it.
inline void wipe(std::string& s) {
    volatile char* p = const_cast<volatile char*>(s.data());
    for (std::size_t i = 0; i < s.size(); ++i) p[i] = 0;
    s.clear();
}

} // namespace protect
} // namespace keyward

// KW_OBF("literal") -> std::string, decrypted at runtime from compile-time
// obfuscated bytes. Each use gets a distinct key via __COUNTER__/__LINE__.
#define KW_OBF(str)                                                            \
    ([] {                                                                      \
        constexpr ::keyward::protect::ObfString<sizeof(str),                   \
            (static_cast<std::uint32_t>(__LINE__) * 2654435761u) ^             \
             static_cast<std::uint32_t>(__COUNTER__ + 0x9E3779B9u)>            \
            _kw_o(str);                                                        \
        return _kw_o.reveal();                                                 \
    }())

#endif // KEYWARD_HPP
