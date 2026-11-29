// Minimal Keyward integration for a Windows x64 app.
//
// Build (Developer Command Prompt for VS):
//     cl /std:c++17 /EHsc example.cpp keyward.cpp
// then run:  example.exe YOUR-LICENSE-KEY
//
// Before building, paste your project's values into the CONFIG block at the
// top of keyward.cpp (Base URL, App ID, Public Key) from the dashboard's
// Developer Docs page.

#include "keyward.hpp"
#include <cstdio>

int main(int argc, char** argv) {
    const char* key = (argc > 1) ? argv[1] : "XXXXX-XXXXX-XXXXX-XXXXX";

    // --- the whole check, in one call --------------------------------------
    keyward::Result lic = keyward::authenticate(key);

    if (!lic.valid) {
        // Wrong key, expired, paused/banned/revoked, OR a key activated on a
        // different machine (HWID mismatch) all arrive here as invalid.
        std::printf("License invalid: %s\n", lic.message.c_str());
        return 1;
    }

    std::printf("License valid.\n");
    std::printf("  Plan:    %s\n", lic.plan.empty() ? "(default)" : lic.plan.c_str());
    std::printf("  Expires: %s", lic.expiry_string().c_str());
    std::string rem = lic.remaining_string();
    if (!rem.empty()) std::printf("  (%s)", rem.c_str());
    std::printf("\n");
    // -----------------------------------------------------------------------

    // ... your application runs here ...
    return 0;
}
