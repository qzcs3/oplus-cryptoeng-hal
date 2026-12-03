#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace oplus_cryptoeng {

constexpr size_t kSha256Size = 32;

// RFC 6234 / FIPS 180-4 SHA-256 (self-contained, zero OpenSSL/BoringSSL deps).
class Sha256 {
public:
    Sha256();
    void update(const uint8_t* data, size_t len);
    std::array<uint8_t, kSha256Size> finalize();

    static std::array<uint8_t, kSha256Size> hash(const uint8_t* data, size_t len);

private:
    void processBlock(const uint8_t block[64]);

    uint32_t state_[8];
    uint64_t total_bits_;
    uint8_t buffer_[64];
    size_t buffer_len_;
};

// Constant-time equality comparison for secrets, hashes, and challenges.
bool secureEquals(const uint8_t* a, const uint8_t* b, size_t len);

// Compiler-barrier memory wipe for sensitive stack buffers.
void secureZero(void* ptr, size_t len);

// Cryptographically secure random bytes via getrandom(2) with /dev/urandom fallback.
// Returns false if entropy cannot be obtained (never falls back to weak PRNG).
bool fillSecureRandom(uint8_t* out, size_t len);

}  // namespace oplus_cryptoeng
