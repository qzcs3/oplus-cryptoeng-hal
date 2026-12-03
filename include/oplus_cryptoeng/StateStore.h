#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "oplus_cryptoeng/CryptoPrimitives.h"

namespace oplus_cryptoeng {

constexpr size_t kHandlerSize = 8;
constexpr size_t kChallengeSize = 64;
constexpr size_t kMaxEmailSize = 64;
constexpr size_t kCustomizeBlockSize = 510;
constexpr size_t kMaxOldPwdBufSize = 64;
constexpr size_t kMaxOldPwdEntries = 4;
constexpr uint32_t kDefaultMaxRetries = 5;
constexpr uint32_t kOldPwdMaxRetries = 5;
constexpr int64_t kLockoutDurationSec = 60;
constexpr int64_t kChallengeTtlSec = 300;
constexpr int64_t kOldPwdValiditySec = 72 * 3600;  // 72 hours (ColorOS screen-lock reset window)

struct PmsSlot {
    uint32_t pwd_type = 0;  // 0 = unset, 1..5 = ColorOS PrivacyPasswordController quality
    std::array<uint8_t, kHandlerSize> handler{};
    bool has_pwd_hash = false;
    std::array<uint8_t, kSha256Size> pwd_hash{};
    bool has_answer_hash = false;
    std::array<uint8_t, kSha256Size> answer_hash{};
    std::string email;  // <= 64 bytes

    uint32_t pwd_retry_left = kDefaultMaxRetries;
    int64_t pwd_lockout_until = 0;

    uint32_t secq_retry_left = kDefaultMaxRetries;
    int64_t secq_lockout_until = 0;

    // Ephemeral active challenge (never written to disk).
    bool has_challenge = false;
    std::array<uint8_t, kChallengeSize> active_challenge{};
    int64_t challenge_expiry = 0;
};

struct FindMyPhoneRpmb {
    bool moved = true;
    int32_t lock_dead_state = 1;  // 1 = unlocked / normal, 2 = lock-dead
    uint32_t is_find_phone_open = 1;  // 1 = closed/not open (FindMyPhone default), 2 = open
    uint32_t lock_screen_pwd_type = 0;
    std::string account_name;     // empty => unbound (0)
    std::string device_id = "000000000000000";
    std::string unique_id = "00000000000000000000000000000000000000000";
    std::string ssoid = "00000000000000000000000000000000000000";
    std::string aes_key = "00000000000000000000000000000000";
    std::string rsa_key_version = "1";
};

struct OldPasswordEntry {
    bool valid = false;
    int32_t user_id = 0;
    uint32_t old_pwd_type = 0;
    std::vector<uint8_t> old_pwd_buf;
    uint32_t cur_pwd_type = 0;
    std::vector<uint8_t> cur_pwd_buf;
    uint32_t remaining_tries = kOldPwdMaxRetries;
    int64_t stored_epoch_sec = 0;
};

struct PersistentState {
    // Index 0 = PRIVACY_PASSWORD (systemType 1), Index 1 = SCREEN_LOCK (systemType 2)
    PmsSlot pms_slots[2];
    FindMyPhoneRpmb find_my_phone;
    std::array<uint8_t, kCustomizeBlockSize> customize_block{};
    OldPasswordEntry old_passwords[kMaxOldPwdEntries];
};

class StateStore {
public:
    explicit StateStore(std::string state_path, std::string legacy_pms_path = "");

    // Loads state from state_path (with SHA-256 integrity verification).
    // Falls back to one-time migration from legacy_pms_path if present.
    // Returns true if existing persisted state was loaded; false if fresh defaults initialized.
    bool load(PersistentState* out_state, bool* out_migrated = nullptr) const;

    // Atomically serializes state with SHA-256 checksum (tmp + chmod 0600 + fsync + rename).
    bool save(const PersistentState& state) const;

    const std::string& path() const { return state_path_; }

private:
    bool loadLegacyPmsDat(PersistentState* out_state) const;

    std::string state_path_;
    std::string legacy_pms_path_;
};

}  // namespace oplus_cryptoeng
