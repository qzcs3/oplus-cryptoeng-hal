#include "oplus_cryptoeng/CryptoengCore.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <unistd.h>

namespace oplus_cryptoeng {

namespace {

int64_t defaultClockSec() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

std::string trimTrailingNuls(const uint8_t* data, size_t len) {
    while (len > 0 && data[len - 1] == 0) {
        --len;
    }
    return std::string(reinterpret_cast<const char*>(data), len);
}

std::array<uint8_t, kSha256Size> computeSaltedPwdHash(
        const uint8_t* raw_pwd_info, size_t raw_len,
        const std::array<uint8_t, kHandlerSize>& handler) {
    Sha256 ctx;
    ctx.update(raw_pwd_info, raw_len);
    ctx.update(handler.data(), handler.size());
    return ctx.finalize();
}

bool isValidPwdQuality(uint32_t q) {
    return q >= 1 && q <= 5;
}

bool isUnboundAccountName(const std::string& s) {
    for (char c : s) {
        if (c != '0' && c != '\0') {
            return false;
        }
    }
    return true;
}

bool isSystemOrRootUid(uint32_t uid) {
    return uid == 0 || uid == 1000;
}

}  // namespace

CryptoengCore::CryptoengCore(CoreOptions options)
    : options_(std::move(options)),
      store_(options_.state_path, options_.legacy_pms_path) {
    if (!options_.clock_sec_fn) {
        options_.clock_sec_fn = defaultClockSec;
    }

    bool loaded = false;
    bool migrated = false;
    if (options_.persist_enabled) {
        loaded = store_.load(&state_, &migrated);
    }

    if (!loaded) {
        for (int i = 0; i < 2; ++i) {
            (void)fillSecureRandom(state_.pms_slots[i].handler.data(), kHandlerSize);
            state_.pms_slots[i].pwd_retry_left = kDefaultMaxRetries;
            state_.pms_slots[i].secq_retry_left = kDefaultMaxRetries;
        }
        if (options_.persist_enabled) {
            (void)store_.save(state_);
        }
    } else {
        // Ensure handlers are initialized and unbound sentinel normalized on load/migration.
        bool dirty = migrated;
        if (!state_.find_my_phone.account_name.empty() &&
            isUnboundAccountName(state_.find_my_phone.account_name)) {
            state_.find_my_phone.account_name.clear();
            dirty = true;
        }
        for (int i = 0; i < 2; ++i) {
            bool all_zero = true;
            for (uint8_t b : state_.pms_slots[i].handler) {
                if (b != 0) {
                    all_zero = false;
                    break;
                }
            }
            if (all_zero) {
                (void)fillSecureRandom(state_.pms_slots[i].handler.data(), kHandlerSize);
                dirty = true;
            }
        }
        if (dirty && options_.persist_enabled) {
            (void)store_.save(state_);
        }
    }
}

int64_t CryptoengCore::nowSec() const {
    return options_.clock_sec_fn();
}

void CryptoengCore::saveLocked() {
    if (options_.persist_enabled) {
        (void)store_.save(state_);
    }
}

PmsSlot& CryptoengCore::selectSlotLocked(uint32_t system_type) {
    return (system_type == pms_system::kScreenLock) ? state_.pms_slots[1] : state_.pms_slots[0];
}

uint32_t CryptoengCore::remainingLockSec(int64_t lockout_until, int64_t now) {
    if (lockout_until <= 0 || now >= lockout_until) {
        return 0;
    }
    const int64_t diff = lockout_until - now;
    // Guard against backward RTC jumps (e.g., pre-NTP boot) locking out indefinitely.
    const int64_t clamped = std::min(diff, kLockoutDurationSec);
    return static_cast<uint32_t>(clamped);
}

void CryptoengCore::refreshLockoutsLocked(PmsSlot& slot, int64_t now) {
    bool changed = false;
    if (slot.pwd_lockout_until > 0 && now >= slot.pwd_lockout_until) {
        slot.pwd_lockout_until = 0;
        slot.pwd_retry_left = kDefaultMaxRetries;
        changed = true;
    } else if (slot.pwd_lockout_until > now + kLockoutDurationSec) {
        slot.pwd_lockout_until = now + kLockoutDurationSec;
        changed = true;
    }
    if (slot.secq_lockout_until > 0 && now >= slot.secq_lockout_until) {
        slot.secq_lockout_until = 0;
        slot.secq_retry_left = kDefaultMaxRetries;
        changed = true;
    } else if (slot.secq_lockout_until > now + kLockoutDurationSec) {
        slot.secq_lockout_until = now + kLockoutDurationSec;
        changed = true;
    }
    if (changed) {
        saveLocked();
    }
}

std::string CryptoengCore::maskEmail(const std::string& email) {
    if (email.empty()) {
        return "";
    }
    const size_t at = email.find('@');
    if (at == std::string::npos || at == 0) {
        return "***";
    }
    if (at == 1) {
        return email.substr(0, 1) + "***" + email.substr(at);
    }
    if (at == 2) {
        return email.substr(0, 1) + "***" + email.substr(at);
    }
    return email.substr(0, 1) + "***" + email.substr(at - 1);
}

void CryptoengCore::parseSecureInfoBuffer(const std::vector<uint8_t>& buf, PmsSlot& slot) {
    // PrivacyPasswordController encodes PMS_SECURE_INFO_BUFFER_T (203) as consecutive
    // 40-byte entries: [BE u32 type][BE u32 actual_len][byte[32] zero_padded_payload].
    constexpr size_t kEntrySize = 40;
    std::string email_part1;
    std::string email_part2;

    for (size_t off = 0; off + kEntrySize <= buf.size(); off += kEntrySize) {
        const uint32_t rec_type = readBe32(buf.data() + off);
        const uint32_t rec_len = readBe32(buf.data() + off + 4);
        const uint8_t* payload = buf.data() + off + 8;
        const size_t safe_len = std::min<size_t>(rec_len, 32);

        if (rec_type == pms_verify::kSecureQuestion && rec_len == kSha256Size) {
            std::memcpy(slot.answer_hash.data(), payload, kSha256Size);
            slot.has_answer_hash = true;
        } else if (rec_type == pms_verify::kEmail && safe_len > 0) {
            email_part1 = trimTrailingNuls(payload, safe_len);
        } else if (rec_type == pms_verify::kEmailExt1 && safe_len > 0) {
            email_part2 = trimTrailingNuls(payload, safe_len);
        }
    }

    if (!email_part1.empty() || !email_part2.empty()) {
        std::string combined = email_part1 + email_part2;
        if (combined.size() > kMaxEmailSize) {
            combined.resize(kMaxEmailSize);
        }
        slot.email = std::move(combined);
    }
}

bool CryptoengCore::validateChallengeLocked(const PmsSlot& slot,
                                            const TlvRequest& req,
                                            int64_t now) const {
    const TlvParam* ch = req.find(tag::kPmsChallenge);
    if (ch == nullptr || ch->value.size() != kChallengeSize) {
        return false;
    }
    if (!slot.has_challenge) {
        return false;
    }
    if (now > slot.challenge_expiry) {
        return false;
    }
    // Also reject if clock jumped far backward past creation window.
    if (slot.challenge_expiry - now > kChallengeTtlSec + 60) {
        return false;
    }
    return secureEquals(ch->value.data(), slot.active_challenge.data(), kChallengeSize);
}

std::vector<uint8_t> CryptoengCore::invokeCommand(const std::vector<uint8_t>& in_buf,
                                                  uint32_t caller_uid) {
    if (in_buf.size() < 4 || in_buf.size() > kMaxCommandBufferSize) {
        return buildNativeLeResponse(-1);
    }

    std::lock_guard<std::mutex> lock(mutex_);

    const uint32_t le_cmd = readLe32(in_buf.data());
    const uint32_t be_cmd = readBe32(in_buf.data());

    // Native LE commands have cmdId in 1..100 (e.g., 53, 54, 59, 60, 92).
    if (le_cmd >= 1 && le_cmd <= kNativeCmdMaxId) {
        return handleNativeCommandLocked(in_buf, le_cmd);
    }

    // Standard BE TLV commands (cmdId > 100, >= 12 bytes).
    if (be_cmd > kNativeCmdMaxId) {
        TlvRequest req;
        if (!parseTlvRequest(in_buf, &req)) {
            TlvResponseBuilder err(be_cmd, -1);
            return err.build();
        }
        return handleTlvCommandLocked(req, caller_uid);
    }

    // Fallback for BE-encoded native commands (< 12 bytes, matching donor dual-endian check).
    if (be_cmd >= 1 && be_cmd <= kNativeCmdMaxId && in_buf.size() < kTlvHeaderSize) {
        return handleNativeCommandLocked(in_buf, be_cmd);
    }

    return buildNativeLeResponse(-1);
}

// ---------------------------------------------------------------------------
// Native Little-Endian Commands (cmdId <= 100)
// ---------------------------------------------------------------------------
std::vector<uint8_t> CryptoengCore::handleNativeCommandLocked(
        const std::vector<uint8_t>& in_buf, uint32_t cmd_id) {
    switch (cmd_id) {
        case cmd::kCleanUp:
            return buildNativeLeResponse(0);

        case cmd::kGetSecureType:
            // Production secure type (1) without probing nonexistent OPlus /proc node.
            return buildNativeLeResponse(1);

        case cmd::kWidevineSupport: {
            // Donor convention: 0 = supported (liboemcrypto present), 1 = unsupported.
            const bool supported =
                    !options_.oemcrypto_lib_path.empty() &&
                    (access(options_.oemcrypto_lib_path.c_str(), R_OK) == 0);
            return buildNativeLeResponse(supported ? 0 : 1);
        }

        case cmd::kCryptoSupport:
            // Donor cryptokey_unsupport convention: 0 = crypto key supported.
            return buildNativeLeResponse(0);

        case cmd::kRpmbOperation: {
            // Donor rpmb_operation (0x10d4bc):
            //   in[4..8] BE subcmd: 1=get_status, 2=enable, 3=get_enable_state
            //   out[0..4] LE status (0=ok, -1=err), out[4..8] BE value (0=enabled)
            if (in_buf.size() < 8) {
                return buildNativeLeResponse(-1);
            }
            const uint32_t subcmd = readBe32(in_buf.data() + 4);
            if (subcmd == 1 || subcmd == 2 || subcmd == 3) {
                std::vector<uint8_t> out;
                out.reserve(8);
                appendLe32(out, 0);  // status = 0 (OK)
                appendBe32(out, 0);  // val = 0 (enabled)
                return out;
            }
            return buildNativeLeResponse(-1);
        }

        default:
            return buildNativeLeResponse(-1);
    }
}

// ---------------------------------------------------------------------------
// Standard Big-Endian TLV Dispatcher
// ---------------------------------------------------------------------------
std::vector<uint8_t> CryptoengCore::handleTlvCommandLocked(const TlvRequest& req,
                                                           uint32_t caller_uid) {
    switch (req.method_type) {
        // Group A: PMS (Privacy Password & Screen Lock)
        case cmd::kPmsEnroll:
            return handlePmsEnrollLocked(req);
        case cmd::kPmsVerify:
            return handlePmsVerifyLocked(req);
        case cmd::kPmsModify:
            return handlePmsModifyLocked(req);
        case cmd::kPmsDelete:
            return handlePmsDeleteLocked(req);
        case cmd::kPmsGetInfo:
            return handlePmsGetInfoLocked(req);
        case cmd::kPmsRequestEncryptData:
            // Requires proprietary OPlus cloud RSA private key in TrustZone TA.
            return TlvResponseBuilder(req.method_type, -1).build();
        case cmd::kPmsResetAllData:
            if (!isSystemOrRootUid(caller_uid)) {
                return TlvResponseBuilder(req.method_type, -1).build();
            }
            return handlePmsResetAllLocked(req);

        // Group B: FindMyPhone & LockScreen RPMB
        case cmd::kMoveDataToRpmb:
            return handleMoveDataToRpmbLocked(req);
        case cmd::kGetRpmbValue:
            return handleGetRpmbValueLocked(req);
        case cmd::kResetRpmb:
            return handleResetRpmbLocked(req);
        case cmd::kGetAllRpmbInfo:
            return handleGetAllRpmbInfoLocked(req);
        case cmd::kIsSupportUnlockByLockScreenPwd: {
            // FindMyPhone p076f4/e.java requires BOTH tag 32 and tag 36 in the response.
            TlvResponseBuilder resp(req.method_type, 0);
            resp.addBeU32(tag::kScreenUnlockSupportState, 0);
            resp.addBeU32(tag::kScreenUnlockRetryCountLeft, 0);
            return resp.build();
        }
        case cmd::kSetLockScreenPwdType:
            return handleSetLockScreenPwdTypeLocked(req);
        case cmd::kGetLockScreenPwdType:
            return handleGetLockScreenPwdTypeLocked(req);
        case cmd::kGetSalt:
            return handleGetSaltLocked(req);

        // Group C: OPlus Customize RPMB Storage (system_server uid=1000 / root only)
        case cmd::kRpmbWriteCustomizeMsg:
            if (!isSystemOrRootUid(caller_uid)) {
                return TlvResponseBuilder(req.method_type, -1).build();
            }
            return handleWriteCustomizeMsgLocked(req);
        case cmd::kRpmbReadCustomizeMsg:
            if (!isSystemOrRootUid(caller_uid)) {
                return TlvResponseBuilder(req.method_type, -1).build();
            }
            return handleReadCustomizeMsgLocked(req);

        // Group D: Screen Lock Old-Password Retrieve
        case cmd::kTaStoreOldPassword:
            return handleStoreOldPasswordLocked(req);
        case cmd::kTaRetrievePasswordByOldPwd:
            return handleRetrieveByOldPasswordLocked(req);
        case cmd::kTaPasswordRetrieveValidity:
            return handlePasswordRetrieveValidityLocked(req);
        case cmd::kTaDeleteOldPassword:
            return handleDeleteOldPasswordLocked(req);
        case cmd::kTaPasswordVerifyResult:
            return handlePasswordVerifyResultLocked(req);

        default:
            // Return clean error so callers never hit NPE expecting missing TLV params.
            return TlvResponseBuilder(req.method_type, -1).build();
    }
}

// ---------------------------------------------------------------------------
// Group A: PMS Handlers (4001-4007)
// ---------------------------------------------------------------------------
std::vector<uint8_t> CryptoengCore::handlePmsEnrollLocked(const TlvRequest& req) {
    const uint32_t sys_type = req.findBeU32(tag::kPmsType).value_or(pms_system::kPrivacyPassword);
    const auto pwd_type_opt = req.findBeU32(tag::kPmsPwdType);
    const TlvParam* pwd_info = req.find(tag::kPmsPwdInfo);

    if (!pwd_type_opt.has_value() || !isValidPwdQuality(*pwd_type_opt) ||
        pwd_info == nullptr || pwd_info->value.empty()) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }
    if (sys_type == pms_system::kPrivacyPassword && pwd_info->value.size() != kSha256Size) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }

    std::array<uint8_t, kHandlerSize> new_handler{};
    if (!fillSecureRandom(new_handler.data(), new_handler.size())) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }

    PmsSlot& slot = selectSlotLocked(sys_type);
    slot.pwd_type = *pwd_type_opt;
    slot.handler = new_handler;
    slot.pwd_hash = computeSaltedPwdHash(pwd_info->value.data(), pwd_info->value.size(),
                                         slot.handler);
    slot.has_pwd_hash = true;

    // Reset recovery info and parse PMS_SECURE_INFO_BUFFER_T (203) if supplied.
    slot.has_answer_hash = false;
    secureZero(slot.answer_hash.data(), slot.answer_hash.size());
    slot.email.clear();
    if (const TlvParam* sec_info = req.find(tag::kPmsSecureInfoBuffer); sec_info != nullptr) {
        parseSecureInfoBuffer(sec_info->value, slot);
    }

    slot.pwd_retry_left = kDefaultMaxRetries;
    slot.pwd_lockout_until = 0;
    slot.secq_retry_left = kDefaultMaxRetries;
    slot.secq_lockout_until = 0;
    slot.has_challenge = false;
    secureZero(slot.active_challenge.data(), slot.active_challenge.size());
    slot.challenge_expiry = 0;

    saveLocked();

    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBytes(tag::kPmsHandler, slot.handler.data(), slot.handler.size());
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handlePmsVerifyLocked(const TlvRequest& req) {
    const int64_t now = nowSec();
    const uint32_t sys_type = req.findBeU32(tag::kPmsType).value_or(pms_system::kPrivacyPassword);
    const uint32_t verify_type = req.findBeU32(tag::kPmsVerifyType).value_or(pms_verify::kPassword);
    const TlvParam* verify_buf = req.find(tag::kPmsVerifyBuffer);

    PmsSlot& slot = selectSlotLocked(sys_type);
    refreshLockoutsLocked(slot, now);

    // Gatekeeper/Keyguard token verification for ScreenLockResetController (systemType=2, verifyType=8)
    if (verify_type == pms_verify::kGatekeeperToken) {
        if (sys_type != pms_system::kScreenLock || verify_buf == nullptr ||
            verify_buf->value.empty()) {
            return TlvResponseBuilder(req.method_type, -1).build();
        }
        std::array<uint8_t, kChallengeSize> ch{};
        if (!fillSecureRandom(ch.data(), ch.size())) {
            return TlvResponseBuilder(req.method_type, -1).build();
        }
        slot.active_challenge = ch;
        slot.has_challenge = true;
        slot.challenge_expiry = now + kChallengeTtlSec;

        TlvResponseBuilder resp(req.method_type, 0);
        resp.addBytes(tag::kPmsChallenge, slot.active_challenge.data(),
                      slot.active_challenge.size());
        return resp.build();
    }

    const bool is_secq = (verify_type == pms_verify::kSecureQuestion);
    if (!is_secq && verify_type != pms_verify::kPassword) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }

    // Do not decrement retries or lock out an unenrolled slot.
    if ((is_secq && !slot.has_answer_hash) || (!is_secq && !slot.has_pwd_hash)) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }

    uint32_t& retry_left = is_secq ? slot.secq_retry_left : slot.pwd_retry_left;
    int64_t& lockout_until = is_secq ? slot.secq_lockout_until : slot.pwd_lockout_until;
    const uint32_t retry_tag = is_secq ? tag::kPmsSecQRetryCountLeft : tag::kPmsPwdRetryCountLeft;
    const uint32_t lock_tag = is_secq ? tag::kPmsSecQLockTimeLeft : tag::kPmsPwdLockTimeLeft;

    // Enforce active lockout before checking credential.
    const uint32_t lock_rem = remainingLockSec(lockout_until, now);
    if (lock_rem > 0) {
        TlvResponseBuilder resp(req.method_type, -1);
        resp.addBeU32(retry_tag, retry_left);
        resp.addBeU32(lock_tag, lock_rem);
        return resp.build();
    }

    bool matched = false;
    if (verify_buf != nullptr && verify_buf->value.size() == kSha256Size) {
        if (is_secq) {
            matched = slot.has_answer_hash &&
                      secureEquals(verify_buf->value.data(), slot.answer_hash.data(), kSha256Size);
        } else {
            matched = slot.has_pwd_hash &&
                      secureEquals(verify_buf->value.data(), slot.pwd_hash.data(), kSha256Size);
        }
    }

    if (matched) {
        std::array<uint8_t, kChallengeSize> ch{};
        if (!fillSecureRandom(ch.data(), ch.size())) {
            return TlvResponseBuilder(req.method_type, -1).build();
        }
        retry_left = kDefaultMaxRetries;
        lockout_until = 0;
        slot.active_challenge = ch;
        slot.has_challenge = true;
        slot.challenge_expiry = now + kChallengeTtlSec;
        saveLocked();

        TlvResponseBuilder resp(req.method_type, 0);
        resp.addBytes(tag::kPmsChallenge, slot.active_challenge.data(),
                      slot.active_challenge.size());
        return resp.build();
    }

    if (retry_left > 0) {
        --retry_left;
    }
    if (retry_left == 0) {
        lockout_until = now + kLockoutDurationSec;
    }
    saveLocked();

    TlvResponseBuilder resp(req.method_type, -1);
    resp.addBeU32(retry_tag, retry_left);
    resp.addBeU32(lock_tag, remainingLockSec(lockout_until, now));
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handlePmsModifyLocked(const TlvRequest& req) {
    const int64_t now = nowSec();
    const uint32_t sys_type = req.findBeU32(tag::kPmsType).value_or(pms_system::kPrivacyPassword);
    PmsSlot& slot = selectSlotLocked(sys_type);

    if (!validateChallengeLocked(slot, req, now)) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }

    const uint32_t info_type = req.findBeU32(tag::kPmsInfoType).value_or(pms_verify::kPassword);
    const TlvParam* info_buf = req.find(tag::kPmsInfoBuffer);
    if (info_buf == nullptr && info_type == pms_verify::kPassword) {
        // Legacy fallback if caller used PMS_PWD_INFO_T (202).
        info_buf = req.find(tag::kPmsPwdInfo);
    }
    if (info_buf == nullptr || info_buf->value.empty()) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }

    if (info_type == pms_verify::kPassword) {
        const auto pwd_type_opt = req.findBeU32(tag::kPmsPwdType);
        const uint32_t new_pwd_type = pwd_type_opt.value_or(slot.pwd_type);
        if (sys_type == pms_system::kPrivacyPassword) {
            if (!isValidPwdQuality(new_pwd_type) || info_buf->value.size() != kSha256Size) {
                return TlvResponseBuilder(req.method_type, -1).build();
            }
        }
        std::array<uint8_t, kHandlerSize> new_handler{};
        if (!fillSecureRandom(new_handler.data(), new_handler.size())) {
            return TlvResponseBuilder(req.method_type, -1).build();
        }
        slot.pwd_type = new_pwd_type;
        slot.handler = new_handler;
        slot.pwd_hash = computeSaltedPwdHash(info_buf->value.data(), info_buf->value.size(),
                                             slot.handler);
        slot.has_pwd_hash = true;
        slot.pwd_retry_left = kDefaultMaxRetries;
        slot.pwd_lockout_until = 0;
        saveLocked();

        TlvResponseBuilder resp(req.method_type, 0);
        resp.addBytes(tag::kPmsHandler, slot.handler.data(), slot.handler.size());
        return resp.build();
    }

    if (info_type == pms_verify::kSecureQuestion) {
        if (info_buf->value.size() != kSha256Size) {
            return TlvResponseBuilder(req.method_type, -1).build();
        }
        std::memcpy(slot.answer_hash.data(), info_buf->value.data(), kSha256Size);
        slot.has_answer_hash = true;
        slot.secq_retry_left = kDefaultMaxRetries;
        slot.secq_lockout_until = 0;
        saveLocked();
        return TlvResponseBuilder(req.method_type, 0).build();
    }

    if (info_type == pms_verify::kEmail) {
        std::string email = trimTrailingNuls(info_buf->value.data(), info_buf->value.size());
        if (email.size() > kMaxEmailSize) {
            email.resize(kMaxEmailSize);
        }
        slot.email = std::move(email);
        saveLocked();
        return TlvResponseBuilder(req.method_type, 0).build();
    }

    return TlvResponseBuilder(req.method_type, -1).build();
}

std::vector<uint8_t> CryptoengCore::handlePmsDeleteLocked(const TlvRequest& req) {
    const int64_t now = nowSec();
    const uint32_t sys_type = req.findBeU32(tag::kPmsType).value_or(pms_system::kPrivacyPassword);
    PmsSlot& slot = selectSlotLocked(sys_type);

    if (slot.has_pwd_hash && !validateChallengeLocked(slot, req, now)) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }

    slot.pwd_type = 0;
    slot.has_pwd_hash = false;
    secureZero(slot.pwd_hash.data(), slot.pwd_hash.size());
    slot.has_answer_hash = false;
    secureZero(slot.answer_hash.data(), slot.answer_hash.size());
    slot.email.clear();
    slot.pwd_retry_left = kDefaultMaxRetries;
    slot.pwd_lockout_until = 0;
    slot.secq_retry_left = kDefaultMaxRetries;
    slot.secq_lockout_until = 0;
    slot.has_challenge = false;
    secureZero(slot.active_challenge.data(), slot.active_challenge.size());
    slot.challenge_expiry = 0;
    (void)fillSecureRandom(slot.handler.data(), slot.handler.size());

    saveLocked();
    return TlvResponseBuilder(req.method_type, 0).build();
}

std::vector<uint8_t> CryptoengCore::handlePmsGetInfoLocked(const TlvRequest& req) {
    const int64_t now = nowSec();
    const uint32_t sys_type = req.findBeU32(tag::kPmsType).value_or(pms_system::kPrivacyPassword);
    const bool has_hide_email = (req.find(tag::kPmsHideEmail) != nullptr);
    const bool has_secure_rules = (req.find(tag::kPmsLatestSecureRules) != nullptr);
    const uint32_t hide_email = req.findBeU32(tag::kPmsHideEmail).value_or(1);

    PmsSlot& slot = selectSlotLocked(sys_type);
    refreshLockoutsLocked(slot, now);

    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kPmsPwdType, slot.pwd_type);
    resp.addBytes(tag::kPmsHandler, slot.handler.data(), slot.handler.size());

    // FindMyPhone isScreenLockGetInfoSuccess (systemType=2, no tag 217/221) uses a strict
    // enum parser (p090g4/a) that rejects tags > 210 (such as 211/212/219/220).
    // Only emit extended PrivacyPasswordController metadata for PrivacyPassword (slot 1)
    // or when explicitly requested via tag 217 / tag 221.
    if (sys_type != pms_system::kScreenLock || has_hide_email || has_secure_rules) {
        resp.addBeU32(tag::kPmsPwdRetryCountLeft, slot.pwd_retry_left);
        resp.addBeU32(tag::kPmsPwdLockTimeLeft, remainingLockSec(slot.pwd_lockout_until, now));
        resp.addBeU32(tag::kPmsSecQRetryCountLeft, slot.secq_retry_left);
        resp.addBeU32(tag::kPmsSecQLockTimeLeft, remainingLockSec(slot.secq_lockout_until, now));

        if (!slot.email.empty()) {
            const std::string out_email = (hide_email != 0) ? maskEmail(slot.email) : slot.email;
            resp.addString(tag::kPmsHideEmail, out_email);
        }
    }
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handlePmsResetAllLocked(const TlvRequest& req) {
    for (int i = 0; i < 2; ++i) {
        PmsSlot& slot = state_.pms_slots[i];
        slot.pwd_type = 0;
        slot.has_pwd_hash = false;
        secureZero(slot.pwd_hash.data(), slot.pwd_hash.size());
        slot.has_answer_hash = false;
        secureZero(slot.answer_hash.data(), slot.answer_hash.size());
        slot.email.clear();
        slot.pwd_retry_left = kDefaultMaxRetries;
        slot.pwd_lockout_until = 0;
        slot.secq_retry_left = kDefaultMaxRetries;
        slot.secq_lockout_until = 0;
        slot.has_challenge = false;
        secureZero(slot.active_challenge.data(), slot.active_challenge.size());
        slot.challenge_expiry = 0;
        (void)fillSecureRandom(slot.handler.data(), slot.handler.size());
    }
    saveLocked();
    return TlvResponseBuilder(req.method_type, 0).build();
}

// ---------------------------------------------------------------------------
// Group B: FindMyPhone & LockScreen RPMB Handlers (2013-2022)
// ---------------------------------------------------------------------------
std::vector<uint8_t> CryptoengCore::handleMoveDataToRpmbLocked(const TlvRequest& req) {
    FindMyPhoneRpmb& f = state_.find_my_phone;
    if (auto v = req.findBeU32(tag::kLockDeadState); v.has_value()) {
        f.lock_dead_state = static_cast<int32_t>(*v);
    }
    if (auto s = req.findString(tag::kAccountName); s.has_value()) {
        // FindMyPhone RpmbCoreUtil.h() passes 100 ASCII '0's as its default unbound account;
        // normalize all-'0'/all-NUL values to empty so Settings isFindPhoneBoundAccount() stays false.
        if (isUnboundAccountName(*s)) {
            f.account_name.clear();
        } else {
            f.account_name = s->substr(0, 128);
        }
    }
    if (auto s = req.findString(tag::kDeviceId); s.has_value()) {
        f.device_id = s->substr(0, 64);
    }
    if (auto s = req.findString(tag::kUniqueId); s.has_value()) {
        f.unique_id = s->substr(0, 64);
    }
    if (auto s = req.findString(tag::kSsoid); s.has_value()) {
        f.ssoid = s->substr(0, 64);
    }
    if (auto s = req.findString(tag::kAesKey); s.has_value()) {
        f.aes_key = s->substr(0, 64);
    }
    if (auto s = req.findString(tag::kIsFindPhoneOpen); s.has_value()) {
        f.is_find_phone_open = (*s == "2") ? 2U : 1U;
    }
    f.moved = true;
    saveLocked();

    // FindMyPhone RpmbResultParser requires paramsNum > 0 on success.
    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kResultCode, 0);
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handleGetRpmbValueLocked(const TlvRequest& req) {
    if (req.params.empty()) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }
    const FindMyPhoneRpmb& f = state_.find_my_phone;
    TlvResponseBuilder resp(req.method_type, 0);

    bool added = false;
    for (const auto& p : req.params) {
        switch (p.type) {
            case tag::kUpdateData:
                resp.addBeU32(tag::kUpdateData, f.moved ? 1U : 0U);
                added = true;
                break;
            case tag::kLockDeadState:
                resp.addBeU32(tag::kLockDeadState, static_cast<uint32_t>(f.lock_dead_state));
                added = true;
                break;
            case tag::kAccountName:
                if (isUnboundAccountName(f.account_name)) {
                    // Unbound: 4-byte BE 0 => ScreenLockResetController.isFindPhoneBoundAccount() == false.
                    resp.addBeU32(tag::kAccountName, 0);
                } else {
                    resp.addString(tag::kAccountName, f.account_name);
                }
                added = true;
                break;
            case tag::kDeviceId:
                resp.addString(tag::kDeviceId, f.device_id.empty() ? "000000000000000" : f.device_id);
                added = true;
                break;
            case tag::kUniqueId:
                resp.addString(tag::kUniqueId,
                               f.unique_id.empty() ? "00000000000000000000000000000000000000000"
                                                   : f.unique_id);
                added = true;
                break;
            case tag::kSsoid:
                resp.addString(tag::kSsoid,
                               f.ssoid.empty() ? "00000000000000000000000000000000000000"
                                               : f.ssoid);
                added = true;
                break;
            case tag::kRsaKeyVersion:
                resp.addString(tag::kRsaKeyVersion,
                               f.rsa_key_version.empty() ? "1" : f.rsa_key_version);
                added = true;
                break;
            case tag::kIsFindPhoneOpen:
                resp.addBeU32(tag::kIsFindPhoneOpen, f.is_find_phone_open);
                added = true;
                break;
            default:
                break;
        }
    }

    if (!added) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handleResetRpmbLocked(const TlvRequest& req) {
    state_.find_my_phone = FindMyPhoneRpmb{};
    saveLocked();
    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kResultCode, 0);
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handleGetAllRpmbInfoLocked(const TlvRequest& req) {
    const FindMyPhoneRpmb& f = state_.find_my_phone;
    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kLockDeadState, static_cast<uint32_t>(f.lock_dead_state));
    // Omit ACCOUNT_NAME when unbound so FindMyPhone r.n() decodes null -> "" (not "\0\0\0\0").
    if (!isUnboundAccountName(f.account_name)) {
        resp.addString(tag::kAccountName, f.account_name);
    }
    resp.addString(tag::kDeviceId, f.device_id);
    resp.addString(tag::kUniqueId, f.unique_id);
    resp.addString(tag::kSsoid, f.ssoid);
    resp.addString(tag::kRsaKeyVersion, f.rsa_key_version);
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handleSetLockScreenPwdTypeLocked(const TlvRequest& req) {
    const auto pwd_type = req.findBeU32(tag::kLockScreenPwdType);
    if (!pwd_type.has_value()) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }
    state_.find_my_phone.lock_screen_pwd_type = *pwd_type;
    saveLocked();
    // Emit tag 33 (PMS_LOCK_SCREEN_PWD_T / LOCK_SCREEN_PWD_TYPE), which exists in BOTH
    // Settings MethodParamType and FindMyPhone p090g4/a (tag 27 is absent from Settings).
    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kLockScreenPwdType, *pwd_type);
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handleGetLockScreenPwdTypeLocked(const TlvRequest& req) {
    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kLockScreenPwdType, state_.find_my_phone.lock_screen_pwd_type);
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handleGetSaltLocked(const TlvRequest& req) {
    const PmsSlot& slot = state_.pms_slots[1];
    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBytes(tag::kSalt, slot.handler.data(), slot.handler.size());
    return resp.build();
}

// ---------------------------------------------------------------------------
// Group C: OPlus Customize RPMB Storage (5011-5012)
// ---------------------------------------------------------------------------
std::vector<uint8_t> CryptoengCore::handleWriteCustomizeMsgLocked(const TlvRequest& req) {
    const TlvParam* p = req.find(tag::kCustomizeWriteData);
    if (p == nullptr || p->value.empty() || p->value.size() > kCustomizeBlockSize) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }
    state_.customize_block.fill(0);
    std::memcpy(state_.customize_block.data(), p->value.data(), p->value.size());
    saveLocked();
    return TlvResponseBuilder(req.method_type, 0).build();
}

std::vector<uint8_t> CryptoengCore::handleReadCustomizeMsgLocked(const TlvRequest& req) {
    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBytes(tag::kCustomizeReadData, state_.customize_block.data(),
                  state_.customize_block.size());
    return resp.build();
}

// ---------------------------------------------------------------------------
// Group D: Screen Lock Old-Password Retrieve (13001-13005)
// ---------------------------------------------------------------------------
std::vector<uint8_t> CryptoengCore::handleStoreOldPasswordLocked(const TlvRequest& req) {
    const int32_t user_id = static_cast<int32_t>(req.findBeU32(tag::kPwdUserId).value_or(0));
    const auto old_type = req.findBeU32(tag::kOldPwdType);
    const TlvParam* old_buf = req.find(tag::kOldPwdBuffer);
    const auto cur_type = req.findBeU32(tag::kCurPwdType);
    const TlvParam* cur_buf = req.find(tag::kCurPwdBuffer);

    if (!old_type.has_value() || old_buf == nullptr || old_buf->value.empty() ||
        old_buf->value.size() > kMaxOldPwdBufSize ||
        !cur_type.has_value() || cur_buf == nullptr || cur_buf->value.empty() ||
        cur_buf->value.size() > kMaxOldPwdBufSize) {
        return TlvResponseBuilder(req.method_type, -1).build();
    }

    OldPasswordEntry* target = nullptr;
    for (auto& e : state_.old_passwords) {
        if (e.valid && e.user_id == user_id) {
            target = &e;
            break;
        }
    }
    if (target == nullptr) {
        for (auto& e : state_.old_passwords) {
            if (!e.valid) {
                target = &e;
                break;
            }
        }
    }
    if (target == nullptr) {
        target = &state_.old_passwords[0];
    }

    target->valid = true;
    target->user_id = user_id;
    target->old_pwd_type = *old_type;
    target->old_pwd_buf = old_buf->value;
    target->cur_pwd_type = *cur_type;
    target->cur_pwd_buf = cur_buf->value;
    target->remaining_tries = kOldPwdMaxRetries;
    target->stored_epoch_sec = nowSec();
    saveLocked();

    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kResultValidity, 0);
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handleRetrieveByOldPasswordLocked(const TlvRequest& req) {
    const int32_t user_id = static_cast<int32_t>(req.findBeU32(tag::kPwdUserId).value_or(0));
    const TlvParam* old_buf = req.find(tag::kOldPwdBuffer);
    const int64_t now = nowSec();

    OldPasswordEntry* entry = nullptr;
    for (auto& e : state_.old_passwords) {
        if (e.valid && e.user_id == user_id) {
            entry = &e;
            break;
        }
    }

    if (entry == nullptr || entry->remaining_tries == 0) {
        TlvResponseBuilder resp(req.method_type, 0);
        resp.addBeU32(tag::kResultValidity, 1);
        return resp.build();
    }
    const int64_t elapsed = (now >= entry->stored_epoch_sec) ? (now - entry->stored_epoch_sec) : 0;
    if (elapsed >= kOldPwdValiditySec) {
        TlvResponseBuilder resp(req.method_type, 0);
        resp.addBeU32(tag::kResultValidity, 1);
        return resp.build();
    }

    const bool matched = (old_buf != nullptr) &&
                         (old_buf->value.size() == entry->old_pwd_buf.size()) &&
                         secureEquals(old_buf->value.data(), entry->old_pwd_buf.data(),
                                      entry->old_pwd_buf.size());
    if (!matched) {
        // Return validity=0 with no password buffer so ScreenLockResetController returns
        // LockscreenCredential.createNone() and ConfirmLockPasswordFragment invokes
        // TA_CMD_PASSWORD_VERIFY_RESULT (13005) to decrement remaining_tries once
        // (returning validity=1 would immediately wipe the old-password record on first typo).
        TlvResponseBuilder resp(req.method_type, 0);
        resp.addBeU32(tag::kResultValidity, 0);
        return resp.build();
    }

    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kResultValidity, 0);
    resp.addBeU32(tag::kCurrentPasswordType, entry->cur_pwd_type);
    resp.addBytes(tag::kCurrentPasswordBuffer, entry->cur_pwd_buf);
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handlePasswordRetrieveValidityLocked(const TlvRequest& req) {
    const int32_t user_id = static_cast<int32_t>(req.findBeU32(tag::kPwdUserId).value_or(0));
    const int64_t now = nowSec();

    for (const auto& e : state_.old_passwords) {
        if (e.valid && e.user_id == user_id && e.remaining_tries > 0) {
            const int64_t elapsed = (now >= e.stored_epoch_sec) ? (now - e.stored_epoch_sec) : 0;
            if (elapsed < kOldPwdValiditySec) {
                const uint32_t rem_sec = static_cast<uint32_t>(kOldPwdValiditySec - elapsed);
                TlvResponseBuilder resp(req.method_type, 0);
                resp.addBeU32(tag::kResultValidity, 0);
                resp.addBeU32(tag::kOldPwdTryRemainingCount, e.remaining_tries);
                resp.addBeU32(tag::kOldPwdTryRemainingTime, rem_sec);
                resp.addBeU32(tag::kOldPasswordType, e.old_pwd_type);
                return resp.build();
            }
        }
    }

    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kResultValidity, 1);
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handleDeleteOldPasswordLocked(const TlvRequest& req) {
    const int32_t user_id = static_cast<int32_t>(req.findBeU32(tag::kPwdUserId).value_or(0));
    for (auto& e : state_.old_passwords) {
        if (e.valid && e.user_id == user_id) {
            e.valid = false;
            secureZero(e.old_pwd_buf.data(), e.old_pwd_buf.size());
            e.old_pwd_buf.clear();
            secureZero(e.cur_pwd_buf.data(), e.cur_pwd_buf.size());
            e.cur_pwd_buf.clear();
            e.remaining_tries = 0;
            e.stored_epoch_sec = 0;
        }
    }
    saveLocked();
    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kResultValidity, 0);
    return resp.build();
}

std::vector<uint8_t> CryptoengCore::handlePasswordVerifyResultLocked(const TlvRequest& req) {
    const int32_t user_id = static_cast<int32_t>(req.findBeU32(tag::kPwdUserId).value_or(0));
    const uint32_t verify_res = req.findBeU32(tag::kVerifyOldPwdResult).value_or(1);

    uint32_t rem = 0;
    for (auto& e : state_.old_passwords) {
        if (e.valid && e.user_id == user_id) {
            if (verify_res != 0 && e.remaining_tries > 0) {
                --e.remaining_tries;
                saveLocked();
            }
            rem = e.remaining_tries;
            break;
        }
    }

    TlvResponseBuilder resp(req.method_type, 0);
    resp.addBeU32(tag::kOldPwdTryRemainingCount, rem);
    return resp.build();
}

}  // namespace oplus_cryptoeng
