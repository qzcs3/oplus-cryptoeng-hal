#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "oplus_cryptoeng/Protocol.h"
#include "oplus_cryptoeng/StateStore.h"

namespace oplus_cryptoeng {

struct CoreOptions {
    std::string state_path = "/data/vendor_de/0/cryptoeng/cryptoeng_state.bin";
    std::string legacy_pms_path = "/data/vendor/cryptoeng/pms.dat";
    std::string oemcrypto_lib_path = "/vendor/lib64/liboemcrypto.so";
    std::function<int64_t()> clock_sec_fn;  // Defaults to wall-clock Unix epoch seconds.
    bool persist_enabled = true;
};

class CryptoengCore {
public:
    explicit CryptoengCore(CoreOptions options = {});

    // Entry point matching ICryptoeng::cryptoeng_invoke_command(in_buf).
    // Always returns a non-empty response buffer (4-byte 0xFFFFFFFF on fatal/invalid input).
    // caller_uid defaults to 0 (root) for host tests / direct callers; Binder passes calling UID.
    std::vector<uint8_t> invokeCommand(const std::vector<uint8_t>& in_buf,
                                       uint32_t caller_uid = 0);

    // Mask email address (e.g., "alice@example.com" -> "a***e@example.com").
    static std::string maskEmail(const std::string& email);

private:
    int64_t nowSec() const;
    void saveLocked();
    PmsSlot& selectSlotLocked(uint32_t system_type);
    void refreshLockoutsLocked(PmsSlot& slot, int64_t now);
    static uint32_t remainingLockSec(int64_t lockout_until, int64_t now);

    // Native LE commands (cmdId <= 100)
    std::vector<uint8_t> handleNativeCommandLocked(const std::vector<uint8_t>& in_buf,
                                                   uint32_t cmd_id);

    // Standard BE TLV commands (cmdId > 100)
    std::vector<uint8_t> handleTlvCommandLocked(const TlvRequest& req, uint32_t caller_uid);

    // Group A: PMS (4001-4007)
    std::vector<uint8_t> handlePmsEnrollLocked(const TlvRequest& req);
    std::vector<uint8_t> handlePmsVerifyLocked(const TlvRequest& req);
    std::vector<uint8_t> handlePmsModifyLocked(const TlvRequest& req);
    std::vector<uint8_t> handlePmsDeleteLocked(const TlvRequest& req);
    std::vector<uint8_t> handlePmsGetInfoLocked(const TlvRequest& req);
    std::vector<uint8_t> handlePmsResetAllLocked(const TlvRequest& req);

    // Group B: FindMyPhone & LockScreen RPMB (2013-2022)
    std::vector<uint8_t> handleMoveDataToRpmbLocked(const TlvRequest& req);
    std::vector<uint8_t> handleGetRpmbValueLocked(const TlvRequest& req);
    std::vector<uint8_t> handleResetRpmbLocked(const TlvRequest& req);
    std::vector<uint8_t> handleGetAllRpmbInfoLocked(const TlvRequest& req);
    std::vector<uint8_t> handleSetLockScreenPwdTypeLocked(const TlvRequest& req);
    std::vector<uint8_t> handleGetLockScreenPwdTypeLocked(const TlvRequest& req);
    std::vector<uint8_t> handleGetSaltLocked(const TlvRequest& req);

    // Group C: OPlus Customize RPMB storage (5011-5012)
    std::vector<uint8_t> handleWriteCustomizeMsgLocked(const TlvRequest& req);
    std::vector<uint8_t> handleReadCustomizeMsgLocked(const TlvRequest& req);

    // Group D: Old-Password Retrieve (13001-13005)
    std::vector<uint8_t> handleStoreOldPasswordLocked(const TlvRequest& req);
    std::vector<uint8_t> handleRetrieveByOldPasswordLocked(const TlvRequest& req);
    std::vector<uint8_t> handlePasswordRetrieveValidityLocked(const TlvRequest& req);
    std::vector<uint8_t> handleDeleteOldPasswordLocked(const TlvRequest& req);
    std::vector<uint8_t> handlePasswordVerifyResultLocked(const TlvRequest& req);

    static void parseSecureInfoBuffer(const std::vector<uint8_t>& buf, PmsSlot& slot);
    bool validateChallengeLocked(const PmsSlot& slot, const TlvRequest& req, int64_t now) const;

    CoreOptions options_;
    StateStore store_;
    mutable std::mutex mutex_;
    PersistentState state_;
};

}  // namespace oplus_cryptoeng
