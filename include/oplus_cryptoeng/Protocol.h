#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace oplus_cryptoeng {

// Donor cryptoeng@1.0-service hard cap (0x5800 = 22528 bytes).
constexpr size_t kMaxCommandBufferSize = 0x5800;
constexpr size_t kTlvHeaderSize = 12;
constexpr size_t kTlvParamHeaderSize = 8;
constexpr uint32_t kMaxTlvParams = 64;
constexpr uint32_t kNativeCmdMaxId = 100;

// ---------------------------------------------------------------------------
// ColorOS 17 Command IDs (verified from donor cryptoeng@1.0-service,
// Settings.apk, FindMyPhone.apk, oplus-framework.jar, and oplus-services.jar)
// ---------------------------------------------------------------------------
namespace cmd {

// Native little-endian commands (cmdId <= 100)
constexpr uint32_t kCleanUp = 53;          // CE_CMD_CLEAN_UP
constexpr uint32_t kGetSecureType = 54;    // CE_CMD_GET_SECURETYPE
constexpr uint32_t kWidevineSupport = 59;  // CE_CMD_WIDEVINE_SUPPORT
constexpr uint32_t kCryptoSupport = 60;    // CE_CMD_CRYPTO_SUPPORT
constexpr uint32_t kRpmbOperation = 92;    // rpmb_operation (subcmds 1/2/3)

// FindMyPhone & LockScreen RPMB commands (2000-2024, big-endian TLV)
constexpr uint32_t kMoveDataToRpmb = 2013;
constexpr uint32_t kGetRpmbValue = 2014;
constexpr uint32_t kResetRpmb = 2015;
constexpr uint32_t kGetAllRpmbInfo = 2016;
constexpr uint32_t kIsSupportUnlockByLockScreenPwd = 2018;
constexpr uint32_t kSetLockScreenPwdType = 2019;
constexpr uint32_t kGetLockScreenPwdType = 2020;
constexpr uint32_t kGetSalt = 2022;

// Privacy Password & Screen Lock PMS commands (4000-4008, big-endian TLV)
constexpr uint32_t kPmsEnroll = 4001;              // CE_CMD_PMS_ENROLL
constexpr uint32_t kPmsVerify = 4002;              // CE_CMD_PMS_VERIFY
constexpr uint32_t kPmsModify = 4003;              // CE_CMD_PMS_MODIFY
constexpr uint32_t kPmsDelete = 4004;              // CE_CMD_PMS_DELETE
constexpr uint32_t kPmsGetInfo = 4005;             // CE_CMD_PMS_GET_INFO
constexpr uint32_t kPmsRequestEncryptData = 4006;  // CE_CMD_PMS_REQUEST_ENCRYPT_DATA
constexpr uint32_t kPmsResetAllData = 4007;        // CE_CMD_PMS_RESET_ALL_DATA

// OPlus Customize RPMB storage (oplus-services.jar OplusCustomizeStorageIntoRpmbHelper)
constexpr uint32_t kRpmbWriteCustomizeMsg = 5011;
constexpr uint32_t kRpmbReadCustomizeMsg = 5012;

// Screen Lock Old-Password Retrieve commands (Settings ScreenLockResetController)
constexpr uint32_t kTaStoreOldPassword = 13001;
constexpr uint32_t kTaRetrievePasswordByOldPwd = 13002;
constexpr uint32_t kTaPasswordRetrieveValidity = 13003;
constexpr uint32_t kTaDeleteOldPassword = 13004;
constexpr uint32_t kTaPasswordVerifyResult = 13005;

}  // namespace cmd

// ---------------------------------------------------------------------------
// ColorOS 17 TLV Parameter Tags (verified from MethodParamType.java)
// ---------------------------------------------------------------------------
namespace tag {

// FindMyPhone / RPMB tags (1-37)
constexpr uint32_t kDeviceId = 4;
constexpr uint32_t kSsoid = 5;
constexpr uint32_t kUniqueId = 6;
constexpr uint32_t kAccountName = 11;
constexpr uint32_t kAesKey = 16;
constexpr uint32_t kSha256 = 25;
constexpr uint32_t kLockDeadState = 26;
constexpr uint32_t kResultCode = 27;
constexpr uint32_t kUpdateData = 28;
constexpr uint32_t kRsaKeyVersion = 29;
constexpr uint32_t kIsFindPhoneOpen = 30;
constexpr uint32_t kScreenUnlockSupportState = 32;
constexpr uint32_t kLockScreenPwdType = 33;
constexpr uint32_t kScreenUnlockRetryCountLeft = 36;
constexpr uint32_t kSalt = 37;

// PMS tags (200-221)
constexpr uint32_t kPmsVersion = 200;
constexpr uint32_t kPmsType = 201;
constexpr uint32_t kPmsPwdInfo = 202;
constexpr uint32_t kPmsSecureInfoBuffer = 203;
constexpr uint32_t kPmsVerifyType = 204;
constexpr uint32_t kPmsVerifyBuffer = 205;
constexpr uint32_t kPmsChallenge = 206;
constexpr uint32_t kPmsInfoType = 207;
constexpr uint32_t kPmsInfoBuffer = 208;
constexpr uint32_t kPmsHandler = 209;
constexpr uint32_t kPmsPwdType = 210;
constexpr uint32_t kPmsPwdRetryCountLeft = 211;
constexpr uint32_t kPmsPwdLockTimeLeft = 212;
constexpr uint32_t kPmsCommonBuffer0 = 213;
constexpr uint32_t kPmsHideEmail = 217;
constexpr uint32_t kPmsEncBuffer = 218;
constexpr uint32_t kPmsSecQRetryCountLeft = 219;
constexpr uint32_t kPmsSecQLockTimeLeft = 220;
constexpr uint32_t kPmsLatestSecureRules = 221;

// Customize RPMB storage tags (310-311)
constexpr uint32_t kCustomizeWriteData = 310;
constexpr uint32_t kCustomizeReadData = 311;

// Old-password retrieve tags (500-515)
constexpr uint32_t kPwdUserId = 500;
constexpr uint32_t kOldPwdType = 501;
constexpr uint32_t kOldPwdLength = 502;
constexpr uint32_t kOldPwdBuffer = 503;
constexpr uint32_t kCurPwdType = 504;
constexpr uint32_t kCurPwdLength = 505;
constexpr uint32_t kCurPwdBuffer = 506;
constexpr uint32_t kPwdSystemTime = 507;
constexpr uint32_t kVerifyOldPwdResult = 508;
constexpr uint32_t kOldPwdTryRemainingCount = 510;
constexpr uint32_t kOldPwdTryRemainingTime = 511;
constexpr uint32_t kOldPasswordType = 512;
constexpr uint32_t kCurrentPasswordBuffer = 513;
constexpr uint32_t kResultValidity = 514;
constexpr uint32_t kCurrentPasswordType = 515;

}  // namespace tag

// PMS system types (tag::kPmsType = 201)
namespace pms_system {
constexpr uint32_t kPrivacyPassword = 1;
constexpr uint32_t kScreenLock = 2;
}  // namespace pms_system

// PMS verify / info types (tag::kPmsVerifyType = 204, tag::kPmsInfoType = 207)
namespace pms_verify {
constexpr uint32_t kPassword = 1;
constexpr uint32_t kSecureQuestion = 2;
constexpr uint32_t kAccount = 3;
constexpr uint32_t kEmail = 4;
constexpr uint32_t kGatekeeperToken = 8;
constexpr uint32_t kEmailExt1 = 10;
}  // namespace pms_verify

// ---------------------------------------------------------------------------
// Endian Helpers
// ---------------------------------------------------------------------------
inline uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t readBe64(const uint8_t* p) {
    return (static_cast<uint64_t>(readBe32(p)) << 32) |
           static_cast<uint64_t>(readBe32(p + 4));
}

inline void appendBe32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

inline void appendLe32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

inline void appendBe64(std::vector<uint8_t>& out, uint64_t v) {
    appendBe32(out, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFULL));
    appendBe32(out, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}

// ---------------------------------------------------------------------------
// TLV Request / Response Codec (Big-Endian)
// ---------------------------------------------------------------------------
struct TlvParam {
    uint32_t type = 0;
    std::vector<uint8_t> value;
};

struct TlvRequest {
    uint32_t method_type = 0;
    uint32_t buffer_size = 0;
    std::vector<TlvParam> params;

    const TlvParam* find(uint32_t param_type) const {
        for (const auto& p : params) {
            if (p.type == param_type) {
                return &p;
            }
        }
        return nullptr;
    }

    std::optional<uint32_t> findBeU32(uint32_t param_type) const {
        const TlvParam* p = find(param_type);
        if (p == nullptr || p->value.size() < 4) {
            return std::nullopt;
        }
        return readBe32(p->value.data());
    }

    std::optional<std::string> findString(uint32_t param_type) const {
        const TlvParam* p = find(param_type);
        if (p == nullptr) {
            return std::nullopt;
        }
        return std::string(reinterpret_cast<const char*>(p->value.data()), p->value.size());
    }
};

inline bool parseTlvRequest(const std::vector<uint8_t>& in_buf, TlvRequest* out) {
    if (out == nullptr || in_buf.size() < kTlvHeaderSize) {
        return false;
    }
    out->method_type = readBe32(in_buf.data());
    out->buffer_size = readBe32(in_buf.data() + 4);
    const uint32_t param_num = readBe32(in_buf.data() + 8);
    if (param_num > kMaxTlvParams) {
        return false;
    }
    out->params.clear();
    out->params.reserve(param_num);

    size_t offset = kTlvHeaderSize;
    for (uint32_t i = 0; i < param_num; ++i) {
        if (in_buf.size() - offset < kTlvParamHeaderSize) {
            return false;
        }
        const uint32_t ptype = readBe32(in_buf.data() + offset);
        const uint32_t plen = readBe32(in_buf.data() + offset + 4);
        offset += kTlvParamHeaderSize;
        if (plen > in_buf.size() - offset) {
            return false;
        }
        TlvParam param;
        param.type = ptype;
        param.value.assign(in_buf.begin() + static_cast<std::ptrdiff_t>(offset),
                           in_buf.begin() + static_cast<std::ptrdiff_t>(offset + plen));
        out->params.push_back(std::move(param));
        offset += plen;
    }
    return true;
}

class TlvResponseBuilder {
public:
    TlvResponseBuilder(uint32_t method_type, int32_t status)
        : method_type_(method_type), status_(status) {}

    // Note: ColorOS RpmbResultParser rejects params with bufferLen == 0.
    // Empty values are skipped so we never emit a malformed 0-length TLV.
    void addBytes(uint32_t param_type, const uint8_t* data, size_t len) {
        if (data == nullptr || len == 0) {
            return;
        }
        TlvParam p;
        p.type = param_type;
        p.value.assign(data, data + len);
        params_.push_back(std::move(p));
    }

    void addBytes(uint32_t param_type, const std::vector<uint8_t>& data) {
        addBytes(param_type, data.data(), data.size());
    }

    void addBeU32(uint32_t param_type, uint32_t val) {
        uint8_t b[4] = {
            static_cast<uint8_t>((val >> 24) & 0xFF),
            static_cast<uint8_t>((val >> 16) & 0xFF),
            static_cast<uint8_t>((val >> 8) & 0xFF),
            static_cast<uint8_t>(val & 0xFF),
        };
        addBytes(param_type, b, 4);
    }

    void addString(uint32_t param_type, const std::string& str) {
        if (str.empty()) {
            return;
        }
        addBytes(param_type, reinterpret_cast<const uint8_t*>(str.data()), str.size());
    }

    std::vector<uint8_t> build() const {
        size_t total = kTlvHeaderSize;
        for (const auto& p : params_) {
            total += kTlvParamHeaderSize + p.value.size();
        }
        std::vector<uint8_t> out;
        out.reserve(total);
        appendBe32(out, method_type_);
        appendBe32(out, static_cast<uint32_t>(status_));
        appendBe32(out, static_cast<uint32_t>(params_.size()));
        for (const auto& p : params_) {
            appendBe32(out, p.type);
            appendBe32(out, static_cast<uint32_t>(p.value.size()));
            out.insert(out.end(), p.value.begin(), p.value.end());
        }
        return out;
    }

private:
    uint32_t method_type_;
    int32_t status_;
    std::vector<TlvParam> params_;
};

inline std::vector<uint8_t> buildNativeLeResponse(int32_t code) {
    std::vector<uint8_t> out;
    out.reserve(4);
    appendLe32(out, static_cast<uint32_t>(code));
    return out;
}

}  // namespace oplus_cryptoeng
