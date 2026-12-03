#include "CryptoengService.h"

#include <android/binder_ibinder.h>
#include <android/log.h>

#include <utility>

namespace aidl::vendor::oplus::hardware::cryptoeng {

namespace {
constexpr const char* kLogTag = "OplusCryptoengHAL";
}  // namespace

CryptoengService::CryptoengService(std::shared_ptr<oplus_cryptoeng::CryptoengCore> core)
    : core_(std::move(core)) {}

ndk::ScopedAStatus CryptoengService::cryptoeng_invoke_command(
        const std::vector<uint8_t>& in_in_buf,
        std::vector<uint8_t>* _aidl_return) {
    if (_aidl_return == nullptr) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_NULL_POINTER);
    }
    if (!core_) {
        *_aidl_return = oplus_cryptoeng::buildNativeLeResponse(-1);
        return ndk::ScopedAStatus::ok();
    }

    const uint32_t caller_uid = static_cast<uint32_t>(AIBinder_getCallingUid());
    *_aidl_return = core_->invokeCommand(in_in_buf, caller_uid);

    if (_aidl_return->size() == 4 && oplus_cryptoeng::readLe32(_aidl_return->data()) == 0xFFFFFFFFU) {
        __android_log_print(ANDROID_LOG_DEBUG, kLogTag,
                            "cryptoeng_invoke_command rejected/unsupported (in_len=%zu uid=%u)",
                            in_in_buf.size(), caller_uid);
    }
    return ndk::ScopedAStatus::ok();
}

}  // namespace aidl::vendor::oplus::hardware::cryptoeng
