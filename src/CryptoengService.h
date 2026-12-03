#pragma once

#include <aidl/vendor/oplus/hardware/cryptoeng/BnCryptoeng.h>

#include <memory>
#include <vector>

#include "oplus_cryptoeng/CryptoengCore.h"

namespace aidl::vendor::oplus::hardware::cryptoeng {

class CryptoengService : public BnCryptoeng {
public:
    explicit CryptoengService(std::shared_ptr<oplus_cryptoeng::CryptoengCore> core);

    ndk::ScopedAStatus cryptoeng_invoke_command(
            const std::vector<uint8_t>& in_in_buf,
            std::vector<uint8_t>* _aidl_return) override;

private:
    std::shared_ptr<oplus_cryptoeng::CryptoengCore> core_;
};

}  // namespace aidl::vendor::oplus::hardware::cryptoeng
