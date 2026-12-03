#include "CryptoengService.h"

#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <android/log.h>

#include <cstdlib>
#include <memory>
#include <string>

namespace {

constexpr const char* kLogTag = "OplusCryptoengHAL";
constexpr const char* kDefaultInstance = "vendor.oplus.hardware.cryptoeng.ICryptoeng/default";

}  // namespace

int main() {
    using aidl::vendor::oplus::hardware::cryptoeng::CryptoengService;
    using aidl::vendor::oplus::hardware::cryptoeng::ICryptoeng;

    ABinderProcess_setThreadPoolMaxThreadCount(4);
    ABinderProcess_startThreadPool();

    oplus_cryptoeng::CoreOptions opts;
    auto core = std::make_shared<oplus_cryptoeng::CryptoengCore>(std::move(opts));
    auto service = ndk::SharedRefBase::make<CryptoengService>(std::move(core));

    ndk::SpAIBinder binder = service->asBinder();
    const binder_status_t status = AServiceManager_addService(binder.get(), kDefaultInstance);
    if (status != STATUS_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag,
                            "Failed to register %s (status=%d)",
                            kDefaultInstance, static_cast<int>(status));
        return EXIT_FAILURE;
    }

    __android_log_print(ANDROID_LOG_INFO, kLogTag,
                        "Registered %s (ColorOS 17 V%d, A52s SM7325)",
                        kDefaultInstance, ICryptoeng::version);

    ABinderProcess_joinThreadPool();
    return EXIT_FAILURE;
}
