#include "CryptoengService.h"

#include <aidl/vendor/oplus/hardware/cryptoeng/BpCryptoeng.h>
#include <aidl/vendor/oplus/hardware/cryptoeng/ICryptoeng.h>
#include <android/binder_manager.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>

#include "oplus_cryptoeng/CryptoPrimitives.h"
#include "oplus_cryptoeng/Protocol.h"

namespace {

using aidl::vendor::oplus::hardware::cryptoeng::BpCryptoeng;
using aidl::vendor::oplus::hardware::cryptoeng::CryptoengService;
using aidl::vendor::oplus::hardware::cryptoeng::ICryptoeng;
using namespace oplus_cryptoeng;

int g_pass = 0;
int g_fail = 0;

void check(const char* name, bool ok, const std::string& detail = "") {
    if (ok) {
        ++g_pass;
        std::printf("PASS  %-36s %s\n", name, detail.c_str());
    } else {
        ++g_fail;
        std::printf("FAIL  %-36s %s\n", name, detail.c_str());
    }
}

std::vector<uint8_t> buildTlv(uint32_t method, const std::vector<TlvParam>& params) {
    std::vector<uint8_t> buf;
    appendBe32(buf, method);
    appendBe32(buf, 10000);
    appendBe32(buf, static_cast<uint32_t>(params.size()));
    for (const auto& p : params) {
        appendBe32(buf, p.type);
        appendBe32(buf, static_cast<uint32_t>(p.value.size()));
        buf.insert(buf.end(), p.value.begin(), p.value.end());
    }
    return buf;
}

TlvParam u32Param(uint32_t t, uint32_t v) {
    TlvParam p;
    p.type = t;
    appendBe32(p.value, v);
    return p;
}

TlvParam bytesParam(uint32_t t, const uint8_t* d, size_t n) {
    TlvParam p;
    p.type = t;
    p.value.assign(d, d + n);
    return p;
}

TlvParam strParam(uint32_t t, const std::string& s) {
    TlvParam p;
    p.type = t;
    p.value.assign(s.begin(), s.end());
    return p;
}

bool findParam(const std::vector<uint8_t>& raw, uint32_t want_tag,
               uint32_t* out_method, int32_t* out_status, std::vector<uint8_t>* out_val) {
    if (raw.size() < 12) return false;
    *out_method = readBe32(raw.data());
    *out_status = static_cast<int32_t>(readBe32(raw.data() + 4));
    const uint32_t cnt = readBe32(raw.data() + 8);
    size_t off = 12;
    for (uint32_t i = 0; i < cnt; ++i) {
        if (raw.size() - off < 8) return false;
        const uint32_t pt = readBe32(raw.data() + off);
        const uint32_t pl = readBe32(raw.data() + off + 4);
        off += 8;
        if (pl > raw.size() - off) return false;
        if (pt == want_tag) {
            out_val->assign(raw.begin() + static_cast<std::ptrdiff_t>(off),
                            raw.begin() + static_cast<std::ptrdiff_t>(off + pl));
            return true;
        }
        off += pl;
    }
    return false;
}

void runSuite(const std::shared_ptr<ICryptoeng>& iface, bool mutate_pms) {
    int32_t ver = -1;
    std::string hash;
    check("getInterfaceVersion==1",
          iface->getInterfaceVersion(&ver).isOk() && ver == 1,
          "ver=" + std::to_string(ver));
    check("getInterfaceHash==V1",
          iface->getInterfaceHash(&hash).isOk() &&
              hash == "765136eb397eb5b85ee1e089d8fec72c15e266b3",
          "hash=" + hash);

    std::vector<uint8_t> resp;

    // 1. Native commands on live A52s hardware
    auto invokeNative = [&](uint32_t id) {
        std::vector<uint8_t> req;
        appendLe32(req, id);
        resp.clear();
        return iface->cryptoeng_invoke_command(req, &resp).isOk();
    };
    check("native_53_cleanup",
          invokeNative(cmd::kCleanUp) && resp.size() == 4 && readLe32(resp.data()) == 0);
    check("native_54_securetype==1",
          invokeNative(cmd::kGetSecureType) && resp.size() == 4 && readLe32(resp.data()) == 1);
    check("native_59_widevine==0(A52s)",
          invokeNative(cmd::kWidevineSupport) && resp.size() == 4 && readLe32(resp.data()) == 0,
          "val=" + std::to_string(resp.size() == 4 ? readLe32(resp.data()) : 999));
    check("native_60_crypto==0",
          invokeNative(cmd::kCryptoSupport) && resp.size() == 4 && readLe32(resp.data()) == 0);

    {
        std::vector<uint8_t> req;
        appendLe32(req, cmd::kRpmbOperation);
        appendBe32(req, 1);
        resp.clear();
        check("native_92_rpmb_enabled",
              iface->cryptoeng_invoke_command(req, &resp).isOk() &&
                  resp.size() == 8 && readLe32(resp.data()) == 0 &&
                  readBe32(resp.data() + 4) == 0);
    }

    // 2. Invalid / short input -> 4-byte 0xFFFFFFFF
    resp.clear();
    check("empty_input_returns_minus1",
          iface->cryptoeng_invoke_command({}, &resp).isOk() &&
              resp.size() == 4 && readLe32(resp.data()) == 0xFFFFFFFFU);

    // 3. FindMyPhone GET_RPMB_VALUE (2014) -> UPDATE_DATA=1, ACCOUNT_NAME=0 (unbound)
    uint32_t m = 0;
    int32_t st = -1;
    std::vector<uint8_t> val;
    resp.clear();
    check("fmp_2014_update_data==1",
          iface->cryptoeng_invoke_command(
                   buildTlv(cmd::kGetRpmbValue, {strParam(tag::kUpdateData, "UPDATE_DATA")}),
                   &resp).isOk() &&
              findParam(resp, tag::kUpdateData, &m, &st, &val) &&
              m == cmd::kGetRpmbValue && st == 0 && val.size() == 4 && readBe32(val.data()) == 1);

    resp.clear();
    check("fmp_2014_account_unbound==0",
          iface->cryptoeng_invoke_command(
                   buildTlv(cmd::kGetRpmbValue, {strParam(tag::kAccountName, "PMS_ACCOUNT_NAME")}),
                   &resp).isOk() &&
              findParam(resp, tag::kAccountName, &m, &st, &val) &&
              st == 0 && val.size() == 4 && readBe32(val.data()) == 0);

    resp.clear();
    check("fmp_2018_unlock_support_has_tag36",
          iface->cryptoeng_invoke_command(
                   buildTlv(cmd::kIsSupportUnlockByLockScreenPwd, {}), &resp).isOk() &&
              findParam(resp, tag::kScreenUnlockRetryCountLeft, &m, &st, &val) &&
              st == 0 && val.size() == 4 && readBe32(val.data()) == 0);

    // 4. PMS GET_INFO (4005) — both slot 1 and FindMyPhone slot 2 (strict tags <= 210)
    resp.clear();
    check("pms_4005_get_info",
          iface->cryptoeng_invoke_command(
                   buildTlv(cmd::kPmsGetInfo, {u32Param(tag::kPmsType, 1), u32Param(tag::kPmsHideEmail, 1)}),
                   &resp).isOk() &&
              findParam(resp, tag::kPmsHandler, &m, &st, &val) &&
              m == cmd::kPmsGetInfo && st == 0 && val.size() == 8);

    resp.clear();
    check("pms_4005_slot2_findmyphone_compat",
          iface->cryptoeng_invoke_command(
                   buildTlv(cmd::kPmsGetInfo, {u32Param(tag::kPmsType, 2)}), &resp).isOk() &&
              findParam(resp, tag::kPmsHandler, &m, &st, &val) &&
              !findParam(resp, tag::kPmsPwdRetryCountLeft, &m, &st, &val) &&
              m == cmd::kPmsGetInfo && st == 0);

    // 5. Full PMS ENROLL -> VERIFY (64B challenge) -> MODIFY -> DELETE round-trip (--local only)
    if (mutate_pms) {
        const auto pwd_sha = Sha256::hash(reinterpret_cast<const uint8_t*>("135790"), 6);
        resp.clear();
        check("pms_4001_enroll",
              iface->cryptoeng_invoke_command(
                       buildTlv(cmd::kPmsEnroll, {
                           u32Param(tag::kPmsType, 1),
                           u32Param(tag::kPmsPwdType, 2),
                           bytesParam(tag::kPmsPwdInfo, pwd_sha.data(), 32),
                       }),
                       &resp).isOk() &&
                  findParam(resp, tag::kPmsHandler, &m, &st, &val) &&
                  st == 0 && val.size() == 8);

        uint8_t combined[40];
        std::memcpy(combined, pwd_sha.data(), 32);
        std::memcpy(combined + 32, val.data(), 8);
        const auto vbuf = Sha256::hash(combined, 40);

        std::vector<uint8_t> ch;
        resp.clear();
        check("pms_4002_verify_64b_challenge",
              iface->cryptoeng_invoke_command(
                       buildTlv(cmd::kPmsVerify, {
                           u32Param(tag::kPmsType, 1),
                           u32Param(tag::kPmsVerifyType, 1),
                           bytesParam(tag::kPmsVerifyBuffer, vbuf.data(), 32),
                       }),
                       &resp).isOk() &&
                  findParam(resp, tag::kPmsChallenge, &m, &st, &ch) &&
                  st == 0 && ch.size() == 64);

        const auto pwd2_sha = Sha256::hash(reinterpret_cast<const uint8_t*>("246810"), 6);
        std::vector<uint8_t> h2;
        resp.clear();
        check("pms_4003_modify_pwd",
              iface->cryptoeng_invoke_command(
                       buildTlv(cmd::kPmsModify, {
                           u32Param(tag::kPmsType, 1),
                           bytesParam(tag::kPmsChallenge, ch.data(), 64),
                           u32Param(tag::kPmsPwdType, 2),
                           u32Param(tag::kPmsInfoType, 1),
                           bytesParam(tag::kPmsInfoBuffer, pwd2_sha.data(), 32),
                       }),
                       &resp).isOk() &&
                  findParam(resp, tag::kPmsHandler, &m, &st, &h2) &&
                  st == 0 && h2.size() == 8);

        resp.clear();
        check("pms_4004_delete",
              iface->cryptoeng_invoke_command(
                       buildTlv(cmd::kPmsDelete, {
                           u32Param(tag::kPmsType, 1),
                           bytesParam(tag::kPmsChallenge, ch.data(), 64),
                       }),
                       &resp).isOk() &&
                  resp.size() == 12 && readBe32(resp.data() + 4) == 0);
    }

    // 6. Customize RPMB read (5012) returns 510-byte block
    resp.clear();
    check("customize_5012_read_510b",
          iface->cryptoeng_invoke_command(buildTlv(cmd::kRpmbReadCustomizeMsg, {}), &resp).isOk() &&
              findParam(resp, tag::kCustomizeReadData, &m, &st, &val) &&
              st == 0 && val.size() == 510);

    // 7. Old-password validity (13003) returns clean validity=1 when empty
    resp.clear();
    check("oldpwd_13003_validity_clean",
          iface->cryptoeng_invoke_command(
                   buildTlv(cmd::kTaPasswordRetrieveValidity, {u32Param(tag::kPwdUserId, 0)}),
                   &resp).isOk() &&
              findParam(resp, tag::kResultValidity, &m, &st, &val) &&
              st == 0 && val.size() == 4);
}

}  // namespace

int main(int argc, char** argv) {
    const bool live_sm = (argc > 1 && std::string(argv[1]) == "--live");
    if (live_sm) {
        ndk::SpAIBinder binder(AServiceManager_checkService(
                "vendor.oplus.hardware.cryptoeng.ICryptoeng/default"));
        if (binder.get() == nullptr) {
            std::fprintf(stderr, "FAIL: service not registered in ServiceManager\n");
            return EXIT_FAILURE;
        }
        auto iface = ICryptoeng::fromBinder(binder);
        runSuite(iface, /*mutate_pms=*/false);
    } else {
        const std::string tmp_state = "/data/local/tmp/cryptoeng_probe_state.bin";
        unlink(tmp_state.c_str());

        CoreOptions opts;
        opts.state_path = tmp_state;
        opts.legacy_pms_path = "";
        auto core = std::make_shared<CryptoengCore>(std::move(opts));
        auto svc = ndk::SharedRefBase::make<CryptoengService>(std::move(core));
        ndk::SpAIBinder binder = svc->asBinder();
        check("asBinder_nonnull", binder.get() != nullptr);
        std::shared_ptr<ICryptoeng> proxy = ndk::SharedRefBase::make<BpCryptoeng>(binder);
        check("BpCryptoeng_wire_proxy_nonnull", proxy != nullptr);
        if (proxy != nullptr) {
            runSuite(proxy, /*mutate_pms=*/true);
        }
        unlink(tmp_state.c_str());
    }

    std::printf("\nv1_local_probe summary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
