#include "oplus_cryptoeng/CryptoPrimitives.h"
#include "oplus_cryptoeng/CryptoengCore.h"
#include "oplus_cryptoeng/Protocol.h"
#include "oplus_cryptoeng/StateStore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

using namespace oplus_cryptoeng;

int g_pass = 0;
int g_fail = 0;

void check(const char* name, bool ok, const std::string& detail = "") {
    if (ok) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "FAIL  %s %s\n", name, detail.c_str());
    }
}

std::string toHex(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

std::vector<uint8_t> buildTlvReq(uint32_t method,
                                 const std::vector<TlvParam>& params) {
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

TlvParam u32Param(uint32_t type, uint32_t v) {
    TlvParam p;
    p.type = type;
    appendBe32(p.value, v);
    return p;
}

TlvParam bytesParam(uint32_t type, const uint8_t* d, size_t n) {
    TlvParam p;
    p.type = type;
    p.value.assign(d, d + n);
    return p;
}

TlvParam strParam(uint32_t type, const std::string& s) {
    TlvParam p;
    p.type = type;
    p.value.assign(s.begin(), s.end());
    return p;
}

struct ParsedResp {
    bool valid = false;
    uint32_t method = 0;
    int32_t status = -1;
    std::vector<TlvParam> params;

    const TlvParam* find(uint32_t t) const {
        for (const auto& p : params) {
            if (p.type == t) return &p;
        }
        return nullptr;
    }

    uint32_t getU32(uint32_t t, uint32_t fallback = 0xDEADBEEF) const {
        const TlvParam* p = find(t);
        if (!p || p->value.size() != 4) return fallback;
        return readBe32(p->value.data());
    }
};

ParsedResp parseResp(const std::vector<uint8_t>& raw) {
    ParsedResp r;
    if (raw.size() < 12) return r;
    r.method = readBe32(raw.data());
    r.status = static_cast<int32_t>(readBe32(raw.data() + 4));
    const uint32_t count = readBe32(raw.data() + 8);
    size_t off = 12;
    for (uint32_t i = 0; i < count; ++i) {
        if (raw.size() - off < 8) return r;
        const uint32_t pt = readBe32(raw.data() + off);
        const uint32_t pl = readBe32(raw.data() + off + 4);
        off += 8;
        if (pl == 0 || pl > raw.size() - off) return r;  // Enforce RpmbResultParser non-zero len rule
        TlvParam p;
        p.type = pt;
        p.value.assign(raw.begin() + static_cast<std::ptrdiff_t>(off),
                       raw.begin() + static_cast<std::ptrdiff_t>(off + pl));
        r.params.push_back(std::move(p));
        off += pl;
    }
    r.valid = (off == raw.size());
    return r;
}

std::array<uint8_t, 32> sha256Str(const std::string& s) {
    return Sha256::hash(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

std::vector<uint8_t> makeSecInfoBlock(uint32_t type, const uint8_t* data, size_t len) {
    std::vector<uint8_t> b;
    appendBe32(b, type);
    appendBe32(b, static_cast<uint32_t>(len));
    b.resize(40, 0);
    std::memcpy(b.data() + 8, data, len > 32 ? 32 : len);
    return b;
}

std::string makeTempDir() {
    char tmpl[] = "/tmp/oplus_cryptoeng_test_XXXXXX";
    char* d = mkdtemp(tmpl);
    return d ? std::string(d) : "/tmp";
}

void testSha256AndCrypto() {
    // NIST FIPS 180-4 test vectors
    auto h_empty = Sha256::hash(nullptr, 0);
    check("sha256_empty",
          toHex(h_empty.data(), 32) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    auto h_abc = sha256Str("abc");
    check("sha256_abc",
          toHex(h_abc.data(), 32) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    auto h_448 = sha256Str("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
    check("sha256_448bit",
          toHex(h_448.data(), 32) ==
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    // 1,000,000 'a's
    Sha256 big;
    std::vector<uint8_t> chunk(1000, 'a');
    for (int i = 0; i < 1000; ++i) {
        big.update(chunk.data(), chunk.size());
    }
    auto h_million = big.finalize();
    check("sha256_1M_a",
          toHex(h_million.data(), 32) ==
              "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

    // Constant-time compare & CSPRNG
    uint8_t r1[32]{}, r2[32]{};
    check("csprng_r1", fillSecureRandom(r1, sizeof(r1)));
    check("csprng_r2", fillSecureRandom(r2, sizeof(r2)));
    check("csprng_distinct", !secureEquals(r1, r2, sizeof(r1)));
    check("secureEquals_same", secureEquals(r1, r1, sizeof(r1)));
    r2[0] = static_cast<uint8_t>(r1[0] ^ 1);
    check("secureEquals_diff", !secureEquals(r1, r2, sizeof(r1)));

    // Email masking
    check("maskEmail_normal", CryptoengCore::maskEmail("alice@example.com") == "a***e@example.com");
    check("maskEmail_short2", CryptoengCore::maskEmail("ab@x.io") == "a***@x.io");
    check("maskEmail_short1", CryptoengCore::maskEmail("a@x.io") == "a***@x.io");
    check("maskEmail_invalid", CryptoengCore::maskEmail("noatsign") == "***");
}

void testPmsLifecycleAndLockout(const std::string& tmpdir) {
    int64_t fake_now = 1700000000;
    CoreOptions opts;
    opts.state_path = tmpdir + "/cryptoeng_state.bin";
    opts.legacy_pms_path = tmpdir + "/nonexistent_pms.dat";
    opts.clock_sec_fn = [&]() { return fake_now; };

    CryptoengCore core(opts);

    // 1. Initial GET_INFO: unset (pwd_type=0), retry=5, lock=0, NO email tag
    auto info0 = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsGetInfo, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        u32Param(tag::kPmsHideEmail, 1),
    })));
    check("pms_init_valid", info0.valid && info0.status == 0);
    check("pms_init_unset", info0.getU32(tag::kPmsPwdType) == 0);
    check("pms_init_retry5", info0.getU32(tag::kPmsPwdRetryCountLeft) == 5);
    check("pms_init_lock0", info0.getU32(tag::kPmsPwdLockTimeLeft) == 0);
    check("pms_init_secq_retry5", info0.getU32(tag::kPmsSecQRetryCountLeft) == 5);
    check("pms_init_no_email_tag", info0.find(tag::kPmsHideEmail) == nullptr);
    check("pms_init_handler_8b",
          info0.find(tag::kPmsHandler) != nullptr && info0.find(tag::kPmsHandler)->value.size() == 8);

    // 1b. VERIFY on unenrolled slot MUST fail WITHOUT burning retries or triggering lockout!
    const auto dummy_sha = sha256Str("anything");
    for (int i = 0; i < 6; ++i) {
        auto vu = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsVerify, {
            u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
            u32Param(tag::kPmsVerifyType, pms_verify::kPassword),
            bytesParam(tag::kPmsVerifyBuffer, dummy_sha.data(), 32),
        })));
        check("pms_unenrolled_verify_err", vu.valid && vu.status == -1);
    }
    auto info_after_un = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsGetInfo, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
    })));
    check("pms_unenrolled_retries_preserved",
          info_after_un.getU32(tag::kPmsPwdRetryCountLeft) == 5 &&
              info_after_un.getU32(tag::kPmsPwdLockTimeLeft) == 0);

    // 2. ENROLL with password + security question + long email (>32 chars split into tag 4 + tag 10)
    const auto pwd_sha = sha256Str("123456");
    const auto ans_sha = sha256Str("fluffy_cat");
    const std::string long_email = "very.long.privacy.recovery.address@example.com";  // 46 chars
    std::vector<uint8_t> sec_info;
    auto b_ans = makeSecInfoBlock(pms_verify::kSecureQuestion, ans_sha.data(), 32);
    auto b_em1 = makeSecInfoBlock(pms_verify::kEmail,
                                  reinterpret_cast<const uint8_t*>(long_email.data()), 32);
    auto b_em2 = makeSecInfoBlock(pms_verify::kEmailExt1,
                                  reinterpret_cast<const uint8_t*>(long_email.data() + 32),
                                  long_email.size() - 32);
    sec_info.insert(sec_info.end(), b_ans.begin(), b_ans.end());
    sec_info.insert(sec_info.end(), b_em1.begin(), b_em1.end());
    sec_info.insert(sec_info.end(), b_em2.begin(), b_em2.end());

    auto enroll = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsEnroll, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        u32Param(tag::kPmsPwdType, 2),
        bytesParam(tag::kPmsPwdInfo, pwd_sha.data(), 32),
        bytesParam(tag::kPmsSecureInfoBuffer, sec_info.data(), sec_info.size()),
    })));
    check("pms_enroll_ok", enroll.valid && enroll.status == 0 && enroll.method == cmd::kPmsEnroll);
    const TlvParam* h_param = enroll.find(tag::kPmsHandler);
    check("pms_enroll_handler_8b", h_param != nullptr && h_param->value.size() == 8);
    std::vector<uint8_t> handler = h_param ? h_param->value : std::vector<uint8_t>(8, 0);

    // 3. GET_INFO shows pwd_type=2, masked email, and plain email when hide_email=0
    auto info_masked = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsGetInfo, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        u32Param(tag::kPmsHideEmail, 1),
    })));
    check("pms_info_pwd_type2", info_masked.getU32(tag::kPmsPwdType) == 2);
    const TlvParam* em_masked = info_masked.find(tag::kPmsHideEmail);
    check("pms_info_email_masked",
          em_masked != nullptr &&
              std::string(em_masked->value.begin(), em_masked->value.end()) == "v***s@example.com");

    auto info_plain = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsGetInfo, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        u32Param(tag::kPmsHideEmail, 0),
    })));
    const TlvParam* em_plain = info_plain.find(tag::kPmsHideEmail);
    check("pms_info_email_plain",
          em_plain != nullptr &&
              std::string(em_plain->value.begin(), em_plain->value.end()) == long_email);

    // 4. VERIFY with exact PrivacyPasswordController formula: SHA256(SHA256(pwd) || handler)
    std::vector<uint8_t> combined(40);
    std::memcpy(combined.data(), pwd_sha.data(), 32);
    std::memcpy(combined.data() + 32, handler.data(), 8);
    const auto verify_digest = Sha256::hash(combined.data(), combined.size());

    auto v_ok = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsVerify, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        u32Param(tag::kPmsVerifyType, pms_verify::kPassword),
        bytesParam(tag::kPmsVerifyBuffer, verify_digest.data(), 32),
    })));
    check("pms_verify_ok", v_ok.valid && v_ok.status == 0);
    const TlvParam* ch_param = v_ok.find(tag::kPmsChallenge);
    check("pms_verify_challenge_64b", ch_param != nullptr && ch_param->value.size() == 64);
    std::vector<uint8_t> challenge = ch_param ? ch_param->value : std::vector<uint8_t>(64, 0);

    // 5. Wrong password 5 times -> triggers 60s lockout, rejects even correct password while locked!
    const auto bad_digest = sha256Str("wrong");
    for (int i = 1; i <= 5; ++i) {
        auto vf = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsVerify, {
            u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
            u32Param(tag::kPmsVerifyType, pms_verify::kPassword),
            bytesParam(tag::kPmsVerifyBuffer, bad_digest.data(), 32),
        })));
        check("pms_wrong_fails", vf.valid && vf.status == -1);
        check("pms_wrong_retry_dec", vf.getU32(tag::kPmsPwdRetryCountLeft) == static_cast<uint32_t>(5 - i));
        if (i == 5) {
            check("pms_lockout_60s", vf.getU32(tag::kPmsPwdLockTimeLeft) == 60);
        }
    }

    // Even valid password fails while locked out
    fake_now += 20;
    auto v_locked = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsVerify, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        u32Param(tag::kPmsVerifyType, pms_verify::kPassword),
        bytesParam(tag::kPmsVerifyBuffer, verify_digest.data(), 32),
    })));
    check("pms_locked_rejects_good_pwd",
          v_locked.valid && v_locked.status == -1 && v_locked.getU32(tag::kPmsPwdLockTimeLeft) == 40);

    // Backward RTC jump clamp guard (clock jumps back 1 day -> lockout clamped to 60s, never 86400s!)
    fake_now -= 86400;
    auto info_jump = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsGetInfo, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
    })));
    check("pms_backward_clock_clamped", info_jump.getU32(tag::kPmsPwdLockTimeLeft) <= 60);

    // Security question works independently while password is locked!
    auto v_ans = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsVerify, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        u32Param(tag::kPmsVerifyType, pms_verify::kSecureQuestion),
        bytesParam(tag::kPmsVerifyBuffer, ans_sha.data(), 32),
    })));
    check("pms_secq_verify_ok",
          v_ans.valid && v_ans.status == 0 &&
              v_ans.find(tag::kPmsChallenge) != nullptr &&
              v_ans.find(tag::kPmsChallenge)->value.size() == 64);
    challenge = v_ans.find(tag::kPmsChallenge)->value;

    // Advance past lockout -> retry count automatically restored to 5!
    fake_now += 61;
    auto info_unlk = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsGetInfo, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
    })));
    check("pms_lockout_expired_restores_5",
          info_unlk.getU32(tag::kPmsPwdRetryCountLeft) == 5 &&
              info_unlk.getU32(tag::kPmsPwdLockTimeLeft) == 0);

    // 6. MODIFY with bad challenge MUST fail
    std::vector<uint8_t> bad_ch = challenge;
    bad_ch[0] ^= 0xFF;
    const auto new_pwd_sha = sha256Str("654321");
    auto mod_bad = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsModify, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        bytesParam(tag::kPmsChallenge, bad_ch.data(), 64),
        u32Param(tag::kPmsPwdType, 2),
        u32Param(tag::kPmsInfoType, pms_verify::kPassword),
        bytesParam(tag::kPmsInfoBuffer, new_pwd_sha.data(), 32),
    })));
    check("pms_modify_bad_challenge_fails", mod_bad.valid && mod_bad.status == -1);

    // 7. MODIFY password, security answer, and email with valid 64-byte challenge
    auto mod_pwd = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsModify, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        bytesParam(tag::kPmsChallenge, challenge.data(), 64),
        u32Param(tag::kPmsPwdType, 1),
        u32Param(tag::kPmsInfoType, pms_verify::kPassword),
        bytesParam(tag::kPmsInfoBuffer, new_pwd_sha.data(), 32),
    })));
    check("pms_modify_pwd_ok",
          mod_pwd.valid && mod_pwd.status == 0 &&
              mod_pwd.find(tag::kPmsHandler) != nullptr &&
              mod_pwd.find(tag::kPmsHandler)->value.size() == 8);
    const std::vector<uint8_t> new_handler = mod_pwd.find(tag::kPmsHandler)->value;

    const auto new_ans_sha = sha256Str("new_pet_dog");
    auto mod_ans = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsModify, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        bytesParam(tag::kPmsChallenge, challenge.data(), 64),
        u32Param(tag::kPmsPwdType, 1),
        u32Param(tag::kPmsInfoType, pms_verify::kSecureQuestion),
        bytesParam(tag::kPmsInfoBuffer, new_ans_sha.data(), 32),
    })));
    check("pms_modify_ans_ok", mod_ans.valid && mod_ans.status == 0);

    auto mod_email = parseResp(core.invokeCommand(buildTlvReq(cmd::kPmsModify, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        bytesParam(tag::kPmsChallenge, challenge.data(), 64),
        u32Param(tag::kPmsPwdType, 1),
        u32Param(tag::kPmsInfoType, pms_verify::kEmail),
        strParam(tag::kPmsInfoBuffer, "bob@test.org"),
    })));
    check("pms_modify_email_ok", mod_email.valid && mod_email.status == 0);

    // 8. Persistence across daemon restart!
    {
        CryptoengCore reloaded(opts);
        auto rinfo = parseResp(reloaded.invokeCommand(buildTlvReq(cmd::kPmsGetInfo, {
            u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
            u32Param(tag::kPmsHideEmail, 0),
        })));
        check("persist_pwd_type1", rinfo.getU32(tag::kPmsPwdType) == 1);
        check("persist_handler_match",
              rinfo.find(tag::kPmsHandler) != nullptr &&
                  rinfo.find(tag::kPmsHandler)->value == new_handler);
        check("persist_email_match",
              rinfo.find(tag::kPmsHideEmail) != nullptr &&
                  std::string(rinfo.find(tag::kPmsHideEmail)->value.begin(),
                              rinfo.find(tag::kPmsHideEmail)->value.end()) == "bob@test.org");

        // Verify new password on reloaded instance
        std::vector<uint8_t> c2(40);
        std::memcpy(c2.data(), new_pwd_sha.data(), 32);
        std::memcpy(c2.data() + 32, new_handler.data(), 8);
        const auto d2 = Sha256::hash(c2.data(), c2.size());
        auto vr = parseResp(reloaded.invokeCommand(buildTlvReq(cmd::kPmsVerify, {
            u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
            u32Param(tag::kPmsVerifyType, pms_verify::kPassword),
            bytesParam(tag::kPmsVerifyBuffer, d2.data(), 32),
        })));
        check("persist_verify_new_pwd_ok", vr.valid && vr.status == 0);

        // Slot 2 (ScreenLock) must remain independent of Slot 1 (PrivacyPassword)
        // AND when queried with ONLY tag 201=2 (FindMyPhone isScreenLockGetInfoSuccess),
        // MUST emit only tags <= 210 (210 & 209) so FindMyPhone's p090g4/a enum parser succeeds!
        auto s2_info = parseResp(reloaded.invokeCommand(buildTlvReq(cmd::kPmsGetInfo, {
            u32Param(tag::kPmsType, pms_system::kScreenLock),
        })));
        check("slot2_independent_unset", s2_info.getU32(tag::kPmsPwdType) == 0);
        check("slot2_findmyphone_strict_tags",
              s2_info.valid && s2_info.params.size() == 2 &&
                  s2_info.find(tag::kPmsPwdType) != nullptr &&
                  s2_info.find(tag::kPmsHandler) != nullptr &&
                  s2_info.find(tag::kPmsPwdRetryCountLeft) == nullptr);

        // ScreenLock token check (systemType=2, verifyType=8) issues 64-byte challenge
        std::vector<uint8_t> fake_hat(69, 0x42);
        auto tok = parseResp(reloaded.invokeCommand(buildTlvReq(cmd::kPmsVerify, {
            u32Param(tag::kPmsType, pms_system::kScreenLock),
            u32Param(tag::kPmsVerifyType, pms_verify::kGatekeeperToken),
            bytesParam(tag::kPmsVerifyBuffer, fake_hat.data(), fake_hat.size()),
        })));
        check("slot2_token_verify_ok",
              tok.valid && tok.status == 0 &&
                  tok.find(tag::kPmsChallenge) != nullptr &&
                  tok.find(tag::kPmsChallenge)->value.size() == 64);

        // DELETE slot 1 with challenge from vr
        const auto del_ch = vr.find(tag::kPmsChallenge)->value;
        auto del_ok = parseResp(reloaded.invokeCommand(buildTlvReq(cmd::kPmsDelete, {
            u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
            bytesParam(tag::kPmsChallenge, del_ch.data(), 64),
        })));
        check("pms_delete_ok", del_ok.valid && del_ok.status == 0);

        auto after_del = parseResp(reloaded.invokeCommand(buildTlvReq(cmd::kPmsGetInfo, {
            u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        })));
        check("pms_after_delete_unset",
              after_del.getU32(tag::kPmsPwdType) == 0 &&
                  after_del.find(tag::kPmsHideEmail) == nullptr);
    }
}

void testFindMyPhoneCustomizeOldPwdAndNative(const std::string& tmpdir) {
    int64_t fake_now = 1700000000;
    const std::string fake_oem = tmpdir + "/liboemcrypto.so";
    {
        int fd = open(fake_oem.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) close(fd);
    }

    CoreOptions opts;
    opts.state_path = tmpdir + "/state2.bin";
    opts.oemcrypto_lib_path = fake_oem;
    opts.clock_sec_fn = [&]() { return fake_now; };

    CryptoengCore core(opts);

    // FindMyPhone: UPDATE_DATA(28) == 1, LOCK_DEAD_STATE(26) == 1, ACCOUNT_NAME(11) == 0 (unbound)
    auto r_upd = parseResp(core.invokeCommand(buildTlvReq(cmd::kGetRpmbValue, {
        strParam(tag::kUpdateData, "UPDATE_DATA"),
    })));
    check("fmp_update_data_1", r_upd.valid && r_upd.status == 0 && r_upd.getU32(tag::kUpdateData) == 1);

    auto r_acc = parseResp(core.invokeCommand(buildTlvReq(cmd::kGetRpmbValue, {
        strParam(tag::kAccountName, "PMS_ACCOUNT_NAME"),
    })));
    check("fmp_account_unbound_0",
          r_acc.valid && r_acc.status == 0 && r_acc.getU32(tag::kAccountName) == 0);

    // MOVE_DATA_TO_RPMB (2013) MUST return paramsNum > 0 for FindMyPhone RpmbResultParser
    // AND passing FindMyPhone's 100-'0' unbound account MUST keep 2014 ACCOUNT_NAME==0
    // (so Settings isFindPhoneBoundAccount() stays false!) and omit tag 11 from 2016!
    auto r_move = parseResp(core.invokeCommand(buildTlvReq(cmd::kMoveDataToRpmb, {
        u32Param(tag::kLockDeadState, 1),
        strParam(tag::kAccountName, std::string(100, '0')),
        strParam(tag::kDeviceId, "350000000000001"),
        strParam(tag::kIsFindPhoneOpen, "1"),
    })));
    check("fmp_move_has_params",
          r_move.valid && r_move.status == 0 && !r_move.params.empty());

    auto r_acc_after_move = parseResp(core.invokeCommand(buildTlvReq(cmd::kGetRpmbValue, {
        strParam(tag::kAccountName, "PMS_ACCOUNT_NAME"),
    })));
    check("fmp_account_still_unbound_0_after_move",
          r_acc_after_move.valid && r_acc_after_move.status == 0 &&
              r_acc_after_move.getU32(tag::kAccountName) == 0);

    auto r_all = parseResp(core.invokeCommand(buildTlvReq(cmd::kGetAllRpmbInfo, {})));
    check("fmp_get_all_omits_unbound_account",
          r_all.valid && r_all.status == 0 && r_all.params.size() == 5 &&
              r_all.find(tag::kAccountName) == nullptr &&
              r_all.find(tag::kDeviceId) != nullptr);

    // IS_SUPPORT_UNLOCK_BY_LOCK_SCREEN_PWD (2018) MUST return BOTH tag 32 AND tag 36
    auto r_sup = parseResp(core.invokeCommand(
            buildTlvReq(cmd::kIsSupportUnlockByLockScreenPwd, {})));
    check("fmp_2018_has_state_and_retry_tags",
          r_sup.valid && r_sup.status == 0 &&
              r_sup.getU32(tag::kScreenUnlockSupportState) == 0 &&
              r_sup.getU32(tag::kScreenUnlockRetryCountLeft) == 0);

    // SET/GET_LOCK_SCREEN_PWD_TYPE (2019/2020): 2019 MUST emit tag 33 (in BOTH Settings & FindMyPhone enums)
    auto r_set = parseResp(core.invokeCommand(buildTlvReq(cmd::kSetLockScreenPwdType, {
        u32Param(tag::kLockScreenPwdType, 2),
    })));
    check("fmp_set_lock_type_ok_tag33",
          r_set.valid && r_set.status == 0 &&
              r_set.getU32(tag::kLockScreenPwdType) == 2 &&
              r_set.find(tag::kResultCode) == nullptr);
    auto r_get = parseResp(core.invokeCommand(buildTlvReq(cmd::kGetLockScreenPwdType, {})));
    check("fmp_get_lock_type_2", r_get.valid && r_get.getU32(tag::kLockScreenPwdType) == 2);

    // Customize 510-byte block (5011 / 5012) + UID defense-in-depth
    std::vector<uint8_t> block(kCustomizeBlockSize, 0);
    block[0] = 'E';
    block[1] = 'N';
    block[2] = 'C';
    block[3] = 'U';
    block[509] = 0xAB;
    auto c_w_denied = parseResp(core.invokeCommand(buildTlvReq(cmd::kRpmbWriteCustomizeMsg, {
        bytesParam(tag::kCustomizeWriteData, block.data(), block.size()),
    }), /*caller_uid=*/10236));
    check("customize_write_non_system_denied", c_w_denied.valid && c_w_denied.status == -1);
    auto c_r_denied = parseResp(core.invokeCommand(
            buildTlvReq(cmd::kRpmbReadCustomizeMsg, {}), /*caller_uid=*/10236));
    check("customize_read_non_system_denied", c_r_denied.valid && c_r_denied.status == -1);
    auto reset_denied = parseResp(core.invokeCommand(
            buildTlvReq(cmd::kPmsResetAllData, {}), /*caller_uid=*/10236));
    check("pms_reset_all_non_system_denied", reset_denied.valid && reset_denied.status == -1);

    auto c_w = parseResp(core.invokeCommand(buildTlvReq(cmd::kRpmbWriteCustomizeMsg, {
        bytesParam(tag::kCustomizeWriteData, block.data(), block.size()),
    }), /*caller_uid=*/1000));
    check("customize_write_ok", c_w.valid && c_w.status == 0);
    auto c_r = parseResp(core.invokeCommand(
            buildTlvReq(cmd::kRpmbReadCustomizeMsg, {}), /*caller_uid=*/1000));
    check("customize_read_roundtrip",
          c_r.valid && c_r.status == 0 &&
              c_r.find(tag::kCustomizeReadData) != nullptr &&
              c_r.find(tag::kCustomizeReadData)->value == block);

    // Old-Password Retrieve (13001-13005)
    auto v_none = parseResp(core.invokeCommand(buildTlvReq(cmd::kTaPasswordRetrieveValidity, {
        u32Param(tag::kPwdUserId, 0),
    })));
    check("oldpwd_none_invalid", v_none.valid && v_none.getU32(tag::kResultValidity) == 1);

    auto st_ok = parseResp(core.invokeCommand(buildTlvReq(cmd::kTaStoreOldPassword, {
        u32Param(tag::kPwdUserId, 0),
        u32Param(tag::kOldPwdType, 2),
        u32Param(tag::kOldPwdLength, 6),
        strParam(tag::kOldPwdBuffer, "111111"),
        u32Param(tag::kCurPwdType, 2),
        u32Param(tag::kCurPwdLength, 6),
        strParam(tag::kCurPwdBuffer, "222222"),
    })));
    check("oldpwd_store_ok", st_ok.valid && st_ok.getU32(tag::kResultValidity) == 0);

    auto v_ok = parseResp(core.invokeCommand(buildTlvReq(cmd::kTaPasswordRetrieveValidity, {
        u32Param(tag::kPwdUserId, 0),
    })));
    check("oldpwd_valid_ok",
          v_ok.valid && v_ok.getU32(tag::kResultValidity) == 0 &&
              v_ok.getU32(tag::kOldPwdTryRemainingCount) == 5 &&
              v_ok.getU32(tag::kOldPasswordType) == 2);

    // Wrong old password in 13002 MUST return validity=0 without current_pwd_buf (so Settings
    // returns createNone() and invokes 13005 to decrement once — never wiping on first typo!)
    auto ret_wrong = parseResp(core.invokeCommand(buildTlvReq(cmd::kTaRetrievePasswordByOldPwd, {
        u32Param(tag::kPwdUserId, 0),
        strParam(tag::kOldPwdBuffer, "999999"),
    })));
    check("oldpwd_retrieve_wrong_keeps_valid_no_pwd",
          ret_wrong.valid && ret_wrong.getU32(tag::kResultValidity) == 0 &&
              ret_wrong.find(tag::kCurrentPasswordBuffer) == nullptr);

    auto notify_fail = parseResp(core.invokeCommand(buildTlvReq(cmd::kTaPasswordVerifyResult, {
        u32Param(tag::kPwdUserId, 0),
        u32Param(tag::kVerifyOldPwdResult, 1),
    })));
    check("oldpwd_notify_fail_decrements_to_4",
          notify_fail.valid && notify_fail.getU32(tag::kOldPwdTryRemainingCount) == 4);

    // Correct old password still retrieves current password after 1 failed attempt
    auto ret_ok = parseResp(core.invokeCommand(buildTlvReq(cmd::kTaRetrievePasswordByOldPwd, {
        u32Param(tag::kPwdUserId, 0),
        strParam(tag::kOldPwdBuffer, "111111"),
    })));
    check("oldpwd_retrieve_match",
          ret_ok.valid && ret_ok.getU32(tag::kResultValidity) == 0 &&
              ret_ok.getU32(tag::kCurrentPasswordType) == 2 &&
              ret_ok.find(tag::kCurrentPasswordBuffer) != nullptr &&
              std::string(ret_ok.find(tag::kCurrentPasswordBuffer)->value.begin(),
                          ret_ok.find(tag::kCurrentPasswordBuffer)->value.end()) == "222222");

    // Expired (>72h) returns validity=1
    fake_now += kOldPwdValiditySec + 10;
    auto ret_exp = parseResp(core.invokeCommand(buildTlvReq(cmd::kTaRetrievePasswordByOldPwd, {
        u32Param(tag::kPwdUserId, 0),
        strParam(tag::kOldPwdBuffer, "111111"),
    })));
    check("oldpwd_expired_invalid", ret_exp.valid && ret_exp.getU32(tag::kResultValidity) == 1);

    auto del_old = parseResp(core.invokeCommand(buildTlvReq(cmd::kTaDeleteOldPassword, {
        u32Param(tag::kPwdUserId, 0),
    })));
    check("oldpwd_delete_ok", del_old.valid && del_old.getU32(tag::kResultValidity) == 0);

    // Native LE commands (53, 54, 59, 60, 92)
    auto nat = [&](uint32_t id) {
        std::vector<uint8_t> req;
        appendLe32(req, id);
        return core.invokeCommand(req);
    };
    auto r53 = nat(cmd::kCleanUp);
    check("native_53_cleanup_0", r53.size() == 4 && readLe32(r53.data()) == 0);
    auto r54 = nat(cmd::kGetSecureType);
    check("native_54_securetype_1", r54.size() == 4 && readLe32(r54.data()) == 1);
    auto r59 = nat(cmd::kWidevineSupport);
    check("native_59_widevine_present_0", r59.size() == 4 && readLe32(r59.data()) == 0);
    unlink(fake_oem.c_str());
    auto r59_missing = nat(cmd::kWidevineSupport);
    check("native_59_widevine_missing_1", r59_missing.size() == 4 && readLe32(r59_missing.data()) == 1);
    auto r60 = nat(cmd::kCryptoSupport);
    check("native_60_crypto_0", r60.size() == 4 && readLe32(r60.data()) == 0);

    std::vector<uint8_t> req92;
    appendLe32(req92, cmd::kRpmbOperation);
    appendBe32(req92, 1);
    auto r92 = core.invokeCommand(req92);
    check("native_92_rpmb_op",
          r92.size() == 8 && readLe32(r92.data()) == 0 && readBe32(r92.data() + 4) == 0);

    // Malformed / oversized / unknown inputs never crash and return clean errors
    check("empty_in_err", readLe32(core.invokeCommand({}).data()) == 0xFFFFFFFFU);
    check("short_in_err", readLe32(core.invokeCommand({1, 2, 3}).data()) == 0xFFFFFFFFU);
    std::vector<uint8_t> huge(kMaxCommandBufferSize + 1, 0);
    check("oversize_in_err", readLe32(core.invokeCommand(huge).data()) == 0xFFFFFFFFU);

    // Truncated TLV param length
    std::vector<uint8_t> trunc_tlv;
    appendBe32(trunc_tlv, cmd::kPmsGetInfo);
    appendBe32(trunc_tlv, 10000);
    appendBe32(trunc_tlv, 1);
    appendBe32(trunc_tlv, tag::kPmsType);
    appendBe32(trunc_tlv, 999);  // claims 999 bytes, 0 remaining
    auto r_trunc = parseResp(core.invokeCommand(trunc_tlv));
    check("truncated_tlv_err", r_trunc.valid && r_trunc.status == -1);

    // Unknown TLV command returns error (-1), NOT success (prevents NPE in callers)
    auto r_unk = parseResp(core.invokeCommand(buildTlvReq(9999, {})));
    check("unknown_tlv_returns_err", r_unk.valid && r_unk.method == 9999 && r_unk.status == -1);
}

void testCorruptionAndLegacyMigration(const std::string& tmpdir) {
    // 1. Legacy pms.dat migration
    const std::string legacy_path = tmpdir + "/legacy_pms.dat";
    const std::string new_path = tmpdir + "/migrated_state.bin";
    const auto raw_pwd = sha256Str("legacy_secret");
    const uint8_t handler[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t combined[40];
    std::memcpy(combined, raw_pwd.data(), 32);
    std::memcpy(combined + 32, handler, 8);
    const auto expected_hash = Sha256::hash(combined, sizeof(combined));

    {
        int fd = open(legacy_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        check("legacy_file_create", fd >= 0);
        uint8_t legacy_buf[12 + 32];
        legacy_buf[0] = 2;   // pwdType
        legacy_buf[1] = 4;   // retryCountLeft
        legacy_buf[2] = 0;   // lockTimeLeft
        std::memcpy(legacy_buf + 3, handler, 8);
        legacy_buf[11] = 32;  // hashLen
        std::memcpy(legacy_buf + 12, expected_hash.data(), 32);
        const ssize_t nw = write(fd, legacy_buf, sizeof(legacy_buf));
        check("legacy_file_write", nw == static_cast<ssize_t>(sizeof(legacy_buf)));
        close(fd);
    }

    CoreOptions opts;
    opts.state_path = new_path;
    opts.legacy_pms_path = legacy_path;
    CryptoengCore migrated(opts);
    check("legacy_migration_persisted_immediately", access(new_path.c_str(), F_OK) == 0);
    auto v_leg = parseResp(migrated.invokeCommand(buildTlvReq(cmd::kPmsVerify, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
        u32Param(tag::kPmsVerifyType, pms_verify::kPassword),
        bytesParam(tag::kPmsVerifyBuffer, expected_hash.data(), 32),
    })));
    check("legacy_migration_verify_ok", v_leg.valid && v_leg.status == 0);

    // 2. Corrupt state file -> SHA-256 verification rejects tampered bytes and initializes clean defaults
    {
        int fd = open(new_path.c_str(), O_RDWR);
        check("corrupt_open_ok", fd >= 0);
        uint8_t garbage[8] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
        (void)lseek(fd, 50, SEEK_SET);
        (void)write(fd, garbage, sizeof(garbage));
        close(fd);
    }
    CoreOptions opts_corrupt;
    opts_corrupt.state_path = new_path;
    opts_corrupt.legacy_pms_path = "";
    CryptoengCore recovered(opts_corrupt);
    auto r_rec = parseResp(recovered.invokeCommand(buildTlvReq(cmd::kPmsGetInfo, {
        u32Param(tag::kPmsType, pms_system::kPrivacyPassword),
    })));
    check("corrupt_state_safe_reset",
          r_rec.valid && r_rec.status == 0 && r_rec.getU32(tag::kPmsPwdType) == 0);
}

}  // namespace

int main() {
    const std::string tmpdir = makeTempDir();
    testSha256AndCrypto();
    testPmsLifecycleAndLockout(tmpdir);
    testFindMyPhoneCustomizeOldPwdAndNative(tmpdir);
    testCorruptionAndLegacyMigration(tmpdir);

    std::printf("core_test_host: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
