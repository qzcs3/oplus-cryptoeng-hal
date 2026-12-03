# OplusCryptoeng (`ICryptoeng` V1 — ColorOS 17 / A52s 5G SM7325)

Native standalone C++20 implementation of the OPlus CryptoEng AIDL HAL service
(`vendor.oplus.hardware.cryptoeng.ICryptoeng/default`), reverse-engineered from
**ColorOS 17.0.1 (AIDL V1, hash `765136eb397eb5b85ee1e089d8fec72c15e266b3`)**
and adapted for **Samsung Galaxy A52s 5G (`a52sxq`, `SM7325`, `5.4.302-NovaKernel`)**.

Replaces the legacy Java `app_process` prototype (`cryptoeng-mock-workspace`) with
a zero-JVM, strict LL-NDK native vendor daemon (`~337 KB` stripped ARM64 PIE).

## Contract & Architecture

- **Interface:** `vendor.oplus.hardware.cryptoeng.ICryptoeng` (`@VintfStability`)
- **Service Instance:** `vendor.oplus.hardware.cryptoeng.ICryptoeng/default`
- **Version / Hash:** `1` / `765136eb397eb5b85ee1e089d8fec72c15e266b3`
- **Single Method (`txn 1`):** `byte[] cryptoeng_invoke_command(in byte[] in_buf)`
  - Matches donor `cryptoeng_aidl::cryptoeng_invoke_command`: always returns `STATUS_OK`, returning 4-byte `0xFFFFFFFF` (`-1`) on short (`< 4 B`) or oversized (`> 22528 B`) input.
- **ColorOS 17 Command & Wire Parity (verified against donor binary + `Settings.apk` + `oplus-services.jar` + `FindMyPhone.apk`):**
  - **Privacy Password & Screen Lock PMS (`4001`–`4007`, Big-Endian TLV):**
    - Independent persistent slots for `PMS_TYPE_T = 1` (Privacy Password: App Lock / Hide Apps / Private Safe) and `PMS_TYPE_T = 2` (Screen Lock reset channel).
    - `CE_CMD_PMS_ENROLL (4001)`: generates 8-byte CSPRNG `handler` salt, computes `SHA256(raw_pwd_sha256 || handler)`, parses 40-byte `PMS_SECURE_INFO_BUFFER_T (203)` records (security question SHA-256 `type=2` and split recovery email `type=4` + `type=10`).
    - `CE_CMD_PMS_VERIFY (4002)`: constant-time verification for password (`verifyType=1`), security question (`verifyType=2`), and ScreenLock Gatekeeper token (`systemType=2, verifyType=8`); issues **64-byte** `PMS_CHALLENGE_T (206)` (`PrivacyPasswordController.CHALLENGE_LENGTH == 64`) with 5-minute TTL; enforces independent 5-attempt / 60-second lockouts with backward-RTC-jump clamping and automatic retry restoration on expiry.
    - `CE_CMD_PMS_MODIFY (4003)`: validates 64-byte `PMS_CHALLENGE_T (206)` and updates password (`infoType=1`, returning new 8-byte `PMS_HANDLER_T`), security answer (`infoType=2`), or recovery email (`infoType=4`) via `PMS_INFO_TYPE_T (207)` + `PMS_INFO_BUFFER_T (208)`.
    - `CE_CMD_PMS_DELETE (4004)` & `CE_CMD_PMS_RESET_ALL_DATA (4007)`: challenge-validated slot wipe and system/root-restricted full reset.
    - `CE_CMD_PMS_GET_INFO (4005)`: returns `PMS_PWD_TYPE_T (210)`, `PMS_HANDLER_T (209)`, plus password & security-question retry/lockout counters (`211`/`212`/`219`/`220`) and masked or plain `PMS_HIDE_EMAIL_T (217)` for Privacy Password (and emits strictly tags `210`/`209` for `FindMyPhone`'s `systemType=2` probe so its `p090g4/a` enum parser never fails).
  - **FindMyPhone & LockScreen RPMB (`2013`–`2022`, Big-Endian TLV):**
    - `MOVE_DATA_TO_RPMB (2013)` returns `paramsNum=1` (`RESULT_CODE=0`) and normalizes FindMyPhone's 100-`'0'` unbound sentinel to empty so `Settings` `isFindPhoneBoundAccount()` stays `false`.
    - `GET_RPMB_VALUE (2014)` reports `UPDATE_DATA(28) = 1`, `LOCK_DEAD_STATE(26) = 1` (unlocked), and `ACCOUNT_NAME(11) = 0` (unbound); `GET_ALL_RPMB_INFO (2016)` omits `ACCOUNT_NAME` when unbound so `FindMyPhone` decodes `""`.
    - Supports `RESET_RPMB (2015)`, `IS_SUPPORT_UNLOCK_BY_LOCK_SCREEN_PWD (2018)` (emitting both tag `32` & tag `36`), `SET/GET_LOCK_SCREEN_PWD_TYPE (2019/2020)` (emitting tag `33`, present in both `Settings` and `FindMyPhone` enums), and `GET_SALT (2022)`.
  - **OPlus Customize RPMB Storage (`5011`–`5012`):** 510-byte persistent block (`CUSTOMIZE_MSG_WRITE_DATA_T=310` / `CUSTOMIZE_MSG_READ_DATA_T=311`), restricted to `uid 0/1000` (`system_server` `OplusCustomizeStorageIntoRpmbHelper`).
  - **Old-Password Retrieve (`13001`–`13005`):** 72-hour bounded store/retrieve/validity/delete/verify-result handlers for `ScreenLockResetController` (`tags 500..515`); returns `validity=0` without password buffer on wrong guess so `ConfirmLockPasswordFragment` decrements tries via `13005` rather than wiping on first typo.
  - **Native Little-Endian Commands (`cmdId <= 100`):** `CE_CMD_CLEAN_UP (53)`, `CE_CMD_GET_SECURETYPE (54)` (`1`), `CE_CMD_WIDEVINE_SUPPORT (59)` (probes `/vendor/lib64/liboemcrypto.so` via `access(R_OK)`), `CE_CMD_CRYPTO_SUPPORT (60)` (`0`), and `rpmb_operation (92)` (`subcmds 1/2/3`).
  - **Atomic Integrity-Checked Persistence:** Self-contained RFC 6234 SHA-256 + `getrandom(2)`/`/dev/urandom` CSPRNG; writes `/data/vendor_de/0/cryptoeng/cryptoeng_state.bin` atomically (`tmp` + `0600` + `fsync` + `rename`) with SHA-256 integrity header and one-time migration from legacy `/data/vendor/cryptoeng/pms.dat`.
  - **Strict Treble Hygiene:** Zero `libQSEEComAPI.so` / `libGPTEE_vendor.so` / `/proc/oplus_secure_common/*` / `persist.sys.*` / raw `/dev/block/*` dependencies.

## Layout

- `aidl/` — ColorOS 17 V1 `ICryptoeng.aidl` (`@VintfStability`).
- `include/` & `src/` — Standalone C++20 LL-NDK implementation (`CryptoPrimitives`, `StateStore`, `CryptoengCore`, `CryptoengService`, `service.cpp`, `compat_include/`).
- `standalone/` — NDK 27 + SDK `aidl` 34 build (`build.sh`), binary/ABI verifier (`verify.sh`), reference SELinux CIL fragment (`selinux/`), host unit tests (`tests/core_test.cpp`), and ARM64 wire-level Binder probe (`tools/v1_local_probe.cpp`).

## Build & Verify

```bash
./standalone/build.sh
```

Produces stripped ARM64 PIE binary (`vendor.oplus.hardware.cryptoeng@1.0-service`), `.rc`, and VINTF `<version>1</version>` manifest under `standalone/dist/vendor/`, runs 100 host C++ unit assertions, builds the ARM64 Binder probe (`v1_local_probe`), verifies 3/3 `BpCryptoeng` ABI symbol parity against donor `V1-ndk.so`, and checks strict LL-NDK linkage + `AIBinder_markVintfStability` import.
