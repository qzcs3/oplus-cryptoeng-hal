#include "oplus_cryptoeng/StateStore.h"

#include "oplus_cryptoeng/Protocol.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace oplus_cryptoeng {

namespace {

constexpr uint8_t kStateMagic[4] = {'O', 'C', 'E', 'G'};
constexpr uint32_t kStateFormatVersion = 1;
constexpr size_t kStateHeaderSize = 4 + 4 + 4 + kSha256Size;  // magic + version + payload_len + sha256
constexpr size_t kMaxStateFileSize = 64 * 1024;

bool ensureParentDir(const std::string& file_path) {
    const size_t slash = file_path.rfind('/');
    if (slash == std::string::npos || slash == 0) {
        return true;
    }
    const std::string dir = file_path.substr(0, slash);
    // Fast-path: check immediate parent directory first so we never call stat() on
    // ancestor directories like /data, /data/vendor_de, or /data/vendor_de/0 where
    // hal_cryptoeng_oplus only holds SELinux dir { search } (not getattr).
    struct stat parent_st {};
    if (stat(dir.c_str(), &parent_st) == 0 && S_ISDIR(parent_st.st_mode)) {
        return true;
    }

    size_t pos = 1;
    while (true) {
        pos = dir.find('/', pos);
        const std::string sub = (pos == std::string::npos) ? dir : dir.substr(0, pos);
        if (!sub.empty()) {
            struct stat st {};
            if (stat(sub.c_str(), &st) != 0) {
                if (mkdir(sub.c_str(), 0770) != 0 && errno != EEXIST) {
                    return false;
                }
            }
        }
        if (pos == std::string::npos) {
            break;
        }
        ++pos;
    }
    return true;
}

bool readFileBytes(const std::string& path, std::vector<uint8_t>* out) {
    if (out == nullptr || path.empty()) {
        return false;
    }
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        static_cast<size_t>(st.st_size) > kMaxStateFileSize) {
        close(fd);
        return false;
    }
    out->resize(static_cast<size_t>(st.st_size));
    size_t offset = 0;
    while (offset < out->size()) {
        const ssize_t n = read(fd, out->data() + offset, out->size() - offset);
        if (n > 0) {
            offset += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        close(fd);
        return false;
    }
    close(fd);
    return true;
}

void writeStringField(std::vector<uint8_t>& buf, const std::string& s, size_t max_len) {
    const size_t len = s.size() < max_len ? s.size() : max_len;
    appendBe32(buf, static_cast<uint32_t>(len));
    if (len > 0) {
        buf.insert(buf.end(), s.data(), s.data() + len);
    }
}

bool readStringField(const uint8_t* data, size_t total, size_t* off,
                     std::string* out, size_t max_len) {
    if (total - *off < 4) {
        return false;
    }
    const uint32_t len = readBe32(data + *off);
    *off += 4;
    if (len > max_len || len > total - *off) {
        return false;
    }
    out->assign(reinterpret_cast<const char*>(data + *off), len);
    *off += len;
    return true;
}

void writeBytesField(std::vector<uint8_t>& buf, const std::vector<uint8_t>& v, size_t max_len) {
    const size_t len = v.size() < max_len ? v.size() : max_len;
    appendBe32(buf, static_cast<uint32_t>(len));
    if (len > 0) {
        buf.insert(buf.end(), v.begin(), v.begin() + static_cast<std::ptrdiff_t>(len));
    }
}

bool readBytesField(const uint8_t* data, size_t total, size_t* off,
                    std::vector<uint8_t>* out, size_t max_len) {
    if (total - *off < 4) {
        return false;
    }
    const uint32_t len = readBe32(data + *off);
    *off += 4;
    if (len > max_len || len > total - *off) {
        return false;
    }
    out->assign(data + *off, data + *off + len);
    *off += len;
    return true;
}

std::vector<uint8_t> serializePayload(const PersistentState& state) {
    std::vector<uint8_t> p;
    p.reserve(2048);

    // 2 PMS slots
    for (int i = 0; i < 2; ++i) {
        const PmsSlot& s = state.pms_slots[i];
        appendBe32(p, s.pwd_type);
        p.insert(p.end(), s.handler.begin(), s.handler.end());
        p.push_back(s.has_pwd_hash ? 1 : 0);
        p.insert(p.end(), s.pwd_hash.begin(), s.pwd_hash.end());
        p.push_back(s.has_answer_hash ? 1 : 0);
        p.insert(p.end(), s.answer_hash.begin(), s.answer_hash.end());
        writeStringField(p, s.email, kMaxEmailSize);
        appendBe32(p, s.pwd_retry_left);
        appendBe64(p, static_cast<uint64_t>(s.pwd_lockout_until));
        appendBe32(p, s.secq_retry_left);
        appendBe64(p, static_cast<uint64_t>(s.secq_lockout_until));
    }

    // FindMyPhone RPMB record
    const FindMyPhoneRpmb& f = state.find_my_phone;
    p.push_back(f.moved ? 1 : 0);
    appendBe32(p, static_cast<uint32_t>(f.lock_dead_state));
    appendBe32(p, f.is_find_phone_open);
    appendBe32(p, f.lock_screen_pwd_type);
    writeStringField(p, f.account_name, 128);
    writeStringField(p, f.device_id, 64);
    writeStringField(p, f.unique_id, 64);
    writeStringField(p, f.ssoid, 64);
    writeStringField(p, f.aes_key, 64);
    writeStringField(p, f.rsa_key_version, 32);

    // Customize 510-byte block
    p.insert(p.end(), state.customize_block.begin(), state.customize_block.end());

    // Old-password entries
    appendBe32(p, static_cast<uint32_t>(kMaxOldPwdEntries));
    for (size_t i = 0; i < kMaxOldPwdEntries; ++i) {
        const OldPasswordEntry& e = state.old_passwords[i];
        p.push_back(e.valid ? 1 : 0);
        appendBe32(p, static_cast<uint32_t>(e.user_id));
        appendBe32(p, e.old_pwd_type);
        writeBytesField(p, e.old_pwd_buf, kMaxOldPwdBufSize);
        appendBe32(p, e.cur_pwd_type);
        writeBytesField(p, e.cur_pwd_buf, kMaxOldPwdBufSize);
        appendBe32(p, e.remaining_tries);
        appendBe64(p, static_cast<uint64_t>(e.stored_epoch_sec));
    }

    return p;
}

bool deserializePayload(const uint8_t* data, size_t len, PersistentState* out) {
    size_t off = 0;
    auto need = [&](size_t n) { return (len - off) >= n; };

    PersistentState tmp;
    for (int i = 0; i < 2; ++i) {
        PmsSlot& s = tmp.pms_slots[i];
        if (!need(4 + kHandlerSize + 1 + kSha256Size + 1 + kSha256Size)) {
            return false;
        }
        s.pwd_type = readBe32(data + off);
        off += 4;
        std::memcpy(s.handler.data(), data + off, kHandlerSize);
        off += kHandlerSize;
        s.has_pwd_hash = (data[off++] != 0);
        std::memcpy(s.pwd_hash.data(), data + off, kSha256Size);
        off += kSha256Size;
        s.has_answer_hash = (data[off++] != 0);
        std::memcpy(s.answer_hash.data(), data + off, kSha256Size);
        off += kSha256Size;

        if (!readStringField(data, len, &off, &s.email, kMaxEmailSize)) {
            return false;
        }
        if (!need(4 + 8 + 4 + 8)) {
            return false;
        }
        s.pwd_retry_left = readBe32(data + off);
        off += 4;
        s.pwd_lockout_until = static_cast<int64_t>(readBe64(data + off));
        off += 8;
        s.secq_retry_left = readBe32(data + off);
        off += 4;
        s.secq_lockout_until = static_cast<int64_t>(readBe64(data + off));
        off += 8;
    }

    FindMyPhoneRpmb& f = tmp.find_my_phone;
    if (!need(1 + 4 + 4 + 4)) {
        return false;
    }
    f.moved = (data[off++] != 0);
    f.lock_dead_state = static_cast<int32_t>(readBe32(data + off));
    off += 4;
    f.is_find_phone_open = readBe32(data + off);
    off += 4;
    f.lock_screen_pwd_type = readBe32(data + off);
    off += 4;
    if (!readStringField(data, len, &off, &f.account_name, 128) ||
        !readStringField(data, len, &off, &f.device_id, 64) ||
        !readStringField(data, len, &off, &f.unique_id, 64) ||
        !readStringField(data, len, &off, &f.ssoid, 64) ||
        !readStringField(data, len, &off, &f.aes_key, 64) ||
        !readStringField(data, len, &off, &f.rsa_key_version, 32)) {
        return false;
    }

    if (!need(kCustomizeBlockSize + 4)) {
        return false;
    }
    std::memcpy(tmp.customize_block.data(), data + off, kCustomizeBlockSize);
    off += kCustomizeBlockSize;

    const uint32_t entry_count = readBe32(data + off);
    off += 4;
    if (entry_count != kMaxOldPwdEntries) {
        return false;
    }
    for (size_t i = 0; i < kMaxOldPwdEntries; ++i) {
        OldPasswordEntry& e = tmp.old_passwords[i];
        if (!need(1 + 4 + 4)) {
            return false;
        }
        e.valid = (data[off++] != 0);
        e.user_id = static_cast<int32_t>(readBe32(data + off));
        off += 4;
        e.old_pwd_type = readBe32(data + off);
        off += 4;
        if (!readBytesField(data, len, &off, &e.old_pwd_buf, kMaxOldPwdBufSize)) {
            return false;
        }
        if (!need(4)) {
            return false;
        }
        e.cur_pwd_type = readBe32(data + off);
        off += 4;
        if (!readBytesField(data, len, &off, &e.cur_pwd_buf, kMaxOldPwdBufSize)) {
            return false;
        }
        if (!need(4 + 8)) {
            return false;
        }
        e.remaining_tries = readBe32(data + off);
        off += 4;
        e.stored_epoch_sec = static_cast<int64_t>(readBe64(data + off));
        off += 8;
    }

    if (off != len) {
        return false;
    }
    *out = std::move(tmp);
    return true;
}

}  // namespace

StateStore::StateStore(std::string state_path, std::string legacy_pms_path)
    : state_path_(std::move(state_path)), legacy_pms_path_(std::move(legacy_pms_path)) {}

bool StateStore::loadLegacyPmsDat(PersistentState* out_state) const {
    if (legacy_pms_path_.empty() || out_state == nullptr) {
        return false;
    }
    std::vector<uint8_t> raw;
    if (!readFileBytes(legacy_pms_path_, &raw)) {
        return false;
    }
    // Legacy Java pms.dat layout:
    //   [0]: pwdType (1 byte)
    //   [1]: retryCountLeft (1 byte)
    //   [2]: lockTimeLeft (1 byte, ignored)
    //   [3..10]: handler (8 bytes)
    //   [11]: hashLen (1 byte, 0 or 32)
    //   [12..12+hashLen]: pwdHash
    if (raw.size() < 12) {
        return false;
    }
    const uint8_t pwd_type = raw[0];
    const uint8_t retry_left = raw[1];
    const uint8_t hash_len = raw[11];
    if (raw.size() < static_cast<size_t>(12) + hash_len) {
        return false;
    }

    PmsSlot& slot = out_state->pms_slots[0];
    slot.pwd_type = pwd_type;
    slot.pwd_retry_left = (retry_left <= kDefaultMaxRetries) ? retry_left : kDefaultMaxRetries;
    slot.pwd_lockout_until = 0;
    std::memcpy(slot.handler.data(), raw.data() + 3, kHandlerSize);
    if (hash_len == kSha256Size) {
        slot.has_pwd_hash = true;
        std::memcpy(slot.pwd_hash.data(), raw.data() + 12, kSha256Size);
    } else {
        slot.has_pwd_hash = false;
    }
    return true;
}

bool StateStore::load(PersistentState* out_state, bool* out_migrated) const {
    if (out_migrated != nullptr) {
        *out_migrated = false;
    }
    if (out_state == nullptr) {
        return false;
    }
    std::vector<uint8_t> raw;
    if (readFileBytes(state_path_, &raw)) {
        if (raw.size() >= kStateHeaderSize &&
            std::memcmp(raw.data(), kStateMagic, 4) == 0) {
            const uint32_t ver = readBe32(raw.data() + 4);
            const uint32_t payload_len = readBe32(raw.data() + 8);
            if (ver == kStateFormatVersion &&
                raw.size() == kStateHeaderSize + static_cast<size_t>(payload_len)) {
                Sha256 hasher;
                hasher.update(raw.data(), 12);
                hasher.update(raw.data() + kStateHeaderSize, payload_len);
                const auto expected = hasher.finalize();
                if (secureEquals(expected.data(), raw.data() + 12, kSha256Size)) {
                    if (deserializePayload(raw.data() + kStateHeaderSize, payload_len, out_state)) {
                        secureZero(raw.data(), raw.size());
                        return true;
                    }
                }
            }
        }
        secureZero(raw.data(), raw.size());
        return false;
    }

    // One-time migration from legacy Java mock pms.dat if present.
    const bool migrated = loadLegacyPmsDat(out_state);
    if (migrated && out_migrated != nullptr) {
        *out_migrated = true;
    }
    return migrated;
}

bool StateStore::save(const PersistentState& state) const {
    if (state_path_.empty()) {
        return false;
    }
    if (!ensureParentDir(state_path_)) {
        return false;
    }

    std::vector<uint8_t> payload = serializePayload(state);
    std::vector<uint8_t> file_buf;
    file_buf.reserve(kStateHeaderSize + payload.size());
    file_buf.insert(file_buf.end(), kStateMagic, kStateMagic + 4);
    appendBe32(file_buf, kStateFormatVersion);
    appendBe32(file_buf, static_cast<uint32_t>(payload.size()));

    Sha256 hasher;
    hasher.update(file_buf.data(), 12);
    hasher.update(payload.data(), payload.size());
    const auto digest = hasher.finalize();
    file_buf.insert(file_buf.end(), digest.begin(), digest.end());
    file_buf.insert(file_buf.end(), payload.begin(), payload.end());
    secureZero(payload.data(), payload.size());

    const std::string tmp_path = state_path_ + ".tmp";
    const int fd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        secureZero(file_buf.data(), file_buf.size());
        return false;
    }
    (void)fchmod(fd, 0600);

    size_t written = 0;
    while (written < file_buf.size()) {
        const ssize_t n = write(fd, file_buf.data() + written, file_buf.size() - written);
        if (n > 0) {
            written += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        close(fd);
        unlink(tmp_path.c_str());
        secureZero(file_buf.data(), file_buf.size());
        return false;
    }
    secureZero(file_buf.data(), file_buf.size());

    if (fsync(fd) != 0) {
        close(fd);
        unlink(tmp_path.c_str());
        return false;
    }
    close(fd);

    if (rename(tmp_path.c_str(), state_path_.c_str()) != 0) {
        unlink(tmp_path.c_str());
        return false;
    }

    const size_t slash = state_path_.rfind('/');
    if (slash != std::string::npos && slash > 0) {
        const std::string dir = state_path_.substr(0, slash);
        const int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            (void)fsync(dfd);
            close(dfd);
        }
    }
    return true;
}

}  // namespace oplus_cryptoeng
