#pragma once
#include "engine.h"
#include "crypto.h"
#include <functional>
#include <mutex>

namespace fg {
// Automatic backups are local-machine DPAPI envelopes around ordinary encrypted
// FocusGuard archives. No user password or archive password is stored in plaintext.
class AutomaticBackup {
public:
    using Export = std::function<Json(const std::string& archivePassword)>;
    using Import = std::function<Json(const std::string& archiveHex,
                                     const std::string& archivePassword,
                                     const std::string& userPassword)>;
    using Audit = std::function<void(const std::string&, const std::string&)>;
    using Clock = std::function<std::int64_t()>;
    explicit AutomaticBackup(std::filesystem::path directory, Clock clock = {});
    void tick(const Json& settings, const Export& exporter, const Audit& audit);
    Json status() const;
    static Json restore(const crypto::Bytes& archive, const std::string& userPassword,
                        const Import& importer);
private:
    std::filesystem::path directory_;
    Clock clock_;
    mutable std::mutex mutex_;
    std::int64_t lastSuccess_ = 0, retryAfter_ = 0;
    bool loaded_ = false, enabled_ = false;
    std::string lastFile_, lastError_;
    void load();
    void prune(int keep);
};
}
