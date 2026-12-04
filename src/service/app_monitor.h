#pragma once
#include "engine.h"
#include <functional>
#include <memory>
#include <cstdint>

namespace fg {
class AppMonitor {
public:
    using Decide = std::function<Json(const std::string&, const std::string&,
                                      const std::string&, const std::string&)>;
    using Record = std::function<void(int, const std::string&, const std::string&)>;
    AppMonitor();
    ~AppMonitor();
    void start(Decide decide, Record record);
    void stop();
    // Safe to call from the service settings loop while monitoring is active.
    void configure(const Json& settings);
    // Only forward observations authenticated to this interactive session.
    void setWindowTitles(const Json& windows, std::uint32_t sessionId);
    Json status() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
