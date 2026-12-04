#pragma once
#include "engine.h"
#include <memory>
namespace fg {
class WfpEngine {
public:
    WfpEngine();
    ~WfpEngine();
    // Replaces all filters in one transaction; unchanged DNS is refreshed every 60 seconds.
    bool setRules(const Json& snapshot);
    void clear();
    Json status() const;
    Json drainBlocks();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
