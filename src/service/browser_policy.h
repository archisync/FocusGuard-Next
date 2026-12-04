#pragma once
#include "engine.h"
#include <memory>
namespace fg {
// Pure planner, also exercised without changing any browser or machine policy.
Json buildBrowserPlan(const Json& snapshot, bool preserveExternalBlocks = false);
std::string renderHostsSection(const std::string& original,const Json& hosts);
class BrowserPolicy {
public:
    explicit BrowserPolicy(std::filesystem::path journal);
    ~BrowserPolicy();
    void apply(const Json& snapshot);
    void clear();
    Json status() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
