#pragma once
#include <nlohmann/json.hpp>
#include <filesystem>
#include <memory>
#include <string>

namespace fg {
using Json = nlohmann::json;
// All command results: {"ok":true, ...} or {"ok":false,"error":"human readable"}.
// Engine owns persistence and enforces every mutation; caller serializes access.
class Engine {
public:
    explicit Engine(const std::filesystem::path& database);
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    Json dispatch(const std::string& command, const Json& args = Json::object());
    Json snapshot();
    void tick();
    Json decideWebsite(const std::string& host);
    Json decideApp(const std::string& name, const std::string& path,
                   const std::string& pfn, const std::string& title);
    void recordBlock(int profileId, const std::string& type, const std::string& target);
    void audit(const std::string& event, const std::string& details);
    // Service-only archive entrypoints. These are never exposed as dispatch commands.
    Json exportAutomaticBackup(const std::string& archivePassword);
    Json importAutomaticBackup(const std::string& archiveHex,const std::string& archivePassword,
                               const std::string& userPassword);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
