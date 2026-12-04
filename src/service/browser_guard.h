#pragma once
#include "engine.h"
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace fg {
// Synthetic identities and a monotonic clock keep the deadline tests completely
// separate from process enumeration and termination on the host machine.
struct BrowserIdentity {
    std::uint32_t pid=0, parent=0, session=0;
    std::uint64_t created=0;
    std::string path, name, family;
    bool supported=false;
    std::string profileIssue;
};
struct BrowserExecutable {
    std::string path,product,description,company,originalFilename,publisher;
    bool signatureAbsent=false,registeredLibreWolf=false;
};
struct BrowserClassification {bool browser=false,supported=false;std::string name,family,issue;};
// Pure classification keeps helper/native-host and unsigned-install regression
// tests separate from machine inspection and process termination.
BrowserClassification classifyBrowserExecutable(const BrowserExecutable& executable);
// Read-only diagnostic used by the guard. Does not launch, enumerate or close
// any process and does not modify registration or browser files.
BrowserClassification inspectBrowserExecutable(const std::filesystem::path& executable);
bool browserGuardRequired(const Json& snapshot);
// Returns an empty string only when the persisted Chromium extension settings
// show an enabled companion with incognito permission. Runtime heartbeat is
// additionally required; preferences alone never establish compliance.
// A non-empty expectedPath also requires the unpacked companion to be loaded
// from that folder: copies keep the same ID because the manifest has the key.
std::string chromiumProfileIssue(const Json& preferences,const Json& securePreferences,
                                 const std::string& extensionId,const std::string& expectedPath={});
// Accepts the installed companion (checked as above) or, when storeId is not
// empty, a Chrome Web Store copy that Chrome records as installed from the
// store. Chrome content-verifies store installs, so they are not path-pinned.
std::string chromiumCompanionIssue(const Json& preferences,const Json& securePreferences,
                                   const std::string& extensionId,const std::string& expectedPath,
                                   const std::string& storeId);
// Select loaded profile directories from verified browser disk-handle paths.
// Saved profile names alone are not evidence that a profile is running.
std::vector<std::string> chromiumLoadedProfiles(const std::wstring& userDataDirectory,
    const std::vector<std::wstring>& openFilePaths,const std::vector<std::string>& profileNames);
class BrowserGuardState {
public:
    static constexpr std::uint64_t GraceMs=30000;
    void setActive(bool active,std::uint64_t now);
    void observe(const std::vector<BrowserIdentity>& browsers,std::uint64_t now);
    bool heartbeat(const BrowserIdentity& browser,bool privateAllowed,const std::string& instanceId,
                   std::uint32_t hostPid,std::uint64_t now);
    Json violations(std::uint64_t now) const;
    Json status(std::uint64_t now) const;
private:
    struct Instance { std::uint64_t lastSeen=0,deniedSince=0; bool privateAllowed=false; std::uint32_t hostPid=0; };
    struct Entry {
        BrowserIdentity identity;
        std::uint64_t firstSeen=0,profileIssueSince=0;
        std::map<std::string,Instance> instances;
    };
    bool active_=false;
    std::map<std::uint32_t,Entry> entries_;
    Json describe(const Entry& entry,std::uint64_t now) const;
};
class BrowserGuard {
public:
    using Audit=std::function<void(const Json&)>;
    BrowserGuard();
    ~BrowserGuard();
    void configure(const Json& snapshot);
    // Caller must authenticate verifiedHostPid as the installed native host.
    // This method independently checks its real process ancestry and identity.
    bool heartbeat(std::uint32_t browserPid,std::uint32_t session,bool privateAllowed,
                   const std::string& instanceId,std::uint32_t verifiedHostPid);
    // Call at least twice per second while the service is running.
    void tick(const Audit& audit);
    Json status() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
