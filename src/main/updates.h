#pragma once
#include <string>

namespace fg {
// Result of one update check against the project's GitHub releases.
struct UpdateInfo {
    bool ok=false;          // the release list was read successfully
    bool newer=false;       // the latest release is newer than this build
    std::wstring latest;    // latest release version, without a leading "v"
    std::wstring url;       // release page, always under https://github.com/<repo>/releases/
    std::wstring error;     // readable reason when ok is false
};

// Compares dotted numeric versions ("1.1.21" vs "1.1.3"); returns <0, 0 or >0.
// A leading "v" and any suffix after the numbers ("-beta") are ignored.
int compareVersions(const std::string& a,const std::string& b);

// Reads the latest published release of `repo` ("owner/name") from the GitHub API.
// The request carries only a fixed User-Agent: no IDs, settings or usage data.
// Blocking with short timeouts; call it from a worker thread.
UpdateInfo checkLatestRelease(const std::string& repo,const std::string& currentVersion);
}
