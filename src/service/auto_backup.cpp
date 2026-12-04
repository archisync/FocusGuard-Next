#include "auto_backup.h"
#include "client.h"
#include <windows.h>
#include <wincrypt.h>
#include <algorithm>
#include <array>
#include <ctime>
#include <fstream>
#include <limits>
#include <stdexcept>

namespace fg {
namespace {
constexpr std::array<std::uint8_t,8> Magic{'F','G','A','D','P','0','0','1'};
constexpr std::size_t MaximumArchive = 64 * 1024 * 1024;
constexpr char Entropy[] = "FocusGuard automatic backup v1";
struct Sensitive {
    crypto::Bytes data;
    ~Sensitive() { if (!data.empty()) SecureZeroMemory(data.data(),data.size()); }
};
struct LocalBuffer {
    DATA_BLOB blob{};
    ~LocalBuffer() { if (blob.pbData) { SecureZeroMemory(blob.pbData,blob.cbData); LocalFree(blob.pbData); } }
};
void require(bool ok,const char* message) { if (!ok) throw std::runtime_error(message); }
void safeDirectory(const std::filesystem::path& path) {
    std::filesystem::create_directories(path);
    const auto attributes = GetFileAttributesW(path.c_str());
    require(attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) &&
            !(attributes & FILE_ATTRIBUTE_REPARSE_POINT),"Automatic backup folder must be an ordinary local directory.");
}
void writeAtomic(const std::filesystem::path& destination,const crypto::Bytes& data) {
    auto temporary = destination;
    temporary += L"." + widen(crypto::hex(crypto::randomBytes(8))) + L".tmp";
    HANDLE file = CreateFileW(temporary.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    require(file != INVALID_HANDLE_VALUE,"Cannot create an automatic backup file.");
    bool complete = true;
    for (std::size_t offset = 0; offset < data.size();) {
        DWORD written = 0;
        const auto count = static_cast<DWORD>(std::min<std::size_t>(data.size()-offset,1024*1024));
        if (!WriteFile(file,data.data()+offset,count,&written,nullptr) || !written) { complete = false; break; }
        offset += written;
    }
    complete = complete && FlushFileBuffers(file);
    CloseHandle(file);
    if (!complete || !MoveFileExW(temporary.c_str(),destination.c_str(),MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temporary.c_str());
        throw std::runtime_error("Cannot commit an automatic backup file.");
    }
}
std::int64_t backupTimestamp(const std::filesystem::path& path) {
    const auto name = path.filename().string();
    if (!name.starts_with("auto-") || !name.ends_with(".fgauto")) return 0;
    const auto separator = name.find('-',5);
    if (separator == std::string::npos) return 0;
    const auto timestamp = name.substr(5,separator-5);
    const auto random = name.substr(separator+1,name.size()-separator-8);
    if (timestamp.empty() || timestamp.size() > 12 || timestamp.find_first_not_of("0123456789") != std::string::npos ||
        random.size() != 8 || random.find_first_not_of("0123456789abcdef") != std::string::npos) return 0;
    try { return std::stoll(timestamp); } catch (...) { return 0; }
}
crypto::Bytes wrap(const crypto::Bytes& archive,const crypto::Bytes& password) {
    require(password.size() == 32 && !archive.empty() && archive.size() <= MaximumArchive-4096,"Automatic backup is too large.");
    Sensitive plaintext; plaintext.data = password;
    plaintext.data.insert(plaintext.data.end(),archive.begin(),archive.end());
    DATA_BLOB input{static_cast<DWORD>(plaintext.data.size()),plaintext.data.data()};
    DATA_BLOB entropy{static_cast<DWORD>(sizeof(Entropy)-1),reinterpret_cast<BYTE*>(const_cast<char*>(Entropy))};
    LocalBuffer output;
    require(CryptProtectData(&input,L"FocusGuard automatic backup",&entropy,nullptr,nullptr,
                            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,&output.blob),"Windows could not protect the automatic backup.");
    crypto::Bytes result(Magic.begin(),Magic.end());
    result.insert(result.end(),output.blob.pbData,output.blob.pbData+output.blob.cbData);
    return result;
}
}
AutomaticBackup::AutomaticBackup(std::filesystem::path directory,Clock clock)
    : directory_(std::move(directory)), clock_(clock ? std::move(clock) : [] { return static_cast<std::int64_t>(std::time(nullptr)); }) {}

void AutomaticBackup::load() {
    safeDirectory(directory_);
    // Filenames are committed only after the encrypted archive is flushed. They
    // provide recovery if the small state file could not be written on shutdown.
    for (const auto& entry : std::filesystem::directory_iterator(directory_)) {
        if (!entry.is_regular_file() || entry.is_symlink()) continue;
        const auto time = backupTimestamp(entry.path());
        if (time > lastSuccess_) { lastSuccess_ = time; lastFile_ = narrow(entry.path().filename().wstring()); }
    }
    const auto state = directory_/L"automatic-state.json";
    const auto attributes = GetFileAttributesW(state.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        std::error_code ec;
        if (std::filesystem::file_size(state,ec) <= 4096 && !ec) {
            try {
                std::ifstream stream(state); const auto value = Json::parse(stream);
                const auto timestamp = value.value("last_success",std::int64_t(0));
                if (timestamp > lastSuccess_) lastSuccess_ = timestamp;
            } catch (...) { }
        }
    }
    loaded_ = true;
}
void AutomaticBackup::prune(int keep) {
    std::vector<std::pair<std::int64_t,std::filesystem::path>> archives;
    for (const auto& entry : std::filesystem::directory_iterator(directory_)) {
        if (!entry.is_regular_file() || entry.is_symlink()) continue;
        const auto timestamp = backupTimestamp(entry.path());
        if (timestamp) archives.emplace_back(timestamp,entry.path());
    }
    std::sort(archives.begin(),archives.end(),[](const auto& a,const auto& b) {
        return a.first != b.first ? a.first > b.first : a.second > b.second;
    });
    for (std::size_t i = static_cast<std::size_t>(keep); i < archives.size(); ++i)
        std::filesystem::remove(archives[i].second);
}
void AutomaticBackup::tick(const Json& settings,const Export& exporter,const Audit& audit) {
    std::unique_lock lock(mutex_);
    enabled_ = settings.value("backup.auto_enabled",std::string("false")) == "true";
    if (!enabled_) return;
    const auto now = clock_();
    if (now < retryAfter_) return;
    std::string event,details;
    try {
        if (!loaded_) load();
        int keep = 5;
        try { keep = std::clamp(std::stoi(settings.value("backup.keep_count",std::string("5"))),1,50); } catch (...) { }
        const std::int64_t interval = settings.value("backup.auto_interval",std::string("daily")) == "weekly" ? 7*86400 : 86400;
        // Clamp timestamps after a backwards wall-clock correction. The next
        // backup remains at most one selected interval away.
        if (lastSuccess_ > now) lastSuccess_ = now;
        if (lastSuccess_ && now-lastSuccess_ < interval) { prune(keep); return; }
        Sensitive password; password.data = crypto::randomBytes(32);
        auto passwordText = crypto::hex(password.data);
        Json exported;
        try { exported = exporter(passwordText); }
        catch (...) { SecureZeroMemory(passwordText.data(),passwordText.size()); throw; }
        SecureZeroMemory(passwordText.data(),passwordText.size());
        require(exported.value("ok",false),"FocusGuard could not export the automatic backup.");
        const auto encoded = exported.at("data").get<std::string>();
        require(encoded.size() <= 2*MaximumArchive,"Automatic backup is too large.");
        auto envelope = wrap(crypto::unhex(encoded),password.data);
        const auto name = "auto-"+std::to_string(now)+"-"+crypto::hex(crypto::randomBytes(4))+".fgauto";
        writeAtomic(directory_/widen(name),envelope);
        lastSuccess_ = now; lastFile_ = name; lastError_.clear();
        const auto state = Json{{"format","FocusGuard Automatic Backup State"},{"last_success",now}}.dump();
        writeAtomic(directory_/L"automatic-state.json",crypto::Bytes(state.begin(),state.end()));
        prune(keep);
        event = "BACKUP_AUTOMATIC"; details = "Created automatic backup "+name+".";
    } catch (const std::exception& error) {
        lastError_ = error.what(); retryAfter_ = now+300;
        event = "BACKUP_FAILED"; details = lastError_;
    }
    lock.unlock();
    if (audit && !event.empty()) audit(event,details);
}
Json AutomaticBackup::status() const {
    std::scoped_lock lock(mutex_);
    return {{"automatic_backup_enabled",enabled_},{"automatic_backup_last_success",lastSuccess_},
            {"automatic_backup_last_file",lastFile_},{"automatic_backup_error",lastError_},
            {"automatic_backup_folder",narrow(directory_.wstring())}};
}
Json AutomaticBackup::restore(const crypto::Bytes& archive,const std::string& userPassword,const Import& importer) {
    try {
        require(archive.size() > Magic.size() && archive.size() <= MaximumArchive &&
                std::equal(Magic.begin(),Magic.end(),archive.begin()),"This is not a supported automatic backup.");
        DATA_BLOB input{static_cast<DWORD>(archive.size()-Magic.size()),const_cast<BYTE*>(archive.data()+Magic.size())};
        DATA_BLOB entropy{static_cast<DWORD>(sizeof(Entropy)-1),reinterpret_cast<BYTE*>(const_cast<char*>(Entropy))};
        LocalBuffer output;
        require(CryptUnprotectData(&input,nullptr,&entropy,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output.blob),
                "Cannot open this automatic backup. It must be intact and restored on the Windows installation that created it.");
        require(output.blob.cbData > 32 && output.blob.cbData <= MaximumArchive,"Automatic backup contents are invalid.");
        Sensitive key; key.data.assign(output.blob.pbData,output.blob.pbData+32);
        auto password = crypto::hex(key.data);
        const crypto::Bytes encrypted(output.blob.pbData+32,output.blob.pbData+output.blob.cbData);
        Json result;
        try { result = importer(crypto::hex(encrypted),password,userPassword); }
        catch (...) { SecureZeroMemory(password.data(),password.size()); throw; }
        SecureZeroMemory(password.data(),password.size());
        return result;
    } catch (const std::exception& error) { return {{"ok",false},{"error",error.what()}}; }
}
}
