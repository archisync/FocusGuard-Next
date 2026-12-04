#include "service/auto_backup.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace {
int checks = 0;
void check(bool value,const char* expression,int line) {
    ++checks;
    if (!value) throw std::runtime_error("Line "+std::to_string(line)+": "+expression);
}
#define CHECK(...) check((__VA_ARGS__),#__VA_ARGS__,__LINE__)
struct Workspace {
    std::filesystem::path path = std::filesystem::temp_directory_path() / ("FocusGuard-backup-tests-"+fg::crypto::hex(fg::crypto::randomBytes(12)));
    ~Workspace() { std::error_code ec; std::filesystem::remove_all(path,ec); }
};
fg::crypto::Bytes read(const std::filesystem::path& file) {
    std::ifstream stream(file,std::ios::binary);
    return {std::istreambuf_iterator<char>(stream),std::istreambuf_iterator<char>()};
}
std::size_t countArchives(const std::filesystem::path& directory) {
    std::size_t count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(directory))
        if (entry.path().filename().string().starts_with("auto-") && entry.path().extension() == ".fgauto") ++count;
    return count;
}
}
int main() {
    try {
        Workspace workspace;
        std::int64_t now = 1700000000;
        fg::AutomaticBackup backups(workspace.path,[&] { return now; });
        fg::Json settings{{"backup.auto_enabled","false"},{"backup.auto_interval","daily"},{"backup.keep_count","2"}};
        int exports = 0, audits = 0, restores = 0;
        bool failExport = false;
        const std::string payload = R"({"format":"test archive","profiles":[{"name":"Work"}]})";
        auto exporter = [&](const std::string& password) -> fg::Json {
            ++exports;
            CHECK(password.size() == 64);
            if (failExport) return {{"ok",false},{"error","simulated failure"}};
            return {{"ok",true},{"data",fg::crypto::hex(fg::crypto::encryptBackup(payload,password))}};
        };
        auto auditor = [&](const std::string& event,const std::string& details) {
            ++audits; CHECK(!event.empty()); CHECK(!details.empty());
        };
        auto importer = [&](const std::string& archive,const std::string& key,const std::string& password) -> fg::Json {
            ++restores;
            CHECK(password == "current user password");
            CHECK(fg::crypto::decryptBackup(fg::crypto::unhex(archive),key) == payload);
            return {{"ok",true}};
        };
        backups.tick(settings,exporter,auditor);
        CHECK(exports == 0); CHECK(!std::filesystem::exists(workspace.path));
        settings["backup.auto_enabled"] = "true";
        backups.tick(settings,exporter,auditor);
        CHECK(exports == 1); CHECK(audits == 1); CHECK(countArchives(workspace.path) == 1);
        CHECK(backups.status()["automatic_backup_last_success"] == now);
        const auto file = workspace.path / backups.status()["automatic_backup_last_file"].get<std::string>();
        auto archive = read(file);
        CHECK(archive.size() > 100);
        CHECK(fg::AutomaticBackup::restore(archive,"current user password",importer).value("ok",false));
        CHECK(restores == 1);
        auto damaged = archive; damaged[0] ^= 1;
        CHECK(!fg::AutomaticBackup::restore(damaged,"current user password",importer).value("ok",false));
        damaged = archive; damaged.back() ^= 1;
        CHECK(!fg::AutomaticBackup::restore(damaged,"current user password",importer).value("ok",false));
        CHECK(restores == 1);
        now += 86399; backups.tick(settings,exporter,auditor); CHECK(exports == 1);
        now += 1; backups.tick(settings,exporter,auditor); CHECK(exports == 2);
        CHECK(countArchives(workspace.path) == 2);
        { std::ofstream unrelated(workspace.path/"user-document.fgauto"); unrelated << "Keep me"; }
        settings["backup.auto_interval"] = "weekly";
        now += 6*86400; backups.tick(settings,exporter,auditor); CHECK(exports == 2);
        now += 86400; backups.tick(settings,exporter,auditor); CHECK(exports == 3);
        CHECK(countArchives(workspace.path) == 2);
        CHECK(std::filesystem::exists(workspace.path/"user-document.fgauto"));
        { std::ofstream state(workspace.path/"automatic-state.json"); state << "invalid state"; }
        fg::AutomaticBackup restarted(workspace.path,[&] { return now; });
        restarted.tick(settings,exporter,auditor);
        CHECK(exports == 3); CHECK(restarted.status()["automatic_backup_last_success"] == now);
        settings["backup.keep_count"] = "1";
        restarted.tick(settings,exporter,auditor); CHECK(countArchives(workspace.path) == 1);
        const auto beforeFailure = now;
        now += 7*86400; failExport = true;
        restarted.tick(settings,exporter,auditor);
        CHECK(exports == 4); CHECK(restarted.status()["automatic_backup_last_success"] == beforeFailure);
        CHECK(!restarted.status()["automatic_backup_error"].get<std::string>().empty());
        now += 299; restarted.tick(settings,exporter,auditor); CHECK(exports == 4);
        now += 1; failExport = false; restarted.tick(settings,exporter,auditor);
        CHECK(exports == 5); CHECK(restarted.status()["automatic_backup_error"] == "");
        CHECK(restarted.status()["automatic_backup_last_success"] == now);
        CHECK(countArchives(workspace.path) == 1);
        settings["backup.auto_enabled"] = "false"; now += 8*86400;
        restarted.tick(settings,exporter,auditor); CHECK(exports == 5);
        CHECK(!restarted.status()["automatic_backup_enabled"].get<bool>());
        std::cout << checks << " automatic backup checks passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n'; return 1;
    }
}
