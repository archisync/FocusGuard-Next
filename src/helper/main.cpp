#include <windows.h>
#include <tlhelp32.h>
#include "client.h"
#include "constants.h"
#include <algorithm>
#include <chrono>
#include <cwctype>
#include <map>
#include <string>

namespace {
std::wstring lowercase(std::wstring value) {
    std::transform(value.begin(), value.end(), value.begin(), [](wchar_t c) { return std::towlower(c); });
    return value;
}
HANDLE findUi(const std::wstring& executable, DWORD session) {
    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return nullptr;
    PROCESSENTRY32W entry{}; entry.dwSize = sizeof(entry);
    HANDLE found = nullptr;
    if (Process32FirstW(snapshot,&entry)) do {
        if (_wcsicmp(entry.szExeFile,L"FocusGuard.exe") != 0) continue;
        DWORD actualSession = 0;
        if (!ProcessIdToSessionId(entry.th32ProcessID,&actualSession) || actualSession != session) continue;
        const HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,FALSE,entry.th32ProcessID);
        if (!process) continue;
        std::wstring path(32768,L'\0'); DWORD length = static_cast<DWORD>(path.size());
        if (QueryFullProcessImageNameW(process,0,path.data(),&length)) {
            path.resize(length);
            if (lowercase(path) == lowercase(executable)) { found = process; break; }
        }
        CloseHandle(process);
    } while (Process32NextW(snapshot,&entry));
    CloseHandle(snapshot);
    return found;
}
HANDLE launchUi(const std::wstring& executable, bool minimized) {
    if (!std::filesystem::is_regular_file(executable)) return nullptr;
    std::wstring arguments = L"\"" + executable + L"\" --startup " + (minimized ? L"--minimized" : L"--visible");
    STARTUPINFOW startup{}; startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESHOWWINDOW; startup.wShowWindow = minimized ? SW_HIDE : SW_SHOWNORMAL;
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(executable.c_str(),arguments.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,
                        nullptr,fg::executableDirectory().c_str(),&startup,&process)) return nullptr;
    CloseHandle(process.hThread);
    return process.hProcess;
}
fg::Json collectTitles() {
    std::map<DWORD,std::string> titles;
    EnumWindows([](HWND window, LPARAM data) -> BOOL {
        if (!IsWindowVisible(window)) return TRUE;
        const int length = GetWindowTextLengthW(window);
        if (length <= 0 || length > 4096) return TRUE;
        std::wstring title(length + 1,L'\0');
        title.resize(GetWindowTextW(window,title.data(),length + 1));
        DWORD pid = 0; GetWindowThreadProcessId(window,&pid);
        auto& entry = (*reinterpret_cast<std::map<DWORD,std::string>*>(data))[pid];
        if (entry.size() < 8192) entry += fg::narrowLossy(title) + "\n";
        return TRUE;
    },reinterpret_cast<LPARAM>(&titles));
    fg::Json observations = fg::Json::array();
    for (const auto& [pid,title] : titles) observations.push_back({{"pid",pid},{"title",title}});
    return observations;
}
}

int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int) {
    const std::wstring mutexName = std::wstring(fg::MutexName) + L"Helper";
    HANDLE mutex = CreateMutexW(nullptr,FALSE,mutexName.c_str());
    if (!mutex || GetLastError() == ERROR_ALREADY_EXISTS) { if (mutex) CloseHandle(mutex); return 0; }
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(),&session) || session == 0) { CloseHandle(mutex); return 1; }
    const std::wstring executable = (fg::executableDirectory() / L"FocusGuard.exe").wstring();
    Sleep(1000); // Allow the separate login Run entry to create the UI first.
    const fg::ImageIdentity image = fg::currentImageIdentity();
    HANDLE ui = findUi(executable,session);
    bool observedUi = ui != nullptr;
    bool preferencesKnown = false, startWithWindows = false, startMinimized = true;
    auto preferenceRefresh = std::chrono::steady_clock::time_point{};
    bool intentionalExit = false;
    unsigned failures = 0;
    fg::Client client;
    for (;;) {
        DWORD uninstalling=0,bytes=sizeof(uninstalling);
        if(RegGetValueW(HKEY_LOCAL_MACHINE,fg::RegistryRoot,L"UninstallPending",RRF_RT_REG_DWORD,nullptr,&uninstalling,&bytes)==ERROR_SUCCESS && uninstalling) {
            if(ui)CloseHandle(ui);CloseHandle(mutex);return 0;
        }
        // After an upgrade replaces this program, exit so the watchdog starts the new one.
        if(fg::imageReplacedAndSettled(image)) { if(ui)CloseHandle(ui); CloseHandle(mutex); return 0; }
        const auto now = std::chrono::steady_clock::now();
        if(now - preferenceRefresh >= std::chrono::seconds(preferencesKnown ? 30 : 5)) {
            preferenceRefresh = now;
            try {
                const auto snapshot = client.call("snapshot");
                if(snapshot.value("ok",false)) {
                    const auto settings = snapshot.value("settings",fg::Json::object());
                    startWithWindows = settings.value("general.start_with_windows",std::string("true")) == "true";
                    startMinimized = settings.value("general.start_minimized",std::string("true")) == "true";
                    preferencesKnown = true;
                }
            } catch (...) {}
        }
        try { client.call("app.windows",{{"windows",collectTitles()}}); } catch (...) {}
        if (ui && WaitForSingleObject(ui,0) == WAIT_OBJECT_0) {
            DWORD exitCode = 0;
            const BOOL read = GetExitCodeProcess(ui,&exitCode);
            CloseHandle(ui); ui = nullptr;
            // A clean native Exit is respected; the helper remains for title observation.
            intentionalExit = read && exitCode == 0;
            if (!intentionalExit) ++failures;
        }
        if (!ui) {
            ui = findUi(executable,session);
            if (ui) { intentionalExit = false; failures = 0; observedUi = true; }
            // Observe titles regardless of startup preference. Only restart a UI
            // that was already running or start one when the user enabled login startup.
            else if (preferencesKnown && !intentionalExit && failures < 5 && (startWithWindows || observedUi)) {
                ui = launchUi(executable,startMinimized);
                if(ui) observedUi = true;
                if (!ui) ++failures;
            }
        }
        Sleep(failures ? 1500 : 500);
    }
}
