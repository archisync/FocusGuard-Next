#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <shellapi.h>
#include <iterator>
#include <string>
#include <vector>
#include "client.h"
#include "constants.h"

namespace {
std::wstring property(MSIHANDLE install, const wchar_t* name) {
    DWORD length = 0; wchar_t empty[1]{};
    if (MsiGetPropertyW(install, name, empty, &length) != ERROR_MORE_DATA) return {};
    std::wstring value(++length, L'\0');
    if (MsiGetPropertyW(install, name, value.data(), &length) != ERROR_SUCCESS) return {};
    value.resize(length); return value;
}
constexpr wchar_t VerificationFailure[] =
    L"FocusGuard could not verify whether Hard Mode is active. Ensure the matching FocusGuard Windows service is running and retry. "
    L"No FocusGuard password is required to uninstall when Hard Mode is inactive. Locked Mode and ordinary schedules do not prevent removal.";

UINT failure(MSIHANDLE install, const wchar_t* message) noexcept {
    if (const auto record = MsiCreateRecord(1)) {
        // Put service text in a field so brackets in that text are not parsed
        // as Windows Installer formatting placeholders.
        MsiRecordSetStringW(record, 0, L"[1]");
        MsiRecordSetStringW(record, 1, message);
        MsiProcessMessage(install, INSTALLMESSAGE_ERROR, record);
        MsiCloseHandle(record);
    }
    return ERROR_INSTALL_FAILURE;
}
UINT removalCheck(MSIHANDLE install, const char* command) noexcept {
    try {
        const auto result = fg::Client{}.call(command);
        if (result.value("ok", false)) return ERROR_SUCCESS;
        auto message = fg::widen(result.value("error", std::string{}));
        if (message.empty()) message = VerificationFailure;
        else if (result.value("offline", false)) message += L"\n\n" + std::wstring(VerificationFailure);
        return failure(install, message.c_str());
    } catch (...) {
        // Never let a C++ exception escape an MSI entry point. An unavailable
        // service is not evidence that Hard Mode ended and must not release ACLs.
        return failure(install, VerificationFailure);
    }
}
}

extern "C" __declspec(dllexport) UINT __stdcall AuthorizeRemoval(MSIHANDLE install) {
    return removalCheck(install, "uninstall.validate");
}
extern "C" __declspec(dllexport) UINT __stdcall PrepareRemoval(MSIHANDLE install) {
    return removalCheck(install, "uninstall.commit");
}

// Runs in the InstallUISequence after a successful ExecuteAction, so it is in the
// interactive client process: the user's own session and (for a normal double-click
// install) the user's unelevated token. Silent installs skip the UI sequence and are
// never prompted. Any failure here is ignored; the installation has already succeeded.
extern "C" __declspec(dllexport) UINT __stdcall OfferLaunch(MSIHANDLE install) {
    try {
        wchar_t folder[MAX_PATH * 2]{}; DWORD length = static_cast<DWORD>(std::size(folder));
        if (MsiGetPropertyW(install, L"INSTALLFOLDER", folder, &length) != ERROR_SUCCESS || !*folder) return ERROR_SUCCESS;
        std::wstring directory(folder);
        if (directory.back() != L'\\') directory += L'\\';
        const std::wstring executable = directory + L"FocusGuard.exe";
        if (GetFileAttributesW(executable.c_str()) == INVALID_FILE_ATTRIBUTES) return ERROR_SUCCESS;
        const std::wstring title = property(install, L"ProductName");
        const bool upgrade = !property(install, L"WIX_UPGRADE_DETECTED").empty();

        // An upgrade replaces FocusGuard.exe but leaves the running copy on the old
        // code. Versions from 1.1.23 restart themselves; close older copies here and
        // start the new version in their place, hidden if they were in the tray.
        std::vector<HWND> windows;
        for (HWND window = nullptr; windows.size() < 64 && (window = FindWindowExW(nullptr, window, fg::DesktopWindowClass, title.c_str())) != nullptr;)
            windows.push_back(window);
        const bool running = !windows.empty();
        bool restart = false, visible = false;
        for (const HWND window : windows) {
            if (GetPropW(window, fg::DesktopSelfRestartProperty)) continue;
            DWORD processId = 0; GetWindowThreadProcessId(window, &processId);
            const HANDLE process = processId ? OpenProcess(SYNCHRONIZE, FALSE, processId) : nullptr;
            visible = visible || IsWindowVisible(window);
            PostMessageW(window, WM_COMMAND, MAKEWPARAM(fg::DesktopExitCommand, 0), 0);
            if (process) {
                restart = WaitForSingleObject(process, 10000) == WAIT_OBJECT_0 || restart;
                CloseHandle(process);
            }
        }
        if (restart) {
            ShellExecuteW(nullptr, L"open", executable.c_str(), visible ? nullptr : L"--tray", directory.c_str(), visible ? SW_SHOWNORMAL : SW_HIDE);
            return ERROR_SUCCESS;
        }
        if (running) return ERROR_SUCCESS;

        int answer = IDYES;
        if (const auto record = MsiCreateRecord(1)) {
            MsiRecordSetStringW(record, 0, L"[1]");
            MsiRecordSetStringW(record, 1, upgrade ? L"FocusGuard has been updated. Open it now?"
                                                   : L"FocusGuard is installed. Open it now to set your password and create your first profile?");
            answer = MsiProcessMessage(install, static_cast<INSTALLMESSAGE>(INSTALLMESSAGE_USER | MB_YESNO | MB_ICONQUESTION), record);
            MsiCloseHandle(record);
        }
        if (answer == IDYES)
            ShellExecuteW(nullptr, L"open", executable.c_str(), nullptr, directory.c_str(), SW_SHOWNORMAL);
    } catch (...) {}
    return ERROR_SUCCESS;
}
