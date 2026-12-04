#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include "client.h"

namespace {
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
