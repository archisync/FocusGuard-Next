#include <windows.h>
#include <tlhelp32.h>
#include <wtsapi32.h>
#include <userenv.h>
#include "client.h"
#include "constants.h"
#include <algorithm>
#include <cwctype>
#include <string>

namespace {
SERVICE_STATUS_HANDLE statusHandle = nullptr;
HANDLE stopped = nullptr;
SERVICE_STATUS status{};
void report(DWORD state, DWORD error = ERROR_SUCCESS) {
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwWin32ExitCode = error;
    status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWaitHint = state == SERVICE_STOP_PENDING ? 10000 : 0;
    if (statusHandle) SetServiceStatus(statusHandle,&status);
}
DWORD WINAPI control(DWORD event,DWORD,void*,void*) {
    if (event == SERVICE_CONTROL_STOP || event == SERVICE_CONTROL_SHUTDOWN) {
        report(SERVICE_STOP_PENDING); SetEvent(stopped); return NO_ERROR;
    }
    if (event == SERVICE_CONTROL_INTERROGATE) { report(status.dwCurrentState); return NO_ERROR; }
    return ERROR_CALL_NOT_IMPLEMENTED;
}
bool suppressed() {
    for (const auto name : {L"ManualStop",L"Pending",L"UninstallPending"}) {
        DWORD value = 0, length = sizeof(value);
        if (RegGetValueW(HKEY_LOCAL_MACHINE,fg::RegistryRoot,name,RRF_RT_REG_DWORD,nullptr,&value,&length) == ERROR_SUCCESS && value) return true;
    }
    return false;
}
std::wstring lowercase(std::wstring value) {
    std::transform(value.begin(),value.end(),value.begin(),[](wchar_t c) { return std::towlower(c); }); return value;
}
bool helperRunning(DWORD session,const std::wstring& expected) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if (snapshot == INVALID_HANDLE_VALUE) return true; // Avoid duplicate launch when enumeration is unavailable.
    PROCESSENTRY32W entry{}; entry.dwSize = sizeof(entry);
    bool found = false;
    if (Process32FirstW(snapshot,&entry)) do {
        if (_wcsicmp(entry.szExeFile,L"FocusGuardHelper.exe") != 0) continue;
        DWORD actual = 0;
        if (!ProcessIdToSessionId(entry.th32ProcessID,&actual) || actual != session) continue;
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,entry.th32ProcessID);
        if (!process) continue;
        std::wstring path(32768,L'\0'); DWORD size = static_cast<DWORD>(path.size());
        if (QueryFullProcessImageNameW(process,0,path.data(),&size)) { path.resize(size); found = lowercase(path) == lowercase(expected); }
        CloseHandle(process);
        if (found) break;
    } while (Process32NextW(snapshot,&entry));
    CloseHandle(snapshot); return found;
}
void ensureHelper() {
    const DWORD session = WTSGetActiveConsoleSessionId();
    if (session == 0xffffffff || session == 0) return;
    const std::wstring executable = (fg::executableDirectory() / L"FocusGuardHelper.exe").wstring();
    if (!std::filesystem::is_regular_file(executable) || helperRunning(session,executable)) return;
    HANDLE token = nullptr;
    if (!WTSQueryUserToken(session,&token)) return;
    void* environment = nullptr;
    if (!CreateEnvironmentBlock(&environment,token,FALSE)) { CloseHandle(token); return; }
    STARTUPINFOW startup{}; startup.cb = sizeof(startup);
    startup.lpDesktop = const_cast<wchar_t*>(L"winsta0\\default");
    startup.dwFlags = STARTF_USESHOWWINDOW; startup.wShowWindow = SW_HIDE;
    std::wstring command = L"\"" + executable + L"\"";
    PROCESS_INFORMATION process{};
    if (CreateProcessAsUserW(token,executable.c_str(),command.data(),nullptr,nullptr,FALSE,
                            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,environment,
                            fg::executableDirectory().c_str(),&startup,&process)) {
        CloseHandle(process.hThread); CloseHandle(process.hProcess);
    }
    DestroyEnvironmentBlock(environment); CloseHandle(token);
}
void run() {
    SC_HANDLE manager = OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);
    bool attemptedRestart = false;
    DWORD intervalMs = 3000;
    ULONGLONG nextSettingsRead = 0;
    while (WaitForSingleObject(stopped,intervalMs) == WAIT_TIMEOUT) {
        if (suppressed()) continue;
        if (!manager) manager = OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);
        if (manager) {
            SC_HANDLE service = OpenServiceW(manager,fg::ServiceName,SERVICE_QUERY_STATUS | SERVICE_START);
            if (service) {
                SERVICE_STATUS_PROCESS current{}; DWORD size = 0;
                if (QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,reinterpret_cast<BYTE*>(&current),sizeof(current),&size) &&
                    current.dwCurrentState == SERVICE_STOPPED && (!fg::TestBuild || !attemptedRestart)) {
                    attemptedRestart = true;
                    StartServiceW(service,0,nullptr);
                }
                CloseServiceHandle(service);
            }
        }
        // Retain the last valid configuration when the service is restarting.
        // IPC has bounded I/O and is refreshed at most once every 30 seconds.
        if (GetTickCount64() >= nextSettingsRead) {
            nextSettingsRead = GetTickCount64() + 30000;
            try {
                const auto snapshot = fg::Client{}.call("snapshot");
                if (snapshot.value("ok",false)) {
                    const auto settings = snapshot.value("settings",fg::Json::object());
                    intervalMs = static_cast<DWORD>(std::clamp(std::stoi(settings.value("protection.watchdog_interval",std::string("3"))),1,60)) * 1000;
                }
            } catch (...) { }
        }
        // The helper reports window titles for title rules, so keep it running
        // regardless of the login-startup preference. The helper itself applies
        // that preference before opening the desktop window.
        if (!fg::TestBuild) ensureHelper();
    }
    if (manager) CloseServiceHandle(manager);
}
void WINAPI serviceMain(DWORD,LPWSTR*) {
    stopped = CreateEventW(nullptr,TRUE,FALSE,nullptr);
    statusHandle = RegisterServiceCtrlHandlerExW(fg::WatchdogName,control,nullptr);
    if (!statusHandle || !stopped) return;
    report(SERVICE_START_PENDING); report(SERVICE_RUNNING);
    run(); report(SERVICE_STOPPED); CloseHandle(stopped); stopped = nullptr;
}
}
int wmain() {
    SERVICE_TABLE_ENTRYW table[]{{const_cast<wchar_t*>(fg::WatchdogName),serviceMain},{nullptr,nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) return static_cast<int>(GetLastError());
    return 0;
}
