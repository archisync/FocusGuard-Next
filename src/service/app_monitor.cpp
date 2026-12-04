#include "app_monitor.h"
#include "app_safety.h"
#include "client.h"
#include "policy.h"
#include <windows.h>
#include <tlhelp32.h>
#include <wbemidl.h>
#include <appmodel.h>
#include <shlobj.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cwctype>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

namespace fg {
namespace {
struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE h = nullptr) : value(h) {}
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle&) = delete;
    operator HANDLE() const { return value; }
};
std::wstring canonicalPath(const std::wstring& path) {
    Handle file(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                           nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr));
    if(file.value==INVALID_HANDLE_VALUE)return {};
    std::wstring final(32768,L'\0');
    const auto length=GetFinalPathNameByHandleW(file,final.data(),static_cast<DWORD>(final.size()),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(!length||length>=final.size())return {};
    final.resize(length);
    if(final.starts_with(L"\\\\?\\"))final.erase(0,4);
    return final;
}
bool protectedImage(const std::wstring& path,const std::string& packageFamily) {
    struct Roots {
        std::wstring app,windows,programFiles,programData;
        Roots():app(canonicalPath(executableDirectory().wstring())) {
            wchar_t buffer[MAX_PATH]{};
            if(GetWindowsDirectoryW(buffer,MAX_PATH))windows=canonicalPath(buffer);
            auto known=[](REFKNOWNFOLDERID id){PWSTR value=nullptr;std::wstring result;
                if(SUCCEEDED(SHGetKnownFolderPath(id,KF_FLAG_DEFAULT,nullptr,&value))){result=canonicalPath(value);CoTaskMemFree(value);}return result;};
            programFiles=known(FOLDERID_ProgramFiles);programData=known(FOLDERID_ProgramData);
        }
    };
    static const Roots roots;
    std::wstring family;try{family=widen(packageFamily);}catch(...){}
    return protectedAppImagePath(canonicalPath(path),roots.app,roots.windows,roots.programFiles,roots.programData,family);
}
std::wstring processPath(HANDLE process) {
    std::wstring path(32768, L'\0');
    DWORD size = static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(process, 0, path.data(), &size)) return {};
    path.resize(size);
    return path;
}
ULONGLONG born(HANDLE process) {
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(process, &creation, &exit, &kernel, &user)) return 0;
    ULARGE_INTEGER n{}; n.LowPart = creation.dwLowDateTime; n.HighPart = creation.dwHighDateTime;
    return n.QuadPart;
}
std::string packageFamily(HANDLE process);
bool safeProcess(HANDLE process, DWORD pid, DWORD expectedSession, const std::wstring& path) {
    DWORD session = 0;
    if (pid <= 4 || pid == GetCurrentProcessId() || !ProcessIdToSessionId(pid, &session) ||
        session == 0 || session != expectedSession || path.empty()) return false;
    if (protectedImage(path, packageFamily(process))) return false;
    BOOL critical = FALSE;
    if (!IsProcessCritical(process, &critical) || critical) return false;
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &rawToken)) return false;
    Handle token(rawToken);
    DWORD length = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &length);
    std::vector<BYTE> buffer(length);
    if (!length || !GetTokenInformation(token, TokenUser, buffer.data(), length, &length)) return false;
    const auto sid = reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid;
    return !IsWellKnownSid(sid, WinLocalSystemSid) && !IsWellKnownSid(sid, WinLocalServiceSid) &&
           !IsWellKnownSid(sid, WinNetworkServiceSid);
}
std::string packageFamily(HANDLE process) {
    UINT32 length = 0;
    if (GetPackageFamilyName(process, &length, nullptr) != ERROR_INSUFFICIENT_BUFFER) return {};
    std::wstring value(length, L'\0');
    if (GetPackageFamilyName(process, &length, value.data()) != ERROR_SUCCESS) return {};
    if (!value.empty() && value.back() == L'\0') value.pop_back();
    return narrowLossy(value);
}
class StartSink final : public IWbemObjectSink {
    std::atomic<ULONG> refs_{1};
    HANDLE wake_;
    std::atomic<bool>* active_;
public:
    StartSink(HANDLE wake, std::atomic<bool>* active) : wake_(wake), active_(active) {}
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override { auto refs = --refs_; if (!refs) delete this; return refs; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id, void** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        if (id == IID_IUnknown || id == IID_IWbemObjectSink) { *result = this; AddRef(); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT STDMETHODCALLTYPE Indicate(LONG, IWbemClassObject**) override { SetEvent(wake_); return WBEM_S_NO_ERROR; }
    HRESULT STDMETHODCALLTYPE SetStatus(LONG flags, HRESULT, BSTR, IWbemClassObject*) override {
        if (flags == WBEM_STATUS_COMPLETE) active_->store(false);
        return WBEM_S_NO_ERROR;
    }
};
struct Process { DWORD pid, parent, session; ULONGLONG created; std::wstring name, path; std::string pfn; };
}

struct AppMonitor::Impl {
    std::atomic<bool> running{false}, wmi{false};
    // 0: WMI with a periodic reconciliation scan, 1: polling, 2: both.
    std::atomic<int> detection{0};
    std::atomic<DWORD> pollingMs{500};
    std::atomic<bool> killChildren{true};
    std::atomic<std::uint64_t> kills{0}, denied{0};
    std::thread worker;
    Handle wake{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    Decide decide;
    Record record;
    mutable std::mutex mutex;
    struct Titles { std::string title; DWORD session; ULONGLONG expires; };
    std::map<DWORD, Titles> titles;
    std::string lastError;

    void scan() {
        Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        if (snapshot.value == INVALID_HANDLE_VALUE) return;
        std::vector<Process> processes;
        PROCESSENTRY32W entry{}; entry.dwSize = sizeof(entry);
        if (!Process32FirstW(snapshot, &entry)) return;
        do {
            DWORD session = 0;
            if (entry.th32ProcessID<=4 || !ProcessIdToSessionId(entry.th32ProcessID, &session) || !session) continue;
            Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID));
            if (!process.value) continue;
            auto path = processPath(process);
            if (!safeProcess(process, entry.th32ProcessID, session, path)) continue;
            const auto created = born(process);
            if (!created) continue;
            processes.push_back({entry.th32ProcessID,entry.th32ParentProcessID,session,created,
                                 entry.szExeFile,std::move(path),packageFamily(process)});
        } while (Process32NextW(snapshot, &entry));

        std::map<DWORD, std::string> windowTitles;
        EnumWindows([](HWND window, LPARAM context) -> BOOL {
            if (!IsWindowVisible(window)) return TRUE;
            DWORD pid = 0; GetWindowThreadProcessId(window, &pid);
            const int size = GetWindowTextLengthW(window);
            if (size <= 0 || size > 4096) return TRUE;
            std::wstring value(size + 1, L'\0');
            value.resize(GetWindowTextW(window, value.data(), size + 1));
            (*reinterpret_cast<std::map<DWORD,std::string>*>(context))[pid] += narrowLossy(value) + "\n";
            return TRUE;
        }, reinterpret_cast<LPARAM>(&windowTitles));
        {
            std::scoped_lock lock(mutex);
            const auto now = GetTickCount64();
            for (auto it = titles.begin(); it != titles.end();) {
                if (it->second.expires < now) { it = titles.erase(it); continue; }
                DWORD session = 0;
                if (ProcessIdToSessionId(it->first, &session) && session == it->second.session)
                    windowTitles[it->first] = it->second.title;
                ++it;
            }
        }
        std::set<DWORD> terminated;
        for (const auto& root : processes) {
            if (terminated.contains(root.pid)) continue;
            const Json decision = decide(narrowLossy(root.name), narrowLossy(root.path), root.pfn, windowTitles[root.pid]);
            if (!decision.value("blocked", false)) continue;
            std::vector<const Process*> tree{&root};
            std::set<DWORD> descendants{root.pid};
            for (size_t i = 0; killChildren.load() && i < tree.size(); ++i) {
                for (const auto& candidate : processes)
                    if (candidate.parent == tree[i]->pid && candidate.session == root.session &&
                        candidate.created >= tree[i]->created && descendants.insert(candidate.pid).second)
                        tree.push_back(&candidate);
            }
            for (auto it = tree.rbegin(); it != tree.rend(); ++it) {
                const auto& target = **it;
                if (terminated.contains(target.pid)) continue;
                Handle process(OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, target.pid));
                if (!process.value || born(process) != target.created ||
                    !safeProcess(process, target.pid, target.session, processPath(process))) { ++denied; continue; }
                if (TerminateProcess(process, ERROR_ACCESS_DISABLED_BY_POLICY)) {
                    terminated.insert(target.pid); ++kills;
                    record(decision.value("profile_id", 0), "app", narrowLossy(target.name));
                } else ++denied;
            }
        }
    }

    void run() {
        const HRESULT initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        IWbemLocator* locator = nullptr;
        IWbemServices* services = nullptr;
        StartSink* sink = nullptr;
        auto disconnect = [&] {
            if (services && sink) services->CancelAsyncCall(sink);
            if (sink) { sink->Release(); sink = nullptr; }
            if (services) { services->Release(); services = nullptr; }
            if (locator) { locator->Release(); locator = nullptr; }
            wmi = false;
        };
        if (SUCCEEDED(initialized))
            CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                                 RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
        auto connect = [&] {
            disconnect();
            if (FAILED(initialized)) return;
            HRESULT result = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                               IID_IWbemLocator, reinterpret_cast<void**>(&locator));
            BSTR space = SysAllocString(L"ROOT\\CIMV2");
            if (SUCCEEDED(result)) result = locator->ConnectServer(space, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
            SysFreeString(space);
            if (SUCCEEDED(result)) result = CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE,
                nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
            if (SUCCEEDED(result)) {
                sink = new StartSink(wake, &wmi);
                BSTR language = SysAllocString(L"WQL"), query = SysAllocString(L"SELECT * FROM Win32_ProcessStartTrace");
                result = services->ExecNotificationQueryAsync(language, query, WBEM_FLAG_SEND_STATUS, nullptr, sink);
                SysFreeString(language); SysFreeString(query);
            }
            wmi = SUCCEEDED(result);
            std::scoped_lock lock(mutex);
            if (FAILED(result)) lastError = "WMI unavailable; configured polling remains active (" + std::to_string(result) + ").";
            else lastError.clear();
        };
        int previousMode = -1;
        ULONGLONG retryAt = 0;
        while (running) {
            const int mode = detection.load();
            const auto now = GetTickCount64();
            if (mode == 1 && previousMode != mode) disconnect();
            else if (mode != 1 && (previousMode == 1 || previousMode == -1 || (!wmi && now >= retryAt))) {
                connect(); retryAt = now + 60000;
            }
            previousMode = mode;
            try { scan(); }
            catch (const std::exception& error) { std::scoped_lock lock(mutex); lastError = error.what(); }
            // WMI-primary observes starts immediately and reconciles periodically.
            // Polling-primary and both use the selected polling interval. WMI
            // failure always falls back to that same interval.
            const DWORD interval = mode == 0 && wmi ? std::max<DWORD>(5000, pollingMs.load()) : pollingMs.load();
            WaitForSingleObject(wake, interval);
        }
        disconnect();
        if (SUCCEEDED(initialized)) CoUninitialize();
    }
};
AppMonitor::AppMonitor() : impl_(std::make_unique<Impl>()) {}
AppMonitor::~AppMonitor() { stop(); }
void AppMonitor::start(Decide decide, Record record) {
    stop();
    impl_->decide = std::move(decide); impl_->record = std::move(record); impl_->running = true;
    impl_->worker = std::thread([this] { impl_->run(); });
}
void AppMonitor::stop() {
    impl_->running = false; SetEvent(impl_->wake);
    if (impl_->worker.joinable()) impl_->worker.join();
}
void AppMonitor::configure(const Json& settings) {
    const auto mode = settings.value("app.detection_method", std::string("wmi_primary"));
    const int detection = mode == "polling_primary" ? 1 : mode == "both" ? 2 : 0;
    DWORD interval = 500;
    try { interval = static_cast<DWORD>(std::clamp(std::stoi(settings.value("app.polling_interval_ms", std::string("500"))), 100, 5000)); }
    catch (...) { }
    const bool children = settings.value("app.kill_child_processes", std::string("true")) == "true";
    const bool modeChanged = impl_->detection.exchange(detection) != detection;
    const bool intervalChanged = impl_->pollingMs.exchange(interval) != interval;
    const bool childrenChanged = impl_->killChildren.exchange(children) != children;
    if (modeChanged || intervalChanged || childrenChanged) SetEvent(impl_->wake);
}
void AppMonitor::setWindowTitles(const Json& windows, std::uint32_t sessionId) {
    if (!sessionId || !windows.is_array()) return;
    std::scoped_lock lock(impl_->mutex);
    const auto now = GetTickCount64();
    for (const auto& window : windows) {
        if (!window.is_object()) continue;
        const DWORD pid = window.value("pid", 0u);
        DWORD session = 0;
        if (!ProcessIdToSessionId(pid, &session) || session != sessionId) continue;
        auto title = window.value("title", std::string{});
        title = truncateUtf8(std::move(title), 8192);
        impl_->titles[pid] = {std::move(title),sessionId,now + 2500};
    }
    SetEvent(impl_->wake);
}
Json AppMonitor::status() const {
    std::scoped_lock lock(impl_->mutex);
    return {{"wmi_active",impl_->wmi.load()},{"polling_active",impl_->running.load()},
            {"app_detection_method",impl_->detection.load() == 1 ? "polling_primary" : impl_->detection.load() == 2 ? "both" : "wmi_primary"},
            {"app_polling_interval_ms",impl_->pollingMs.load()},{"app_kill_child_processes",impl_->killChildren.load()},
            {"kills_since_start",impl_->kills.load()},{"termination_failures",impl_->denied.load()},
            {"app_monitor_error",impl_->lastError}};
}
}
