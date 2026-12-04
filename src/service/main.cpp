#include "constants.h"
#include "client.h"
#include "wire.h"
#include "wfp.h"
#include "app_monitor.h"
#include "protection.h"
#include "auto_backup.h"
#include "browser_policy.h"
#include "browser_guard.h"
#include "policy.h"
#include <windows.h>
#include <fstream>
#include <mutex>
#include <thread>
#include <atomic>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <algorithm>
#include <map>

namespace {
using fg::Json;
SERVICE_STATUS_HANDLE statusHandle{};
SERVICE_STATUS serviceStatus{};
HANDLE stopEvent{};
std::atomic<bool> maintenance{false};
std::atomic<bool> removalCommitted{false};
std::atomic<bool> shutdownPending{false};
std::mutex engineMutex;
std::mutex enforcementMutex;
std::mutex browserEnforcementMutex;
fg::Engine* activeEngine=nullptr; // Access only while holding engineMutex.
std::atomic<int> maximumLogMb{10},minimumLogLevel{1};
std::atomic<bool> logTamper{true};
int numberSetting(const Json& settings,const char* key,int fallback,int low,int high) {
    try{return std::clamp(std::stoi(settings.value(key,std::to_string(fallback))),low,high);}catch(...){return fallback;}
}
void configureService(const Json& settings) {
    static std::string lastSettings;static ULONGLONG lastApplied=0;
    const auto serialized=settings.dump();
    if(serialized==lastSettings&&GetTickCount64()-lastApplied<30000)return;
    maximumLogMb=numberSetting(settings,"advanced.log_max_size_mb",10,1,100);
    const auto level=settings.value("advanced.log_level","info");
    minimumLogLevel=level=="error"?3:level=="warning"?2:level=="debug"?0:1;
    logTamper=settings.value("protection.log_tamper_attempts","true")!="false";
    fg::setMachineFlag(L"IpcTimeoutMs",numberSetting(settings,"advanced.ipc_timeout_ms",5000,1000,30000));
    HKEY key{};
    if(RegCreateKeyExW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",0,nullptr,0,KEY_SET_VALUE|KEY_WOW64_64KEY,nullptr,&key,nullptr)!=ERROR_SUCCESS)
        throw std::runtime_error("Cannot update Windows startup preference.");
    LSTATUS rc;
    if(settings.value("general.start_with_windows","true")!="false") {
        auto value=L"\""+(fg::executableDirectory()/L"FocusGuard.exe").wstring()+L"\" --startup";
        rc=RegSetValueExW(key,fg::InstallSubdir,0,REG_SZ,reinterpret_cast<const BYTE*>(value.c_str()),static_cast<DWORD>((value.size()+1)*sizeof(wchar_t)));
    }else rc=RegDeleteValueW(key,fg::InstallSubdir);
    RegCloseKey(key);
    if(rc!=ERROR_SUCCESS&&rc!=ERROR_FILE_NOT_FOUND)throw std::runtime_error("Cannot save Windows startup preference.");
    lastSettings=serialized;lastApplied=GetTickCount64();
}
Json browserSnapshot(const Json& snapshot) {
    Json result={{"ok",true},{"profiles",Json::array()},{"settings",Json::object()},{"categories",Json::array()},{"server_now",snapshot.value("evaluation_time",static_cast<std::int64_t>(std::time(nullptr)))}};
    for(const auto* key:{"hard_mode","locked","hard_remaining","hard_until","hard_indefinite","overrides"})if(snapshot.contains(key))result[key]=snapshot.at(key);
    result["presentation_editable"]=!snapshot.value("hard_mode",false)&&!snapshot.value("locked",false);
    // What the companion may offer. The engine re-checks every request.
    result["can_add_blocks"]=!snapshot.value("locked",false);
    for(const auto& p:snapshot.value("profiles",Json::array())){
        if(p.value("scheduled",false))result["presentation_editable"]=false;
        Json item=Json::object();for(const auto* key:{"id","name","color","is_active","scheduled","effective_active","remaining","website_rules"})if(p.contains(key))item[key]=p.at(key);
        result["profiles"].push_back(std::move(item));
    }
    result["rules_editable"]=result["presentation_editable"];
    const auto settings=snapshot.value("settings",Json::object());
    for(const auto& [key,value]:settings.items())if(key.starts_with("web."))result["settings"][key]=value;
    for(const auto& [name,domains]:fg::builtinCategories())result["categories"].push_back({{"name",name},{"domains",domains}});
    return result;
}
void status(DWORD state,DWORD error=0) {
    serviceStatus.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
    serviceStatus.dwCurrentState=state;
    serviceStatus.dwControlsAccepted=state==SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_TIMECHANGE : 0;
    serviceStatus.dwWin32ExitCode=error;
    serviceStatus.dwWaitHint=(state==SERVICE_START_PENDING || state==SERVICE_STOP_PENDING) ? 10000 : 0;
    serviceStatus.dwCheckPoint=serviceStatus.dwWaitHint ? 1 : 0;
    if(statusHandle)SetServiceStatus(statusHandle,&serviceStatus);
}
void logFile(const std::string& message,int severity=1) {
    if(severity==1)severity=message.find("error")!=std::string::npos||message.find("ERROR")!=std::string::npos?3:
        message.find("TAMPER")!=std::string::npos||message.find("CLOCK_CHANGED")!=std::string::npos?2:message.starts_with("DEBUG")?0:1;
    if(severity<minimumLogLevel.load())return;
    static std::mutex logMutex;std::scoped_lock guard(logMutex);
    try {
        const auto path=fg::dataDirectory()/L"focusguard.log";
        std::error_code ec;
        if(std::filesystem::file_size(path,ec)>static_cast<std::uintmax_t>(maximumLogMb.load())*1024*1024 && !ec) {
            for(int i=3;i>=1;--i){auto to=path;to+=L"."+std::to_wstring(i);auto from=path;if(i>1)from+=L"."+std::to_wstring(i-1);std::filesystem::remove(to,ec);if(std::filesystem::exists(from))std::filesystem::rename(from,to,ec);}
        }
        std::ofstream stream(path,std::ios::app); auto now=std::time(nullptr);std::tm t{};localtime_s(&t,&now);
        stream<<std::put_time(&t,"%Y-%m-%dT%H:%M:%S")<<" [SERVICE] "<<message<<"\n";
    } catch(...){}
}
void stopNamedService(const wchar_t* name) {
    auto scm=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);
    if(!scm)return;
    auto svc=OpenServiceW(scm,name,SERVICE_STOP);if(svc){SERVICE_STATUS s{};ControlService(svc,SERVICE_CONTROL_STOP,&s);CloseServiceHandle(svc);}CloseServiceHandle(scm);
}
DWORD WINAPI handler(DWORD control,DWORD,void*,void*) {
    if(control==SERVICE_CONTROL_STOP || control==SERVICE_CONTROL_SHUTDOWN) {
        // Serialize the final decision with every mutation. A new lock must not
        // become active between authorization and entering the stopping state.
        try {std::scoped_lock lock(engineMutex);
            if(control==SERVICE_CONTROL_STOP&&!removalCommitted&&activeEngine){const auto s=activeEngine->snapshot();if(s.value("hard_mode",false)||s.value("locked",false))return ERROR_ACCESS_DENIED;}
            shutdownPending=true;
        }catch(...){return ERROR_ACCESS_DENIED;}
        try {fg::setMachineFlag(L"ManualStop",1);}catch(...){}
        status(SERVICE_STOP_PENDING);SetEvent(stopEvent);
    }
    return NO_ERROR;
}
std::string productCode() {
    wchar_t buffer[80]{};DWORD size=sizeof(buffer);
    if(RegGetValueW(HKEY_LOCAL_MACHINE,fg::RegistryRoot,L"ProductCode",RRF_RT_REG_SZ,nullptr,buffer,&size)!=ERROR_SUCCESS)return {};
    std::wstring value(buffer);
    if(value.size()!=38 || value.front()!=L'{' || value.back()!=L'}')return {};
    for(std::size_t i=1;i+1<value.size();++i)if(!(iswxdigit(value[i]) || value[i]==L'-'))return {};
    return fg::narrow(value);
}
struct Child {
    PROCESS_INFORMATION pi{};
    HANDLE job{};
    Child(){job=CreateJobObjectW(nullptr,nullptr);if(job){JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};info.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;SetInformationJobObject(job,JobObjectExtendedLimitInformation,&info,sizeof(info));}}
    bool running()const{return pi.hProcess && WaitForSingleObject(pi.hProcess,0)==WAIT_TIMEOUT;}
    void tick(){if(running())return;if(pi.hProcess){CloseHandle(pi.hProcess);pi={};}auto exe=fg::executableDirectory()/L"FocusGuardProxy.exe";auto cmd=L"\""+exe.wstring()+L"\"";STARTUPINFOW si{};si.cb=sizeof(si);if(CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW | CREATE_SUSPENDED,nullptr,exe.parent_path().c_str(),&si,&pi)){if(job)AssignProcessToJobObject(job,pi.hProcess);ResumeThread(pi.hThread);CloseHandle(pi.hThread);pi.hThread=nullptr;}}
    void stop(){if(running())TerminateProcess(pi.hProcess,0);if(pi.hProcess){WaitForSingleObject(pi.hProcess,3000);CloseHandle(pi.hProcess);pi={};}}
    ~Child(){stop();if(job)CloseHandle(job);}
};
// Some endpoints accept reports only from one installed FocusGuard program. The
// pipe DACL admits any process of the owner, so verify the actual client image.
bool installedCaller(DWORD clientPid,const wchar_t* program) {
    HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,clientPid);
    wchar_t path[32768]{};DWORD size=32768;
    const bool identified=process&&QueryFullProcessImageNameW(process,0,path,&size);
    if(process)CloseHandle(process);
    const auto expected=(fg::executableDirectory()/program).wstring();
    return identified&&_wcsicmp(path,expected.c_str())==0;
}
bool probeHttp() {
    // A process exists only if its listener reports ready; avoid blocking socket calls here.
    auto name=std::wstring(L"Local\\FocusGuardProxyReady")+(fg::TestBuild?L"Test":L"");
    HANDLE event=OpenEventW(SYNCHRONIZE,FALSE,name.c_str());if(!event)return false;
    bool ok=WaitForSingleObject(event,0)==WAIT_OBJECT_0;CloseHandle(event);return ok;
}
void run() {
    fg::initializeSecurity();
    fg::setMachineFlag(L"ManualStop",0);
    fg::setMachineFlag(L"UninstallPending",0);
    fg::Engine engine(fg::dataDirectory()/fg::DatabaseName);
    {std::scoped_lock lock(engineMutex);activeEngine=&engine;}
    fg::WfpEngine wfp;fg::AppMonitor apps;Child proxy;
    fg::BrowserPolicy browsers(fg::dataDirectory()/L"browser-policy.json");
    fg::BrowserGuard browserGuard;
    fg::AutomaticBackup backups(fg::dataDirectory()/L"Backups");
    std::atomic<ULONGLONG> browserLastSeen{0};
    std::mutex healthMutex;Json networkHealth=Json::object(),integrityHealth=Json::object();std::string protectionError;
    bool protectionApplied=false,lastHard=false;
    auto audit=[&](const std::string& event,const std::string& details){if(event.find("TAMPER")!=std::string::npos&&!logTamper)return;std::scoped_lock lock(engineMutex);engine.audit(event,details);logFile(event+": "+details);};
    {const auto initial=engine.snapshot();apps.configure(initial.at("settings"));configureService(initial.at("settings"));}
    apps.start([&](const std::string& name,const std::string& path,const std::string& pfn,const std::string& title){std::scoped_lock lock(engineMutex);return engine.decideApp(name,path,pfn,title);},[&](int id,const std::string& type,const std::string& target){std::scoped_lock lock(engineMutex);engine.recordBlock(id,type,target);});
    auto health=[&](){
        Json result;{std::scoped_lock lock(healthMutex);result=networkHealth;result.update(integrityHealth);result["protection_error"]=protectionError;}
        result.update(apps.status());result.update(browsers.status());result.update(backups.status());result["service_pid"]=GetCurrentProcessId();result["proxy_http"]=probeHttp();result["proxy_https"]=false;
        result["browser_guard"]=browserGuard.status();
        result["browser_companion_connected"]=browserLastSeen.load()!=0&&GetTickCount64()-browserLastSeen.load()<10000;
        result["db_ok"]=true;std::error_code ec;result["db_size"]=std::filesystem::file_size(fg::dataDirectory()/fg::DatabaseName,ec);if(ec)result["db_size"]=0;
        result["protection_status"]=fg::TestBuild?"File hardening disabled in test build":"Installation ACLs and file handles protect against edits, rename and deletion. Administrators with ownership/debug privileges or offline access can still bypass user-mode protection.";
        result["ipc_authenticated"]=true;result["db_encrypted"]=false;return result;
    };
    // Enforce restored locks before exposing a writable IPC endpoint.
    {Json initial;{std::scoped_lock lock(engineMutex);initial=engine.snapshot();}lastHard=initial.value("hard_mode",false)||initial.value("locked",false);
     try{fg::applyProtection(lastHard);protectionApplied=true;}catch(const std::exception& e){protectionError=e.what();}
     if(initial.at("settings").value("protection.integrity_check_on_start","true")!="false")integrityHealth=fg::verifyInstalledIntegrity();
     else integrityHealth={{"integrity_ok",nullptr},{"integrity_error","Startup integrity check is disabled."}};
     browserGuard.configure(initial);}
    std::mutex browserAuditMutex;Json browserAudits=Json::array();
    // Browser deadlines must not wait for DNS resolution or database exports.
    std::jthread browserThread([&](std::stop_token stop){
        while(!stop.stop_requested()&&WaitForSingleObject(stopEvent,250)==WAIT_TIMEOUT){
            try {std::scoped_lock gate(browserEnforcementMutex);if(removalCommitted||maintenance||shutdownPending)continue;
                browserGuard.tick([&](const Json& event){std::scoped_lock lock(browserAuditMutex);if(browserAudits.size()<128)browserAudits.push_back(event);});
            }catch(const std::exception& e){logFile(std::string("Browser guard error: ")+e.what(),3);}
        }
    });
    std::map<std::string,ULONGLONG> browserEvents;
    std::thread pipe([&](){
        try{fg::servePipe(stopEvent,[&](const std::string& command,const Json& args,DWORD session,DWORD clientPid,bool systemCaller)->Json{
            if(command=="ping")return {{"ok",true},{"service_pid",GetCurrentProcessId()}};
            if(command=="health")return {{"ok",true},{"health",health()}};
            if(command=="app.windows"){
                if(session==0)return {{"ok",false},{"error","Window reports require an interactive user session."}};
                // Reported titles override observed ones; another program could mask a title rule.
                if(!installedCaller(clientPid,L"FocusGuardHelper.exe"))return {{"ok",false},{"error","Only the installed FocusGuard helper may report window titles."}};
                apps.setWindowTitles(args.value("windows",Json::array()),session);return {{"ok",true}};
            }
            if(command=="snapshot"){Json result;{std::scoped_lock lock(engineMutex);result=engine.snapshot();}result["health"]=health();result["ok"]=true;return result;}
            if(command=="website.check"){std::scoped_lock lock(engineMutex);auto result=engine.decideWebsite(args.value("host",std::string{}));result["ok"]=true;return result;}
            if(command=="browser.snapshot"){browserLastSeen=GetTickCount64();std::scoped_lock lock(engineMutex);return browserSnapshot(engine.snapshot());}
            if(command=="browser.heartbeat") {
                if(!session)return {{"ok",false},{"error","Browser heartbeats require an interactive session."}};
                if(!installedCaller(clientPid,L"FocusGuardBrowserHost.exe"))return {{"ok",false},{"error","Only the installed native browser host may report extension health."}};
                if(!args.contains("private_allowed")||!args.at("private_allowed").is_boolean())return {{"ok",false},{"error","A verified private-browsing permission result is required."}};
                const auto browserPid=args.value("browser_pid",std::uint32_t(0));
                if(!browserGuard.heartbeat(browserPid,session,args.at("private_allowed").get<bool>(),args.value("instance_id",std::string{}),clientPid))
                    return {{"ok",false},{"error","Browser host ancestry or profile identity could not be verified."}};
                // Tell the companion why its browser is about to close. A profile
                // issue (for example a companion loaded from a copied folder) is
                // otherwise visible only in the desktop app.
                Json reply={{"ok",true}};
                const auto guard=browserGuard.status();
                if(guard.value("active",false))for(const auto& browser:guard.value("browsers",Json::array()))
                    if(browser.value("pid",std::uint32_t(0))==browserPid&&!browser.value("compliant",false)){
                        reply["compliant"]=false;reply["reason"]=browser.value("reason",std::string{});reply["remaining_seconds"]=browser.value("remaining_seconds",std::uint64_t(0));
                    }
                return reply;
            }
            if(command=="web.presentation") {std::scoped_lock lock(engineMutex);auto result=engine.decideWebsite(args.value("host",std::string{}));result["settings"]=browserSnapshot(engine.snapshot()).at("settings");result["ok"]=true;return result;}
            if(command=="website.blocked") {
                const auto host=fg::normalizeHost(args.value("host",std::string{}));
                if(host.empty()||host.size()>253)return {{"ok",false},{"error","A valid website host is required."}};
                std::scoped_lock lock(engineMutex);auto result=engine.decideWebsite(host);result["ok"]=true;
                if(result.value("blocked",false)) {
                    auto now=GetTickCount64();auto found=browserEvents.find(host);
                    if(found==browserEvents.end()||now-found->second>=1000){engine.recordBlock(result.value("profile_id",0),"website",host);browserEvents[host]=now;}
                    if(browserEvents.size()>4096)browserEvents.clear();
                }
                return result;
            }
            if(command=="backup.restore_auto") {
                if(maintenance||removalCommitted)return {{"ok",false},{"error","FocusGuard is stopping for maintenance."}};
                auto result=fg::AutomaticBackup::restore(fg::crypto::unhex(args.value("data",std::string{})),args.value("password",std::string{}),
                    [&](const std::string& archive,const std::string& key,const std::string& password)->Json{std::scoped_lock lock(engineMutex);if(maintenance||removalCommitted||shutdownPending)return {{"ok",false},{"error","FocusGuard is stopping for maintenance."}};return engine.importAutomaticBackup(archive,key,password);});
                if(result.value("ok",false))fg::setMachineFlag(L"UninstallAuthorizedUntil",0);return result;
            }
            if(command=="uninstall.prepare") {
                auto code=productCode();if(code.empty())return {{"ok",false},{"error","This copy has no registered MSI installation. Close it and remove the build folder manually."}};
                Json result;{std::scoped_lock lock(engineMutex);result=engine.dispatch("uninstall.authorize",args);}if(!result.value("ok",false))return result;
                fg::setMachineFlag(L"UninstallAuthorizedUntil",static_cast<DWORD>(std::time(nullptr)+120));
                result["product_code"]=code;return result;
            }
            if(command=="uninstall.validate" || command=="uninstall.commit") {
                // Commit releases protection and stops browser enforcement. Only the
                // elevated MSI deferred action (LocalSystem) may do that; otherwise an
                // unelevated owner process could disable enforcement without removal.
                if(command=="uninstall.commit"&&!systemCaller)return {{"ok",false},{"error","Only Windows Installer can commit FocusGuard removal. Use Installed apps to uninstall."}};
                std::scoped_lock lock(engineMutex,enforcementMutex,browserEnforcementMutex);
                const auto s=engine.snapshot();
                if(s.value("hard_mode",false))return {{"ok",false},{"error","Wait for Hard Mode to end before uninstalling or repairing."}};
                if(command=="uninstall.commit") {
                    // Commit under the same lock used for all mutations: no relock race.
                    browsers.clear();
                    fg::releaseProtection();
                    browserGuard.configure({{"profiles",Json::array()},{"settings",{{"web.blocking_enabled","false"}}}});
                    fg::setMachineFlag(L"UninstallAuthorizedUntil",0);
                    fg::setMachineFlag(L"ManualStop",1);fg::setMachineFlag(L"UninstallPending",1);
                    removalCommitted=true;
                    engine.audit("UNINSTALL_COMMITTED","Installer authorized; mutations disabled until removal or service restart.");
                }
                return {{"ok",true}};
            }
            if(command=="service.stop") {
                if constexpr(!fg::TestBuild)return {{"ok",false},{"error","Stop All is available only in the test build."}};
                { std::scoped_lock lock(engineMutex);auto snapshot=engine.snapshot();
                  if(snapshot.value("hard_mode",false) || snapshot.value("locked",false))return {{"ok",false},{"error","Stopping enforcement is unavailable while locked or in hard mode."}};
                  fg::setMachineFlag(L"ManualStop",1);maintenance=true; }
                return {{"ok",true}};
            }
            if(maintenance||removalCommitted)return {{"ok",false},{"error","FocusGuard is stopping for maintenance."}};
            std::scoped_lock lock(engineMutex);
            if(maintenance||removalCommitted||shutdownPending)return {{"ok",false},{"error","FocusGuard is stopping for maintenance."}};
            auto result=engine.dispatch(command,args);
            // A previously approved installer may not outlive a configuration change.
            if(result.value("ok",false) && command!="rule.test" && command!="stats.summary" && command!="password.verify" && !command.starts_with("export."))
                fg::setMachineFlag(L"UninstallAuthorizedUntil",0);
            return result;
        });}catch(const std::exception& e){logFile(std::string("IPC server error: ")+e.what());SetEvent(stopEvent);}
    });
    status(SERVICE_RUNNING);audit("SERVICE_RESTART","Core service started. No kernel redirect driver is installed.");
    auto lastTick=std::chrono::steady_clock::now()-std::chrono::seconds(30),lastProtection=lastTick;
    auto lastWall=std::time(nullptr);auto lastMono=std::chrono::steady_clock::now();
    try {
        while(WaitForSingleObject(stopEvent,500)==WAIT_TIMEOUT) {
            if(maintenance){stopNamedService(fg::WatchdogName);SetEvent(stopEvent);break;}
            std::unique_lock enforcement(enforcementMutex);
            if(removalCommitted)continue; // MSI StopServices performs the ordered shutdown.
            if(shutdownPending)continue;
            proxy.tick();
            auto now=std::chrono::steady_clock::now();
            if(now-lastTick>=std::chrono::seconds(2)) {
                Json snap;{std::scoped_lock lock(engineMutex);engine.tick();snap=engine.snapshot();}
                auto wall=std::time(nullptr);auto delta=wall-lastWall-std::chrono::duration_cast<std::chrono::seconds>(now-lastMono).count();
                if(delta>120 || delta< -120)audit("CLOCK_CHANGED",snap.value("clock_protected",false)?"Wall clock changed; protected timers continue from elapsed uptime.":"Wall clock changed; schedules were re-evaluated against local time.");
                lastWall=wall;lastMono=now;
                const auto settings=snap.value("settings",Json::object());
                configureService(settings);apps.configure(settings);
                {std::scoped_lock gate(browserEnforcementMutex);browserGuard.configure(snap);}
                wfp.setRules(snap);browsers.apply(snap);
                {auto events=wfp.drainBlocks();std::scoped_lock lock(engineMutex);for(const auto& event:events)engine.recordBlock(event.value("profile_id",0),"website",event.value("target",""));}
                {std::scoped_lock lock(healthMutex);networkHealth=wfp.status();}
                backups.tick(settings,[&](const std::string& password){std::scoped_lock lock(engineMutex);return engine.exportAutomaticBackup(password);},audit);
                { Json statistics;{std::scoped_lock lock(engineMutex);statistics=engine.dispatch("stats.summary",{{"hours",24},{"summary_only",true}});}
                  std::scoped_lock lock(healthMutex);networkHealth["kills_today"]=statistics.value("kills_today",0);networkHealth["website_blocks_today"]=statistics.value("website_blocks_today",0); }
                bool hard=snap.value("hard_mode",false)||snap.value("locked",false);
                if(hard)fg::setMachineFlag(L"UninstallAuthorizedUntil",0);
                if(!protectionApplied || hard!=lastHard || now-lastProtection>=std::chrono::seconds(numberSetting(settings,"protection.tamper_check_interval",30,1,300))) {
                    try {std::scoped_lock engineLock(engineMutex);const auto current=engine.snapshot();const bool currentHard=current.value("hard_mode",false)||current.value("locked",false);fg::applyProtection(currentHard);{std::scoped_lock lock(healthMutex);protectionError.clear();}protectionApplied=true;lastHard=currentHard;}
                    catch(const std::exception& e){{std::scoped_lock lock(healthMutex);protectionError=e.what();}audit("TAMPER_PROTECTION_ERROR",e.what());}
                    const auto checked=fg::verifyInstalledIntegrity();bool changed=false;
                    {std::scoped_lock lock(healthMutex);changed=integrityHealth.value("integrity_error","")!=checked.value("integrity_error","");integrityHealth=checked;}
                    if(changed&&!checked.value("integrity_ok",false))audit("TAMPER_INTEGRITY_ERROR",checked.value("integrity_error",""));
                    lastProtection=now;
                    logFile("DEBUG: protection refresh completed; active WFP filters="+std::to_string(networkHealth.value("filter_count",0)));
                }
                lastTick=now;
            }
            Json pending;{std::scoped_lock lock(browserAuditMutex);pending=std::move(browserAudits);browserAudits=Json::array();}
            for(const auto& event:pending)audit(event.value("terminated",false)?"BROWSER_CLOSED":"BROWSER_GUARD_WARNING",event.dump());
        }
    }catch(const std::exception& e){logFile(std::string("Service loop error: ")+e.what());SetEvent(stopEvent);}
    {std::scoped_lock lock(engineMutex);shutdownPending=true;}
    browserThread.request_stop();if(browserThread.joinable())browserThread.join();
    status(SERVICE_STOP_PENDING);apps.stop();proxy.stop();wfp.clear();SetEvent(stopEvent);if(pipe.joinable())pipe.join();
    {bool locked=false;{std::scoped_lock lock(engineMutex);const auto snap=engine.snapshot();locked=snap.value("hard_mode",false)||snap.value("locked",false);}
     if(maintenance||removalCommitted||!locked){try{browsers.clear();}catch(const std::exception& e){logFile(e.what());}}}
    audit("SERVICE_STOP","Service stopped; dynamic WFP filters released.");
    {std::scoped_lock lock(engineMutex);activeEngine=nullptr;}
}
void WINAPI serviceMain(DWORD,wchar_t**) {
    statusHandle=RegisterServiceCtrlHandlerExW(fg::ServiceName,handler,nullptr);if(!statusHandle)return;
    stopEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);status(SERVICE_START_PENDING);
    try{run();status(SERVICE_STOPPED);}catch(const std::exception& e){logFile(e.what());status(SERVICE_STOPPED,ERROR_SERVICE_SPECIFIC_ERROR);}
    if(stopEvent)CloseHandle(stopEvent);
}
int restartServices() {
    if constexpr(!fg::TestBuild)return ERROR_ACCESS_DENIED;
    try{fg::setMachineFlag(L"ManualStop",0);fg::setMachineFlag(L"UninstallPending",0);}catch(...){return ERROR_ACCESS_DENIED;}
    auto scm=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);if(!scm)return static_cast<int>(GetLastError());
    int error=0;
    for(auto name:{fg::ServiceName,fg::WatchdogName}){auto svc=OpenServiceW(scm,name,SERVICE_START);if(!svc){error=static_cast<int>(GetLastError());continue;}if(!StartServiceW(svc,0,nullptr) && GetLastError()!=ERROR_SERVICE_ALREADY_RUNNING)error=static_cast<int>(GetLastError());CloseServiceHandle(svc);}
    CloseServiceHandle(scm);return error;
}
}
int wmain(int argc,wchar_t** argv) {
    if(argc==2 && std::wstring(argv[1])==L"--restart-services")return restartServices();
    // Never install, enable blocking, or change machine policy from an accidental CLI launch.
    SERVICE_TABLE_ENTRYW table[]={{const_cast<LPWSTR>(fg::ServiceName),serviceMain},{nullptr,nullptr}};
    if(!StartServiceCtrlDispatcherW(table))return static_cast<int>(GetLastError());return 0;
}
