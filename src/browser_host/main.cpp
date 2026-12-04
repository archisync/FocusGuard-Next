#include "client.h"
#include "constants.h"
#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <map>
#include <set>
#include <cwctype>

namespace {
constexpr std::uint32_t MaximumInput = 16 * 1024;
constexpr std::uint32_t MaximumOutput = 1024 * 1024 - 1;
std::string launchingExtension;
std::string launchingFamily;
ULONGLONG creationTime(HANDLE process) {
    FILETIME created{},exited{},kernel{},user{};
    if(!GetProcessTimes(process,&created,&exited,&kernel,&user))return 0;
    ULARGE_INTEGER value{};value.LowPart=created.dwLowDateTime;value.HighPart=created.dwHighDateTime;return value.QuadPart;
}
fg::Json browserAncestor() {
    std::map<DWORD,DWORD> parents;
    const HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if(snapshot==INVALID_HANDLE_VALUE)return fg::Json::object();
    PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);
    if(Process32FirstW(snapshot,&entry))do{parents[entry.th32ProcessID]=entry.th32ParentProcessID;}while(Process32NextW(snapshot,&entry));
    CloseHandle(snapshot);
    DWORD current=GetCurrentProcessId(),session=0;
    if(!ProcessIdToSessionId(current,&session)||!session)return fg::Json::object();
    ULONGLONG childBorn=creationTime(GetCurrentProcess());
    fg::Json result=fg::Json::object();std::set<DWORD> seen;
    for(int depth=0;depth<24&&parents.contains(current);++depth) {
        current=parents.at(current);if(current<=4||!seen.insert(current).second)break;
        DWORD parentSession=0;if(!ProcessIdToSessionId(current,&parentSession)||parentSession!=session)break;
        HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,current);if(!process)break;
        const auto born=creationTime(process);std::wstring path(32768,L'\0');DWORD size=static_cast<DWORD>(path.size());
        const bool queried=QueryFullProcessImageNameW(process,0,path.data(),&size)!=FALSE;CloseHandle(process);
        if(!born||!childBorn||born>childBorn||!queried)break;
        childBorn=born;path.resize(size);auto name=std::filesystem::path(path).filename().wstring();
        std::transform(name.begin(),name.end(),name.begin(),[](wchar_t c){return std::towlower(c);});
        const std::string family=name==L"chrome.exe"||name==L"msedge.exe"?"chromium":name==L"firefox.exe"||name==L"librewolf.exe"?"firefox":"";
        if(!family.empty()) {
            if(family!=launchingFamily)return fg::Json::object();
            const std::string browser=name==L"chrome.exe"?"chrome":name==L"msedge.exe"?"edge":name==L"librewolf.exe"?"librewolf":"firefox";
            result={{"browser_pid",current},{"browser_created",born},{"browser_family",family},{"browser_name",browser}};
        }
    }
    return result;
}
bool readExact(HANDLE pipe,void* destination,DWORD size) {
    auto bytes = static_cast<BYTE*>(destination);
    while (size) {
        DWORD read = 0;
        if (!ReadFile(pipe,bytes,size,&read,nullptr) || !read) return false;
        bytes += read; size -= read;
    }
    return true;
}
bool writeExact(HANDLE pipe,const void* source,DWORD size) {
    auto bytes = static_cast<const BYTE*>(source);
    while (size) {
        DWORD written = 0;
        if (!WriteFile(pipe,bytes,size,&written,nullptr) || !written) return false;
        bytes += written; size -= written;
    }
    return true;
}
fg::Json handle(const fg::Json& request) {
    if (!request.is_object() || !request.value("command",fg::Json()).is_string())
        return {{"ok",false},{"error","Invalid browser request."}};
    const auto command = request["command"].get<std::string>();
    fg::Json args = fg::Json::object();
    static const std::set<std::string> allowed={"browser.snapshot","website.check","website.blocked","browser.heartbeat","web.presentation.save",
        "browser.rule.add","browser.rule.remove","browser.profile.activate","browser.profile.create"};
    if (!allowed.contains(command))
        return {{"ok",false},{"error","This command is unavailable to the browser companion."}};
    // Rule and profile actions map onto a fixed, website-only subset of the
    // desktop commands. The service applies the same Hard Mode, Locked Mode and
    // schedule restrictions as the desktop app: new block rules and activation
    // need unlocked settings; allow rules and removals need editable settings.
    const auto supplied=request.value("args",fg::Json::object());
    auto positiveId=[&](const char* field)->int {
        if(!supplied.is_object()||!supplied.contains(field)||!supplied.at(field).is_number_integer())return 0;
        const auto value=supplied.at(field).get<std::int64_t>();
        return value>0&&value<=0x7fffffff?static_cast<int>(value):0;
    };
    if(command=="browser.rule.add") {
        const int profile=positiveId("profile_id");
        if(!profile)return {{"ok",false},{"error","Choose a FocusGuard profile."}};
        const auto list=supplied.value("list",std::string{}),match=supplied.value("match",std::string{}),host=supplied.value("value",std::string{});
        if(list!="blocklist"&&list!="allowlist")return {{"ok",false},{"error","Choose a blocklist or allowlist rule."}};
        if(match!="exact"&&match!="domain")return {{"ok",false},{"error","Browser rules use an exact host or a whole domain."}};
        if(host.empty()||host.size()>253||host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")!=std::string::npos)
            return {{"ok",false},{"error","Send a plain hostname such as example.com."}};
        return fg::Client{}.call("rule.save",{{"target","website"},{"profile_id",profile},{"list",list},{"match",match},{"value",host},{"enabled",true},{"note","Added from the browser companion"}});
    }
    if(command=="browser.rule.remove") {
        const int rule=positiveId("rule_id");
        if(!rule)return {{"ok",false},{"error","Choose a website rule to remove."}};
        return fg::Client{}.call("rule.delete",{{"target","website"},{"id",rule}});
    }
    if(command=="browser.profile.activate") {
        const int profile=positiveId("profile_id");
        if(!profile)return {{"ok",false},{"error","Choose a FocusGuard profile."}};
        return fg::Client{}.call("profile.activate",{{"id",profile},{"active",true}}); // Never pauses a profile.
    }
    if(command=="browser.profile.create") {
        const auto name=supplied.is_object()?supplied.value("name",std::string{}):std::string{};
        if(name.empty()||name.size()>256||name.find_first_of(std::string("\r\n\t\0",4))!=std::string::npos||fg::widen(name).size()>64)
            return {{"ok",false},{"error","Profile names need 1 to 64 characters."}};
        return fg::Client{}.call("profile.save",{{"name",name},{"description","Created from the browser companion"}});
    }
    if(command=="browser.heartbeat") {
        const auto supplied=request.value("args",fg::Json::object());
        if(!supplied.is_object()||!supplied.value("private_allowed",fg::Json()).is_boolean())return {{"ok",false},{"error","Invalid browser heartbeat."}};
        const auto instance=supplied.value("instance_id",std::string{});
        if(instance.empty()||instance.size()>64||instance.find_first_not_of("0123456789abcdefABCDEF-")!=std::string::npos)return {{"ok",false},{"error","Invalid browser instance identifier."}};
        args=browserAncestor();
        if(args.empty())return {{"ok",false},{"error","A heartbeat requires a live supported browser ancestor."}};
        args["private_allowed"]=supplied["private_allowed"];
        args["instance_id"]=instance;args["extension_id"]=launchingExtension;
    } else if (command == "web.presentation.save") {
        const auto supplied=request.value("args",fg::Json::object());
        if(!supplied.is_object()||!supplied.contains("message")||!supplied.at("message").is_string())return {{"ok",false},{"error","A block-page message is required."}};
        const auto message=supplied.at("message").get<std::string>();
        if(message.size()>4000||message.find('\0')!=std::string::npos||fg::widen(message).size()>1000)return {{"ok",false},{"error","The block-page message must contain at most 1000 characters."}};
        args["message"]=message; // No other setting or command can pass through this endpoint.
    } else if (command != "browser.snapshot") {
        const auto supplied = request.value("args",fg::Json::object());
        if (!supplied.is_object()) return {{"ok",false},{"error","Invalid browser arguments."}};
        const auto host = supplied.value("host",std::string{});
        if (host.empty() || host.size() > 253 || host.find_first_of("/\\?#@ \r\n\t") != std::string::npos || host.find('\0') != std::string::npos)
            return {{"ok",false},{"error","Send a hostname without a URL path."}};
        args["host"] = host;
        if (command == "website.blocked") {
            const auto attempt = supplied.value("attempt_id",std::string{});
            if (attempt.size() > 128 || attempt.find_first_not_of("0123456789abcdefABCDEF-:") != std::string::npos)
                return {{"ok",false},{"error","Invalid navigation identifier."}};
            args["attempt_id"] = attempt;
        }
    }
    // The browser never receives an unrestricted command tunnel. Authentication
    // and current policy checks remain in the installed Windows service.
    return fg::Client{}.call(command,args);
}
}
int wmain(int argc,wchar_t** argv) {
    // IDs come from CMake (FOCUSGUARD_CHROME_ID_* and the optional FOCUSGUARD_CHROME_STORE_ID).
    const std::wstring expected = L"chrome-extension://" + fg::widen(FG_CHROME_EXTENSION_ID) + L"/";
    const std::string storeId = FG_CHROME_STORE_ID;
    const std::wstring storeOrigin = storeId.empty() ? std::wstring{} : L"chrome-extension://" + fg::widen(storeId) + L"/";
    const std::wstring firefoxId=fg::TestBuild?L"focusguard-test@focusguard.local":L"focusguardmain@focusguard.local";
    if(argc>=2&&argv[1]==expected) {
        launchingExtension=FG_CHROME_EXTENSION_ID;launchingFamily="chromium";
    } else if(argc>=2&&!storeOrigin.empty()&&argv[1]==storeOrigin) {
        launchingExtension=storeId;launchingFamily="chromium";
    } else if(argc>=3&&argv[2]==firefoxId) {
        const std::filesystem::path manifest(argv[1]);
        if(!manifest.is_absolute()||manifest.extension()!=L".json")return ERROR_ACCESS_DENIED;
        launchingExtension=fg::narrow(firefoxId);launchingFamily="firefox";
    } else return ERROR_ACCESS_DENIED;
    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE), output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (input == INVALID_HANDLE_VALUE || output == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    while (true) {
        std::uint32_t length = 0;
        if (!readExact(input,&length,sizeof(length))) return 0;
        if (!length || length > MaximumInput) return ERROR_INVALID_DATA;
        std::string bytes(length,'\0');
        if (!readExact(input,bytes.data(),length)) return 0;
        fg::Json reply;
        std::int64_t id = 0;
        try {
            const auto request = fg::Json::parse(bytes);
            if (!request.is_object() || !request.contains("id") || !request["id"].is_number_integer())
                throw std::runtime_error("Browser requests require an integer identifier.");
            id = request["id"].get<std::int64_t>();
            reply = handle(request);
        } catch (const std::exception& error) { reply = {{"ok",false},{"error",error.what()}}; }
        reply["id"] = id;
        auto encoded = reply.dump();
        if (encoded.size() > MaximumOutput) encoded = fg::Json{{"ok",false},{"id",id},{"error","Browser policy exceeds the native messaging size limit."}}.dump();
        length = static_cast<std::uint32_t>(encoded.size());
        if (!writeExact(output,&length,sizeof(length)) || !writeExact(output,encoded.data(),length)) return 0;
    }
}
