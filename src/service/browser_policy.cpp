#include "browser_policy.h"
#include "policy.h"
#include "client.h"
#include "constants.h"
#include <windows.h>
#include <algorithm>
#include <fstream>
#include <map>
#include <limits>
#include <mutex>
#include <set>
#include <stdexcept>
#include <windns.h>

namespace fg {
namespace {
bool hostName(const std::string& s) {
    return !s.empty() && s.size()<=253 && s.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-")==std::string::npos;
}
bool domainDecision(const Json& snapshot,const std::string& host) {
    if(snapshot.value("settings",Json::object()).value("web.blocking_enabled",std::string("true"))=="false")return false;
    const auto now=snapshot.value("evaluation_time",snapshot.value("server_now",static_cast<std::int64_t>(std::time(nullptr))));
    for(const auto& p:snapshot.value("profiles",Json::array())) {
        if(!p.value("effective_active",false))continue;
        bool overridden=false;
        if(!snapshot.value("hard_mode",false)&&!snapshot.value("locked",false))for(const auto& o:snapshot.value("overrides",Json::array()))
            if(o.value("expires_at",std::int64_t(0))>now && o.value("profile_id",0)==p.value("id",0) && (o.value("target_type","")=="profile" || (o.value("target_type","")=="website"&&normalizeHost(o.value("target",""))==host)))overridden=true;
        if(overridden)continue;
        bool blocked=false,allowed=false,allowOnly=false;
        for(const auto& r:p.value("website_rules",Json::array()))if(r.value("enabled",true)) {
            const bool allow=r.value("list","")=="allowlist";
            allowOnly=allowOnly||allow;
            if(websiteMatches(r.value("match",""),r.value("value",""),host)) {
                if(allow)allowed=true;else blocked=true;
            }
        }
        if((allowOnly||blocked)&&!allowed)return true;
    }
    return false;
}
struct Key { HKEY h=nullptr; ~Key(){if(h)RegCloseKey(h);} };
Json readValue(HKEY key,const std::wstring& name) {
    DWORD type=0,bytes=0;
    if(RegQueryValueExW(key,name.c_str(),nullptr,&type,nullptr,&bytes)!=ERROR_SUCCESS)return nullptr;
    if(type==REG_DWORD&&bytes==sizeof(DWORD)){DWORD v=0;RegQueryValueExW(key,name.c_str(),nullptr,nullptr,reinterpret_cast<BYTE*>(&v),&bytes);return v;}
    if(type==REG_SZ&&bytes<65536){std::wstring v(bytes/2+1,L'\0');if(RegQueryValueExW(key,name.c_str(),nullptr,nullptr,reinterpret_cast<BYTE*>(v.data()),&bytes)!=ERROR_SUCCESS)return nullptr;v.resize(wcsnlen(v.data(),v.size()));return narrow(v);}
    return {{"unsupported_registry_type",type}};
}
void writeValue(HKEY key,const std::wstring& name,const Json& value) {
    LSTATUS rc=ERROR_SUCCESS;
    if(value.is_null())rc=RegDeleteValueW(key,name.c_str());
    else if(value.is_number()){DWORD v=value.get<DWORD>();rc=RegSetValueExW(key,name.c_str(),0,REG_DWORD,reinterpret_cast<BYTE*>(&v),sizeof(v));}
    else if(value.is_string()){auto v=widen(value.get<std::string>());rc=RegSetValueExW(key,name.c_str(),0,REG_SZ,reinterpret_cast<const BYTE*>(v.c_str()),static_cast<DWORD>((v.size()+1)*sizeof(wchar_t)));}
    else throw std::runtime_error("An existing browser policy has an unsupported registry type; preserving it.");
    if(rc!=ERROR_SUCCESS&&rc!=ERROR_FILE_NOT_FOUND)throw std::runtime_error("Cannot update browser policy: "+std::to_string(rc));
}
void openKey(Key& key,const std::string& path) {
    if(RegCreateKeyExW(HKEY_LOCAL_MACHINE,widen(path).c_str(),0,nullptr,0,KEY_QUERY_VALUE|KEY_SET_VALUE|KEY_WOW64_64KEY,nullptr,&key.h,nullptr)!=ERROR_SUCCESS)
        throw std::runtime_error("The installed service cannot open the browser policy registry.");
}
struct PolicyGate {
    HANDLE handle=nullptr;
    PolicyGate(){
        handle=CreateMutexW(nullptr,FALSE,L"Global\\FocusGuardBrowserPolicies");
        const DWORD result=handle?WaitForSingleObject(handle,5000):WAIT_FAILED;
        if(result!=WAIT_OBJECT_0&&result!=WAIT_ABANDONED){if(handle)CloseHandle(handle);handle=nullptr;throw std::runtime_error("Browser policy update is busy.");}
    }
    ~PolicyGate(){if(handle){ReleaseMutex(handle);CloseHandle(handle);}}
    PolicyGate(const PolicyGate&)=delete;
};
bool journalRegistryValue(const Json& value) {
    if(value.is_null())return true;
    if(value.is_string()){const auto& text=value.get_ref<const std::string&>();return text.size()<=131072&&text.find('\0')==std::string::npos;}
    if(value.is_number_unsigned())return value.get<std::uint64_t>()<=std::numeric_limits<DWORD>::max();
    if(value.is_number_integer()){const auto n=value.get<std::int64_t>();return n>=0&&static_cast<std::uint64_t>(n)<=std::numeric_limits<DWORD>::max();}
    return false;
}
bool validOwnershipJournal(const Json& owned) {
    if(!owned.is_array()||owned.size()>4096)return false;
    std::set<std::pair<std::string,std::string>> identifiers;
    for(const auto& row:owned) {
        if(!row.is_object()||!row.contains("key")||!row.at("key").is_string()||!row.contains("name")||!row.at("name").is_string()||
           !row.contains("value")||!row.contains("before")||!journalRegistryValue(row.at("value"))||!journalRegistryValue(row.at("before")))return false;
        const auto key=row.at("key").get<std::string>(),name=row.at("name").get<std::string>();bool valid=false;
        for(const std::string root:{"SOFTWARE\\Policies\\Google\\Chrome","SOFTWARE\\Policies\\Microsoft\\Edge"}) {
            if((key==root+"\\URLBlocklist"||key==root+"\\URLAllowlist")&&name.size()<=4&&!name.empty()&&
               name.front()!='0'&&name.find_first_not_of("0123456789")==std::string::npos&&row.at("value").is_string()) {
                const auto slot=std::stoul(name);valid=slot>=1&&slot<=2000;
            } else if(key==root&&name==(root.ends_with("Edge")?"InPrivateModeAvailability":"IncognitoModeAvailability")&&
                      row.at("value").is_number_integer()&&row.at("value")==1)valid=true;
        }
        if(!valid||!identifiers.emplace(key,name).second)return false;
    }
    return true;
}
}

Json buildBrowserPlan(const Json& snapshot, bool preserveExternalBlocks) {
    std::set<std::string> boundaries,subtrees;
    int limited=0;
    bool allowOnly=false;
    const auto now=snapshot.value("evaluation_time",snapshot.value("server_now",static_cast<std::int64_t>(std::time(nullptr))));
    for(const auto& p:snapshot.value("profiles",Json::array()))if(p.value("effective_active",false)) {
        bool overridden=false;
        if(!snapshot.value("hard_mode",false)&&!snapshot.value("locked",false))for(const auto& o:snapshot.value("overrides",Json::array()))
            if(o.value("expires_at",std::int64_t(0))>now&&o.value("profile_id",0)==p.value("id",0)&&o.value("target_type","")=="profile")overridden=true;
        if(overridden)continue;
        for(const auto& r:p.value("website_rules",Json::array()))if(r.value("enabled",true)) {
            allowOnly=allowOnly||r.value("list","")=="allowlist";
            auto kind=r.value("match",""),value=r.value("value","");
            if(kind=="exact"||kind=="ip"||kind=="domain"){auto h=normalizeHost(value);if(hostName(h)){boundaries.insert(h);if(kind=="domain")subtrees.insert(h);}else ++limited;}
            else if(kind=="wildcard"&&value.starts_with("*.")) {auto h=normalizeHost(value.substr(2));if(hostName(h)){boundaries.insert(h);subtrees.insert(h);}else ++limited;}
            else if(kind=="category") {auto found=builtinCategories().find(value);if(found!=builtinCategories().end())for(const auto& h:found->second){boundaries.insert(h);subtrees.insert(h);}}
            else {++limited;for(const auto& [name,domains]:builtinCategories())for(const auto& h:domains)if(websiteMatches(kind,value,h))boundaries.insert(h);}
        }
    }
    for(const auto& o:snapshot.value("overrides",Json::array()))if(o.value("target_type","")=="website"){
        const auto h=normalizeHost(o.value("target",""));if(hostName(h))boundaries.insert(h);
    }
    // Domain-suffix regions form a tree. Evaluate the final block-wins decision
    // for each exact host and each open subtree, including allowlist boundaries.
    std::set<std::string> blocks,allows,hosts;
    // Scope deny-by-default to website schemes. A naked '*' would also deny
    // internal browser and companion pages needed to show the block screen.
    if(allowOnly){blocks.insert("http://*");blocks.insert("https://*");}
    for(const auto& h:boundaries) {
        const bool exact=domainDecision(snapshot,h);
        std::string representative="focusguard-policy-probe."+h;
        while(boundaries.contains(representative))representative="x."+representative;
        const bool children=domainDecision(snapshot,representative);
        bool covered=allowOnly;for(const auto& root:subtrees)if(h==root||h.ends_with("."+root)){covered=true;break;}
        if(covered){(children?blocks:allows).insert(h);(exact?blocks:allows).insert("."+h);}
        else if(exact)blocks.insert("."+h);
        if(exact)hosts.insert(h);
    }
    const auto settings=snapshot.value("settings",Json::object());
    const bool enabled=settings.value("web.blocking_enabled",std::string("true"))!="false";
    if(!enabled){blocks.clear();allows.clear();hosts.clear();}
    // Chromium resolves equal-host ties in favor of allow. Some combinations
    // (block the parent but allow every child) cannot be represented faithfully.
    // Keep exact blocked hosts in that case and let the companion handle patterns.
    auto compiledDecision=[&](const std::string& host){int best=-1;bool blocked=blocks.contains("https://*");
        for(const auto* entries:{&blocks,&allows})for(const auto& value:*entries){bool exact=value.starts_with('.');auto h=exact?value.substr(1):value;
            if(host==h||(!exact&&host.ends_with("."+h))){int score=static_cast<int>(h.size());if(score>best){best=score;blocked=entries==&blocks;}else if(score==best&&entries==&allows)blocked=false;}}
        return blocked;
    };
    // Regex and arbitrary wildcards cannot be represented by URL policies.
    // Broad managed denial would make their valid allow matches unusable, so
    // the companion's universal gate remains authoritative for those lists.
    bool faithful=!(allowOnly&&limited);for(const auto& h:boundaries)for(const auto& probe:{h,"focusguard-policy-probe."+h})
        if(compiledDecision(probe)!=domainDecision(snapshot,probe))faithful=false;
    // Our allow regions must never relax an independent administrator's block.
    // If those permits cannot be installed, keep only exact denied hosts. In
    // particular, never install an allow-only default deny with its permits
    // removed: that would also block every website the user explicitly allows.
    if(!faithful||(preserveExternalBlocks&&!allows.empty())){blocks.clear();allows.clear();for(const auto& h:hosts)blocks.insert("."+h);++limited;}
    if(blocks.size()+allows.size()>900)throw std::runtime_error("Browser policy exceeds 900 domain regions. Split large lists or use the browser companion.");
    return {{"blocks",blocks},{"allows",allows},{"hosts",hosts},{"limited_patterns",limited},{"allow_only",enabled&&allowOnly},
            {"incognito_disabled",enabled&&!blocks.empty()&&settings.value("web.block_incognito_extra",std::string("false"))=="true"},
            {"dns_enabled",settings.value("web.dns_block_enabled",std::string("true"))!="false"}};
}

std::string renderHostsSection(const std::string& original,const Json& hosts) {
    const std::string begin=TestBuild?"# BEGIN FocusGuard-Test managed hosts":"# BEGIN FocusGuard managed hosts";
    const std::string end=TestBuild?"# END FocusGuard-Test managed hosts":"# END FocusGuard managed hosts";
    std::string result=original;
    auto start=result.find(begin),finish=result.find(end);
    auto markerLine=[&](std::size_t position,std::size_t size){
        if(position==std::string::npos||(position&&result[position-1]!='\n'))return false;
        position+=size;if(position==result.size())return true;
        if(result[position]=='\r')++position;
        return position<result.size()&&result[position]=='\n';
    };
    if(start!=std::string::npos||finish!=std::string::npos){
        if(start==std::string::npos||finish==std::string::npos||finish<start||
           !markerLine(start,begin.size())||!markerLine(finish,end.size())||result.find(begin,start+begin.size())!=std::string::npos||result.find(end,finish+end.size())!=std::string::npos)
            throw std::runtime_error("The managed hosts section is malformed; preserving the hosts file.");
        finish+=end.size();if(finish<result.size()&&result[finish]=='\r')++finish;if(finish<result.size()&&result[finish]=='\n')++finish;
        result.erase(start,finish-start);
    }
    if(!hosts.empty()){
        if(!result.empty()&&!result.ends_with('\n'))result+="\r\n";
        result+=begin+"\r\n";
        for(const auto& entry:hosts){const auto h=entry.get<std::string>();if(!hostName(h))throw std::runtime_error("Invalid hostname for DNS fallback.");
            if(h.find_first_not_of("0123456789.")==std::string::npos)continue;
            result+="0.0.0.0 "+h+"\r\n:: "+h+"\r\n";}
        result+=end+"\r\n";
    }
    return result;
}

struct BrowserPolicy::Impl {
    std::filesystem::path journal;
    Json owned=Json::array(),health=Json::object();
    std::string lastPlan,lastExternalState,journalError;
    ULONGLONG lastApplied=0;
    mutable std::mutex mutex;
    explicit Impl(std::filesystem::path p):journal(std::move(p)){
        health={{"browser_policy_ready",false},{"browser_policy_journal_valid",true},{"browser_policy_error",""}};
        try {
            std::error_code ec;const bool exists=std::filesystem::exists(journal,ec);
            if(ec)throw std::runtime_error("Browser policy ownership journal cannot be inspected; preserving machine policy.");
            if(!exists)return;
            const auto attributes=GetFileAttributesW(journal.c_str());
            const auto size=std::filesystem::file_size(journal,ec);
            if(ec||size>8*1024*1024||attributes==INVALID_FILE_ATTRIBUTES||(attributes&FILE_ATTRIBUTE_REPARSE_POINT))
                throw std::runtime_error("Browser policy ownership journal is unreadable or redirected; preserving machine policy.");
            std::ifstream in(journal,std::ios::binary);
            if(!in)throw std::runtime_error("Browser policy ownership journal is unreadable; preserving machine policy.");
            const auto loaded=Json::parse(in);
            if(!validOwnershipJournal(loaded))throw std::runtime_error("Invalid browser policy ownership journal; preserving machine policy.");
            owned=loaded;
        } catch(const std::exception&) {
            owned=Json::array();journalError="Browser policy ownership journal is invalid or unreadable. Registry and hosts changes are paused to preserve existing policy. Repair the journal before uninstalling.";
            health["browser_policy_journal_valid"]=false;health["browser_policy_error"]=journalError;
        }
    }
    void save(){std::filesystem::create_directories(journal.parent_path());auto temp=journal;temp+=L".tmp";{std::ofstream out(temp,std::ios::binary|std::ios::trunc);out<<owned.dump(2);if(!out)throw std::runtime_error("Cannot save browser policy ownership.");}if(!MoveFileExW(temp.c_str(),journal.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))throw std::runtime_error("Cannot commit browser policy ownership.");}
    void restore(){
        Json retained=Json::array();
        for(const auto& row:owned){try{Key key;openKey(key,row.at("key").get<std::string>());auto name=widen(row.at("name").get<std::string>());if(readValue(key.h,name)==row.at("value"))writeValue(key.h,name,row.value("before",Json()));}catch(...){retained.push_back(row);}}
        owned=std::move(retained);save();
        if(!owned.empty())throw std::runtime_error("Some browser policies could not be restored; no new overlay was applied.");
    }
    void put(const std::string& path,const std::string& name,const Json& value){Key key;openKey(key,path);const auto before=readValue(key.h,widen(name));if(before.is_object())throw std::runtime_error("An existing browser policy has an unsupported type; preserving it.");owned.push_back({{"key",path},{"name",name},{"value",value},{"before",before}});save();writeValue(key.h,widen(name),value);}
    bool foreignList(const std::string& path){
        Key key;openKey(key,path);
        for(DWORD index=0;;++index){
            wchar_t name[16384]{};DWORD length=static_cast<DWORD>(std::size(name));
            const auto result=RegEnumValueW(key.h,index,name,&length,nullptr,nullptr,nullptr,nullptr);
            if(result==ERROR_NO_MORE_ITEMS)return false;
            if(result!=ERROR_SUCCESS)throw std::runtime_error("Cannot inspect existing browser policies: "+std::to_string(result));
            const auto current=readValue(key.h,name);bool ours=false;
            for(const auto& row:owned)if(row.at("key")==path&&row.at("name")==narrow(std::wstring(name,length))&&row.at("value")==current){ours=true;break;}
            if(!ours)return true;
        }
    }
    void list(const std::string& path,const Json& values){Key key;openKey(key,path);unsigned candidate=1;for(const auto& value:values){while(candidate<=2000&&!readValue(key.h,std::to_wstring(candidate)).is_null())++candidate;if(candidate>2000)throw std::runtime_error("Browser policy list has too many existing entries.");put(path,std::to_string(candidate++),value);}}
    void hosts(const Json& entries){
        wchar_t system[MAX_PATH]{};if(!GetSystemDirectoryW(system,MAX_PATH))throw std::runtime_error("Cannot locate the Windows hosts file.");
        const auto file=std::filesystem::path(system)/L"drivers"/L"etc"/L"hosts";
        std::error_code ec;if(std::filesystem::file_size(file,ec)>4*1024*1024&&!ec)throw std::runtime_error("The hosts file exceeds the supported size; preserving it.");
        if(GetFileAttributesW(file.c_str())!=INVALID_FILE_ATTRIBUTES&&(GetFileAttributesW(file.c_str())&FILE_ATTRIBUTE_REPARSE_POINT))throw std::runtime_error("The hosts file is redirected; preserving it.");
        std::ifstream in(file,std::ios::binary);if(!in&&std::filesystem::exists(file))throw std::runtime_error("Cannot read the Windows hosts file.");
        const std::string original{std::istreambuf_iterator<char>(in),std::istreambuf_iterator<char>()};const auto updated=renderHostsSection(original,entries);
        if(original==updated)return;
        auto temp=file;temp+=TestBuild?L".focusguard-test.tmp":L".focusguard.tmp";
        if(std::filesystem::exists(temp)&&(GetFileAttributesW(temp.c_str())&FILE_ATTRIBUTE_REPARSE_POINT))throw std::runtime_error("Hosts staging file is redirected.");
        {std::ofstream out(temp,std::ios::binary|std::ios::trunc);out<<updated;out.flush();if(!out)throw std::runtime_error("Cannot stage the DNS hosts fallback.");}
        const bool exists=std::filesystem::exists(file);
        if(!(exists?ReplaceFileW(file.c_str(),temp.c_str(),nullptr,0,nullptr,nullptr):MoveFileExW(temp.c_str(),file.c_str(),MOVEFILE_WRITE_THROUGH)))throw std::runtime_error("Cannot save the DNS hosts fallback: "+std::to_string(GetLastError()));
        // Cache invalidation is optional; the next resolver refresh still applies.
        if(auto dns=LoadLibraryW(L"dnsapi.dll")){using Flush=BOOL(WINAPI*)();auto flush=reinterpret_cast<Flush>(GetProcAddress(dns,"DnsFlushResolverCache"));if(flush)flush();FreeLibrary(dns);}
    }
};
BrowserPolicy::BrowserPolicy(std::filesystem::path journal):impl_(std::make_unique<Impl>(std::move(journal))){}
BrowserPolicy::~BrowserPolicy()=default; // Persist through a service crash/restart.
void BrowserPolicy::apply(const Json& snapshot){
    std::scoped_lock guard(impl_->mutex);
    if(!impl_->journalError.empty())return;
    try{
        const auto plan=buildBrowserPlan(snapshot);const auto serialized=plan.dump();
        if(serialized==impl_->lastPlan&&GetTickCount64()-impl_->lastApplied<10000)return;
        PolicyGate gate;
        Json external=Json::object();
        for(const std::string root:{"SOFTWARE\\Policies\\Google\\Chrome","SOFTWARE\\Policies\\Microsoft\\Edge"})
            external[root]={{"blocks",impl_->foreignList(root+"\\URLBlocklist")},{"allows",impl_->foreignList(root+"\\URLAllowlist")}};
        const auto externalState=external.dump();
        if(serialized==impl_->lastPlan&&externalState==impl_->lastExternalState){
            // Repair owned entries in place. Do not remove active blocks between refreshes.
            for(const auto& row:impl_->owned){Key key;openKey(key,row.at("key").get<std::string>());auto name=widen(row.at("name").get<std::string>());if(readValue(key.h,name)!=row.at("value"))writeValue(key.h,name,row.at("value"));}
            impl_->hosts(plan.at("dns_enabled").get<bool>()?plan.at("hosts"):Json::array());impl_->lastApplied=GetTickCount64();return;
        }
        impl_->restore();
        int conflicts=0,limited=plan.at("limited_patterns").get<int>();std::size_t domains=0;
        for(const std::string root:{"SOFTWARE\\Policies\\Google\\Chrome","SOFTWARE\\Policies\\Microsoft\\Edge"}){
            const bool externalBlocks=impl_->foreignList(root+"\\URLBlocklist");
            const bool externalAllows=impl_->foreignList(root+"\\URLAllowlist");
            if(externalBlocks||externalAllows)++conflicts;
            const auto browserPlan=externalBlocks?buildBrowserPlan(snapshot,true):plan;
            limited=std::max(limited,browserPlan.at("limited_patterns").get<int>());domains=std::max(domains,browserPlan.at("blocks").size());
            impl_->list(root+"\\URLBlocklist",browserPlan.at("blocks"));
            // Never relax another administrator's independent browser restrictions.
            if(!externalBlocks)impl_->list(root+"\\URLAllowlist",browserPlan.at("allows"));
            if(plan.at("incognito_disabled").get<bool>())impl_->put(root,root.ends_with("Edge")?"InPrivateModeAvailability":"IncognitoModeAvailability",1);
        }
        impl_->hosts(plan.at("dns_enabled").get<bool>()?plan.at("hosts"):Json::array());
        impl_->health={{"browser_policy_ready",true},{"browser_policy_domains",domains},
            {"browser_policy_journal_valid",true},
            {"browser_policy_limited_patterns",limited},{"browser_policy_conflicts",conflicts},
            {"browser_policy_error",""},{"browser_policy_scope","Chrome and Edge domain policies apply before VPN/proxy routing. Browser policy refresh can be delayed. Other browsers and arbitrary regex/CIDR patterns need the companion or IP enforcement."}};
        impl_->lastPlan=serialized;impl_->lastExternalState=externalState;impl_->lastApplied=GetTickCount64();
    }catch(const std::exception& e){impl_->health["browser_policy_ready"]=false;impl_->health["browser_policy_error"]=e.what();}
}
void BrowserPolicy::clear(){
    std::scoped_lock guard(impl_->mutex);
    if(!impl_->journalError.empty())throw std::runtime_error(impl_->journalError);
    PolicyGate gate;impl_->restore();impl_->hosts(Json::array());impl_->lastPlan.clear();
}
Json BrowserPolicy::status()const{std::scoped_lock guard(impl_->mutex);return impl_->health;}
}
