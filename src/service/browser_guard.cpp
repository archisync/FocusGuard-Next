#include "browser_guard.h"
#include "client.h"
#include "constants.h"
#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <wintrust.h>
#include <softpub.h>
#include <userenv.h>
#include <shlobj.h>
#include <shellapi.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <limits>
#include <mutex>
#include <set>
#include <sstream>

namespace fg {
namespace {
bool sameIdentity(const BrowserIdentity& a,const BrowserIdentity& b) {
    return a.pid==b.pid&&a.session==b.session&&a.created==b.created&&a.path==b.path;
}
bool validInstance(const std::string& id) {
    return id.size()>=16&&id.size()<=128&&std::all_of(id.begin(),id.end(),[](unsigned char c){return std::isalnum(c)||c=='-'||c=='_';});
}
std::uint64_t deadline(std::uint64_t from) {
    return from>std::numeric_limits<std::uint64_t>::max()-BrowserGuardState::GraceMs?
        std::numeric_limits<std::uint64_t>::max():from+BrowserGuardState::GraceMs;
}
}
bool browserGuardRequired(const Json& snapshot) {
    const auto settings=snapshot.value("settings",Json::object());
    if(settings.value("web.blocking_enabled",std::string("true"))=="false")return false;
    for(const auto& profile:snapshot.value("profiles",Json::array())) {
        if(!profile.value("effective_active",false))continue;
        // An allow list also restricts browsing: every unmatched website is
        // denied. Its companion requirement is identical to a block list's.
        for(const auto& rule:profile.value("website_rules",Json::array()))
            if(rule.value("enabled",true))return true;
    }
    return false;
}
std::string chromiumProfileIssue(const Json& preferences,const Json& securePreferences,const std::string& extensionId,const std::string& expectedPath) {
    auto find=[&](const Json& document)->const Json* {
        if(!document.is_object())return nullptr;
        const auto extensions=document.find("extensions");if(extensions==document.end()||!extensions->is_object())return nullptr;
        const auto settings=extensions->find("settings");if(settings==extensions->end()||!settings->is_object())return nullptr;
        const auto item=settings->find(extensionId);return item!=settings->end()&&item->is_object()?&*item:nullptr;
    };
    // Windows Chrome protects the extension settings in Secure Preferences.
    // Older Chromium versions stored them in Preferences instead.
    const Json* extension=find(securePreferences);if(!extension)extension=find(preferences);
    if(!extension)return "Companion is missing from a browser profile.";
    if(extension->contains("state")&&(!extension->at("state").is_number_integer()||extension->at("state")!=1))
        return "Companion is disabled in a browser profile.";
    if(extension->contains("disable_reasons")) {
        const auto& reasons=extension->at("disable_reasons");
        if((reasons.is_array()&&!reasons.empty())||(reasons.is_number_integer()&&reasons!=0)||(!reasons.is_array()&&!reasons.is_number_integer()))
            return "Companion is disabled in a browser profile.";
    }
    // Edge may omit both optional enabled-state fields. Their absence is not
    // evidence of a disabled extension. BrowserGuardState still requires a
    // fresh authenticated heartbeat for every observed profile before it can
    // report compliance; a preference entry alone never keeps a browser open.
    if(!extension->contains("incognito")||extension->at("incognito")!=true)
        return "Allow in incognito is required in this loaded browser profile.";
    if(extension->contains("withholding_permissions")&&(!extension->at("withholding_permissions").is_boolean()||extension->at("withholding_permissions")==true))
        return "Companion website access is restricted in a browser profile.";
    if(!expectedPath.empty()) {
        // Anyone can load an edited copy under this ID: the manifest carries the
        // public key. Only the installation folder is protected against edits.
        auto folder=[](const std::string& value) {
            auto path=widen(value);std::replace(path.begin(),path.end(),L'/',L'\\');
            std::transform(path.begin(),path.end(),path.begin(),[](wchar_t c){return std::towlower(c);});
            if(path.starts_with(L"\\\\?\\"))path.erase(0,4);
            while(!path.empty()&&path.back()==L'\\')path.pop_back();return path;
        };
        const auto loaded=extension->find("path");
        if(loaded==extension->end()||!loaded->is_string()||folder(loaded->get<std::string>())!=folder(expectedPath))
            return "Companion must be loaded from the installed FocusGuard browser-extension folder; copies cannot satisfy browser protection.";
    }
    return {};
}
std::string chromiumCompanionIssue(const Json& preferences,const Json& securePreferences,const std::string& extensionId,const std::string& expectedPath,const std::string& storeId) {
    auto installed=chromiumProfileIssue(preferences,securePreferences,extensionId,expectedPath);
    if(installed.empty()||storeId.empty()||storeId==extensionId)return installed;
    const Json* entry=nullptr;
    for(const Json* document:{&securePreferences,&preferences}) {
        if(entry||!document->is_object())continue;
        const auto extensions=document->find("extensions");if(extensions==document->end()||!extensions->is_object())continue;
        const auto settings=extensions->find("settings");if(settings==extensions->end()||!settings->is_object())continue;
        const auto item=settings->find(storeId);if(item!=settings->end()&&item->is_object())entry=&*item;
    }
    if(!entry)return installed;
    const auto fromStore=entry->find("from_webstore");
    if(fromStore==entry->end()||*fromStore!=true)
        return "The Chrome Web Store companion ID is loaded from outside the store; install it from the Chrome Web Store or load the installed FocusGuard folder.";
    return chromiumProfileIssue(preferences,securePreferences,storeId,{});
}
void BrowserGuardState::setActive(bool active,std::uint64_t now) {
    if(active==active_)return;
    active_=active;
    for(auto& [pid,entry]:entries_) {
        (void)pid;entry.firstSeen=now;entry.profileIssueSince=now;
        // An inactive period is not counted as a compliance failure. Runtime
        // reports must still resume within the fresh activation grace period.
        entry.instances.clear();
    }
}
void BrowserGuardState::observe(const std::vector<BrowserIdentity>& browsers,std::uint64_t now) {
    std::set<std::uint32_t> seen;
    for(const auto& browser:browsers) {
        if(browser.pid<=4||!browser.session||!browser.created||browser.path.empty())continue;
        seen.insert(browser.pid);
        auto found=entries_.find(browser.pid);
        if(found==entries_.end()||!sameIdentity(found->second.identity,browser)) {
            Entry entry;entry.identity=browser;entry.firstSeen=now;entry.profileIssueSince=now;
            entries_[browser.pid]=std::move(entry);
        } else {
            auto& entry=found->second;
            if(entry.identity.profileIssue.empty()&&!browser.profileIssue.empty())entry.profileIssueSince=now;
            entry.identity=browser;
        }
    }
    for(auto it=entries_.begin();it!=entries_.end();)if(!seen.contains(it->first))it=entries_.erase(it);else ++it;
}
bool BrowserGuardState::heartbeat(const BrowserIdentity& browser,bool privateAllowed,const std::string& instanceId,
                                  std::uint32_t hostPid,std::uint64_t now) {
    if(!browser.supported||!hostPid||!validInstance(instanceId))return false;
    auto found=entries_.find(browser.pid);
    if(found==entries_.end()||!sameIdentity(found->second.identity,browser))return false;
    auto& instances=found->second.instances;
    if(!instances.contains(instanceId)&&instances.size()>=128)return false;
    auto [item,inserted]=instances.try_emplace(instanceId);
    auto& instance=item->second;
    if(!privateAllowed&&(inserted||instance.privateAllowed))instance.deniedSince=now;
    instance.privateAllowed=privateAllowed;instance.lastSeen=now;instance.hostPid=hostPid;
    return true;
}
Json BrowserGuardState::describe(const Entry& entry,std::uint64_t now) const {
    const auto& identity=entry.identity;
    Json result={{"pid",identity.pid},{"session",identity.session},{"created",identity.created},{"path",identity.path},
        {"browser",identity.name},{"family",identity.family},{"supported",identity.supported},{"instances",entry.instances.size()},
        {"profile_issue",identity.profileIssue}};
    std::uint64_t due=std::numeric_limits<std::uint64_t>::max();std::string reason;
    auto earlier=[&](std::uint64_t candidate,const std::string& text){if(candidate<due){due=candidate;reason=text;}};
    if(!identity.supported)earlier(entry.firstSeen,identity.profileIssue.empty()?"Unsupported browser.":identity.profileIssue);
    else {
        if(entry.instances.empty())earlier(deadline(entry.firstSeen),"Install the companion and allow private browsing.");
        for(const auto& [id,instance]:entry.instances) {
            (void)id;
            if(!instance.privateAllowed)earlier(deadline(instance.deniedSince),"Allow the companion in incognito or private windows.");
            earlier(deadline(instance.lastSeen),"Companion heartbeat is missing from a browser profile.");
        }
        if(!identity.profileIssue.empty())earlier(deadline(entry.profileIssueSince),identity.profileIssue);
    }
    bool healthy=identity.supported&&!entry.instances.empty()&&identity.profileIssue.empty();
    for(const auto& [id,instance]:entry.instances){(void)id;if(!instance.privateAllowed||now>=instance.lastSeen+10000)healthy=false;}
    result["compliant"]=healthy;result["reason"]=healthy?std::string{}:reason;
    result["remaining_seconds"]=active_&&!healthy?static_cast<std::uint64_t>(due>now?(due-now+999)/1000:0):0;
    result["close_due"]=active_&&now>=due;
    return result;
}
Json BrowserGuardState::violations(std::uint64_t now) const {
    Json result=Json::array();if(!active_)return result;
    for(const auto& [pid,entry]:entries_){(void)pid;auto item=describe(entry,now);if(item.value("close_due",false))result.push_back(std::move(item));}
    return result;
}
Json BrowserGuardState::status(std::uint64_t now) const {
    Json browsers=Json::array();for(const auto& [pid,entry]:entries_){(void)pid;browsers.push_back(describe(entry,now));}
    return {{"active",active_},{"grace_seconds",30},{"browsers",std::move(browsers)},
        {"scope","Supported browsers require a companion and private-window access. Signed browser publishers are verified. Legacy unsigned LibreWolf requires an administrator-registered Program Files installation. Known unsupported browsers are closed while website blocking is active."},
        {"limitations","User-mode process inspection cannot identify every custom browser or stop administrators, modified operating systems or remote browsing. Every loaded Chromium profile must be configured; unused saved profiles do not close a configured browser."}};
}

namespace {
struct Handle {
    HANDLE value=nullptr;
    explicit Handle(HANDLE handle=nullptr):value(handle){}
    ~Handle(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
    Handle(const Handle&)=delete;
};
std::wstring lower(std::wstring value) {
    std::transform(value.begin(),value.end(),value.begin(),[](wchar_t c){return std::towlower(c);});return value;
}
}
std::vector<std::string> chromiumLoadedProfiles(const std::wstring& userDataDirectory,
    const std::vector<std::wstring>& openFilePaths,const std::vector<std::string>& profileNames) {
    auto normalized=[](std::wstring value) {
        std::replace(value.begin(),value.end(),L'/',L'\\');value=lower(std::move(value));
        if(value.starts_with(L"\\\\?\\"))value.erase(0,4);
        while(!value.empty()&&value.back()==L'\\')value.pop_back();return value;
    };
    const auto prefix=normalized(userDataDirectory)+L"\\";std::map<std::wstring,std::string> known;
    for(const auto& name:profileNames) {
        const auto wide=widen(name);
        if(!wide.empty()&&wide!=L"."&&wide!=L".."&&wide.find_first_of(L"/\\:")==std::wstring::npos)
            known[lower(wide)]=name;
    }
    std::set<std::string> loaded;
    for(const auto& file:openFilePaths) {
        const auto path=normalized(file);if(!path.starts_with(prefix))continue;
        const auto suffix=path.substr(prefix.size());const auto slash=suffix.find(L'\\');
        if(slash==std::wstring::npos)continue; // global data files are not profiles
        const auto found=known.find(suffix.substr(0,slash));if(found!=known.end())loaded.insert(found->second);
    }
    return {loaded.begin(),loaded.end()};
}
namespace {
std::wstring canonical(const std::wstring& path) {
    Handle file(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr));
    if(file.value!=INVALID_HANDLE_VALUE) {
        std::wstring value(32768,L'\0');const DWORD n=GetFinalPathNameByHandleW(file.value,value.data(),static_cast<DWORD>(value.size()),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
        if(n&&n<value.size()){value.resize(n);if(value.starts_with(L"\\\\?\\"))value.erase(0,4);return lower(value);}
    }
    std::error_code ec;auto value=std::filesystem::weakly_canonical(path,ec);return lower(ec?path:value.wstring());
}
std::wstring processPath(HANDLE process) {
    std::wstring path(32768,L'\0');DWORD count=static_cast<DWORD>(path.size());
    if(!QueryFullProcessImageNameW(process,0,path.data(),&count))return {};path.resize(count);return canonical(path);
}
std::uint64_t processBorn(HANDLE process) {
    FILETIME created{},exit{},kernel{},user{};if(!GetProcessTimes(process,&created,&exit,&kernel,&user))return 0;
    ULARGE_INTEGER value{};value.LowPart=created.dwLowDateTime;value.HighPart=created.dwHighDateTime;return value.QuadPart;
}
bool protectedName(const std::wstring& name) {
    static const std::set<std::wstring> names={L"system",L"registry",L"smss.exe",L"csrss.exe",L"wininit.exe",L"winlogon.exe",L"services.exe",L"lsass.exe",L"svchost.exe",L"dwm.exe",L"explorer.exe",L"userinit.exe",L"runtimebroker.exe",L"securityhealthservice.exe",L"msmpeng.exe",L"conhost.exe",L"dllhost.exe",L"msedgewebview2.exe"};
    return name.starts_with(L"focusguard")||names.contains(name);
}
bool safeProcess(HANDLE process,DWORD pid,DWORD session,const std::wstring& path,bool nativeHost=false) {
    DWORD actualSession=0;BOOL critical=FALSE;
    if(pid<=4||pid==GetCurrentProcessId()||!session||!ProcessIdToSessionId(pid,&actualSession)||actualSession!=session||
       path.empty()||(!nativeHost&&protectedName(lower(std::filesystem::path(path).filename().wstring())))||
       !IsProcessCritical(process,&critical)||critical)return false;
    HANDLE raw=nullptr;if(!OpenProcessToken(process,TOKEN_QUERY,&raw))return false;Handle token(raw);
    DWORD size=0;GetTokenInformation(token.value,TokenUser,nullptr,0,&size);if(!size||size>65536)return false;
    std::vector<BYTE> buffer(size);if(!GetTokenInformation(token.value,TokenUser,buffer.data(),size,&size))return false;
    auto sid=reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid;
    return !IsWellKnownSid(sid,WinLocalSystemSid)&&!IsWellKnownSid(sid,WinLocalServiceSid)&&!IsWellKnownSid(sid,WinNetworkServiceSid);
}
struct Version {std::wstring product,description,company,originalFilename,productVersion;};
Version readVersion(const std::wstring& path) {
    Version result;DWORD ignored=0;const DWORD size=GetFileVersionInfoSizeW(path.c_str(),&ignored);
    if(!size||size>4*1024*1024)return result;
    std::vector<BYTE> data(size);if(!GetFileVersionInfoW(path.c_str(),0,size,data.data()))return result;
    struct Translation {WORD language,codePage;};Translation* translations=nullptr;UINT length=0;
    std::vector<Translation> candidates{{0x409,0x4b0},{0x409,0x4e4}};
    if(VerQueryValueW(data.data(),L"\\VarFileInfo\\Translation",reinterpret_cast<void**>(&translations),&length))
        for(UINT i=0;i<length/sizeof(Translation)&&i<16;++i)candidates.push_back(translations[i]);
    auto field=[&](const wchar_t* key){for(auto translation:candidates){wchar_t query[128]{};swprintf_s(query,L"\\StringFileInfo\\%04x%04x\\%ls",translation.language,translation.codePage,key);wchar_t* value=nullptr;UINT count=0;
        if(VerQueryValueW(data.data(),query,reinterpret_cast<void**>(&value),&count)&&value&&count>1&&count<4096)return lower(std::wstring(value,count-1));}return std::wstring{};};
    result.product=field(L"ProductName");result.description=field(L"FileDescription");result.company=field(L"CompanyName");
    result.originalFilename=field(L"OriginalFilename");result.productVersion=field(L"ProductVersion");return result;
}
struct Signature {std::wstring publisher;bool absent=false;};
bool hasNoEmbeddedSignature(const std::wstring& path) {
    std::ifstream file(std::filesystem::path(path),std::ios::binary);IMAGE_DOS_HEADER dos{};
    if(!file.read(reinterpret_cast<char*>(&dos),sizeof(dos))||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<static_cast<LONG>(sizeof(dos))||dos.e_lfanew>16*1024*1024)return false;
    file.seekg(dos.e_lfanew);DWORD pe=0;IMAGE_FILE_HEADER header{};
    if(!file.read(reinterpret_cast<char*>(&pe),sizeof(pe))||pe!=IMAGE_NT_SIGNATURE||!file.read(reinterpret_cast<char*>(&header),sizeof(header))||header.SizeOfOptionalHeader>4096)return false;
    std::vector<char> optional(header.SizeOfOptionalHeader);
    if(optional.size()<sizeof(WORD)||!file.read(optional.data(),static_cast<std::streamsize>(optional.size())))return false;
    WORD magic=0;std::memcpy(&magic,optional.data(),sizeof(magic));IMAGE_DATA_DIRECTORY signature{};
    if(magic==IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if(optional.size()<sizeof(IMAGE_OPTIONAL_HEADER64))return false;IMAGE_OPTIONAL_HEADER64 value{};std::memcpy(&value,optional.data(),sizeof(value));
        if(value.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_SECURITY)return false;signature=value.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    } else if(magic==IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if(optional.size()<sizeof(IMAGE_OPTIONAL_HEADER32))return false;IMAGE_OPTIONAL_HEADER32 value{};std::memcpy(&value,optional.data(),sizeof(value));
        if(value.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_SECURITY)return false;signature=value.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    } else return false;
    return signature.VirtualAddress==0&&signature.Size==0;
}
Signature verifiedPublisher(const std::wstring& path) {
    WINTRUST_FILE_INFO file{};file.cbStruct=sizeof(file);file.pcwszFilePath=path.c_str();
    WINTRUST_DATA trust{};trust.cbStruct=sizeof(trust);trust.dwUIChoice=WTD_UI_NONE;trust.fdwRevocationChecks=WTD_REVOKE_NONE;
    trust.dwUnionChoice=WTD_CHOICE_FILE;trust.pFile=&file;trust.dwStateAction=WTD_STATEACTION_VERIFY;
    trust.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL|WTD_REVOCATION_CHECK_NONE;
    GUID action=WINTRUST_ACTION_GENERIC_VERIFY_V2;const LONG verdict=WinVerifyTrust(nullptr,&action,&trust);Signature result;
    // An invalid or untrusted embedded signature must never fall through to the
    // narrowly allowed unsigned LibreWolf installation case.
    result.absent=verdict==TRUST_E_NOSIGNATURE&&hasNoEmbeddedSignature(path);
    if(verdict==ERROR_SUCCESS) {
        auto provider=WTHelperProvDataFromStateData(trust.hWVTStateData);
        auto signer=provider?WTHelperGetProvSignerFromChain(provider,0,FALSE,0):nullptr;
        if(signer&&signer->csCertChain&&signer->pasCertChain&&signer->pasCertChain[0].pCert) {
            const auto certificate=signer->pasCertChain[0].pCert;
            DWORD count=CertGetNameStringW(certificate,CERT_NAME_SIMPLE_DISPLAY_TYPE,0,nullptr,nullptr,0);
            if(count>1&&count<4096){result.publisher.resize(count);CertGetNameStringW(certificate,CERT_NAME_SIMPLE_DISPLAY_TYPE,0,nullptr,result.publisher.data(),count);result.publisher.resize(count-1);result.publisher=lower(result.publisher);}
        }
    }
    trust.dwStateAction=WTD_STATEACTION_CLOSE;WinVerifyTrust(nullptr,&action,&trust);return result;
}
using Classification=BrowserClassification;
}
BrowserClassification classifyBrowserExecutable(const BrowserExecutable& executable) {
    const auto path=lower(widen(executable.path));
    const Version version{lower(widen(executable.product)),lower(widen(executable.description)),lower(widen(executable.company)),lower(widen(executable.originalFilename)),{}};
    const auto publisher=lower(widen(executable.publisher));
    Classification result;const auto filename=lower(std::filesystem::path(path).filename().wstring());
    if(protectedName(filename))return result;
    const auto metadata=version.product+L" "+version.description;
    static const std::set<std::wstring> known={L"chrome.exe",L"msedge.exe",L"firefox.exe",L"librewolf.exe",L"brave.exe",L"opera.exe",L"opera_gx.exe",L"vivaldi.exe",L"chromium.exe",L"waterfox.exe",L"palemoon.exe",L"floorp.exe",L"zen.exe",L"thorium.exe",L"mullvadbrowser.exe",L"seamonkey.exe",L"iexplore.exe",L"safari.exe",L"maxthon.exe",L"duckduckgo.exe",L"arc.exe",L"epic.exe",L"supermium.exe",L"mercury.exe",L"iron.exe"};
    // Product names are shared by updaters, crash reporters and PWA proxy hosts.
    // A Firefox substring in another app's native-host name is not a browser.
    // The original main-executable name also catches a renamed real browser.
    const bool mainExecutable=known.contains(version.originalFilename)||
        (known.contains(filename)&&(version.originalFilename.empty()||version.originalFilename==filename));
    static const std::array<const wchar_t*,6> helperHints={L"native messaging",L"native host",L"proxy host",L"crash reporter",L"updater",L"installer"};
    const bool helperDescription=std::any_of(helperHints.begin(),helperHints.end(),[&](auto hint){return version.description.find(hint)!=std::wstring::npos;});
    const bool browserDescription=(version.description.find(L"web browser")!=std::wstring::npos||version.description.find(L"internet browser")!=std::wstring::npos)&&!helperDescription;
    result.browser=mainExecutable||browserDescription;
    if(!result.browser)return result;
    result.name=narrowLossy(version.product.empty()?filename:version.product);result.issue="Unsupported browser or publisher could not be verified.";
    if(metadata.find(L"tor browser")!=std::wstring::npos||path.find(L"\\tor browser\\")!=std::wstring::npos)return result;
    if(filename==L"chrome.exe"&&version.originalFilename==L"chrome.exe"&&version.product==L"google chrome"&&(publisher==L"google llc"||publisher==L"google inc"||publisher==L"google inc.")) {
        result.supported=true;result.family="chromium";result.name=path.find(L"chrome beta")!=std::wstring::npos?"Chrome Beta":path.find(L"chrome dev")!=std::wstring::npos?"Chrome Dev":"Chrome";
    } else if(filename==L"msedge.exe"&&version.originalFilename==L"msedge.exe"&&version.product==L"microsoft edge"&&publisher==L"microsoft corporation") {
        result.supported=true;result.family="chromium";result.name="Edge";
    } else if(filename==L"firefox.exe"&&version.originalFilename==L"firefox.exe"&&version.product==L"firefox"&&publisher==L"mozilla corporation") {
        result.supported=true;result.family="firefox";result.name=path.find(L"beta")!=std::wstring::npos?"Firefox Beta":"Firefox";
    } else if(filename==L"librewolf.exe"&&version.originalFilename==L"librewolf.exe"&&version.product==L"librewolf"&&version.description==L"librewolf"&&
              (publisher==L"ossign (scheibling consulting ab)"||publisher==L"scheibling consulting ab"||
               (publisher.empty()&&executable.signatureAbsent&&executable.registeredLibreWolf&&(version.company==L"mozilla corporation"||version.company==L"librewolf")))) {
        result.supported=true;result.family="firefox";result.name="LibreWolf";
    }
    if(result.supported)result.issue.clear();return result;
}
namespace {
struct RegistryKey {HKEY value=nullptr;~RegistryKey(){if(value)RegCloseKey(value);}};
std::wstring registryString(HKEY key,const wchar_t* name) {
    DWORD type=0,bytes=0;if(RegQueryValueExW(key,name,nullptr,&type,nullptr,&bytes)!=ERROR_SUCCESS||type!=REG_SZ||bytes<2||bytes>32768||bytes%2)return {};
    std::wstring value(bytes/2,L'\0');if(RegQueryValueExW(key,name,nullptr,&type,reinterpret_cast<BYTE*>(value.data()),&bytes)!=ERROR_SUCCESS)return {};
    value.resize(wcsnlen(value.data(),value.size()));
    if(value.size()>=2&&value.front()==L'"'&&value.back()==L'"')value=value.substr(1,value.size()-2);return value;
}
bool regularFile(const std::filesystem::path& path) {
    const auto attributes=GetFileAttributesW(path.c_str());return attributes!=INVALID_FILE_ATTRIBUTES&&!(attributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY));
}
bool registeredUnsignedLibreWolf(const std::wstring& path,const Version& version) {
    if(std::filesystem::path(path).filename()!=L"librewolf.exe"||version.product!=L"librewolf"||version.description!=L"librewolf"||
       version.originalFilename!=L"librewolf.exe"||(version.company!=L"mozilla corporation"&&version.company!=L"librewolf"))return false;
    const auto directory=std::filesystem::path(path).parent_path();std::filesystem::path trustedRoot;
    for(const auto* folder:{&FOLDERID_ProgramFiles,&FOLDERID_ProgramFilesX86}) {
        PWSTR value=nullptr;const auto result=SHGetKnownFolderPath(*folder,KF_FLAG_DONT_VERIFY,nullptr,&value);
        if(SUCCEEDED(result)&&value){const auto root=canonical(value);if(path.starts_with(root+L"\\"))trustedRoot=root;}
        if(value)CoTaskMemFree(value);
    }
    if(trustedRoot.empty())return false;
    for(auto cursor=directory;cursor!=trustedRoot;cursor=cursor.parent_path()) {
        if(cursor.empty()||cursor==cursor.parent_path())return false;
        const auto attributes=GetFileAttributesW(cursor.c_str());
        if(attributes==INVALID_FILE_ATTRIBUTES||!(attributes&FILE_ATTRIBUTE_DIRECTORY)||(attributes&FILE_ATTRIBUTE_REPARSE_POINT))return false;
    }
    for(const auto* file:{L"librewolf.exe",L"xul.dll",L"mozglue.dll",L"omni.ja",L"application.ini",L"platform.ini"})
        if(!regularFile(directory/file))return false;
    const auto application=directory/L"application.ini";
    auto ini=[&](const wchar_t* key){wchar_t value[1024]{};GetPrivateProfileStringW(L"App",key,L"",value,1024,application.c_str());return lower(value);};
    if(ini(L"Name")!=L"librewolf"||ini(L"RemotingName")!=L"librewolf"||ini(L"Profile")!=L"librewolf"||version.productVersion.empty()||ini(L"Version")!=version.productVersion)return false;
    // Machine uninstall registration is writable by administrators. HKCU and
    // portable/user-writable directories cannot establish this trust boundary.
    for(const REGSAM view:{KEY_WOW64_64KEY,KEY_WOW64_32KEY}) {
        RegistryKey uninstall;
        if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",0,KEY_ENUMERATE_SUB_KEYS|view,&uninstall.value)!=ERROR_SUCCESS)continue;
        for(DWORD index=0;index<4096;++index) {
            wchar_t name[512]{};DWORD count=512;const auto rc=RegEnumKeyExW(uninstall.value,index,name,&count,nullptr,nullptr,nullptr,nullptr);
            if(rc==ERROR_NO_MORE_ITEMS)break;if(rc!=ERROR_SUCCESS)continue;
            RegistryKey entry;if(RegOpenKeyExW(uninstall.value,name,0,KEY_QUERY_VALUE|view,&entry.value)!=ERROR_SUCCESS)continue;
            if(lower(registryString(entry.value,L"DisplayName"))!=L"librewolf"||lower(registryString(entry.value,L"Publisher"))!=L"librewolf")continue;
            const auto location=registryString(entry.value,L"InstallLocation");
            if(!location.empty()&&canonical(location)==directory.wstring())return true;
        }
    }
    return false;
}
Classification classify(const std::wstring& path,const Version& version,const Signature& signature,bool registeredLibreWolf=false) {
    return classifyBrowserExecutable({narrowLossy(path),narrowLossy(version.product),narrowLossy(version.description),narrowLossy(version.company),narrowLossy(version.originalFilename),narrowLossy(signature.publisher),signature.absent,registeredLibreWolf});
}
}
BrowserClassification inspectBrowserExecutable(const std::filesystem::path& executable) {
    const auto path=canonical(executable.wstring());const auto version=readVersion(path);
    auto classification=classify(path,version,{});if(!classification.browser)return classification;
    const auto signature=verifiedPublisher(path);
    const bool legacyLibreWolf=signature.absent&&registeredUnsignedLibreWolf(path,version);
    return classify(path,version,signature,legacyLibreWolf);
}
namespace {
struct RawProcess {DWORD pid=0,parent=0,session=0;std::uint64_t created=0;std::wstring path;};
std::map<DWORD,DWORD> processParents() {
    std::map<DWORD,DWORD> result;Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));if(snapshot.value==INVALID_HANDLE_VALUE)return result;
    PROCESSENTRY32W item{};item.dwSize=sizeof(item);if(Process32FirstW(snapshot.value,&item))do{result[item.th32ProcessID]=item.th32ParentProcessID;}while(Process32NextW(snapshot.value,&item));return result;
}
bool readProcess(DWORD pid,DWORD parent,RawProcess& out,bool nativeHost=false) {
    DWORD session=0;if(pid<=4||!ProcessIdToSessionId(pid,&session)||!session)return false;
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid));if(!process.value)return false;
    auto path=processPath(process.value);if(!safeProcess(process.value,pid,session,path,nativeHost))return false;
    auto born=processBorn(process.value);if(!born)return false;out={pid,parent,session,born,std::move(path)};return true;
}
std::wstring commandLine(DWORD pid) {
    Handle process(OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,pid));if(!process.value)return {};
    using Query=NTSTATUS(NTAPI*)(HANDLE,PROCESSINFOCLASS,PVOID,ULONG,PULONG);
    auto query=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationProcess"));if(!query)return {};
    auto read=[&](std::uintptr_t address,void* buffer,std::size_t bytes){SIZE_T done=0;return address&&ReadProcessMemory(process.value,reinterpret_cast<void*>(address),buffer,bytes,&done)&&done==bytes;};
    std::uintptr_t bufferAddress=0;USHORT length=0,maximum=0;ULONG_PTR wowPeb=0;
    if(query(process.value,static_cast<PROCESSINFOCLASS>(26),&wowPeb,sizeof(wowPeb),nullptr)<0)return {};
    if(wowPeb) {
        // The documented x86 PEB and RTL_USER_PROCESS_PARAMETERS layouts have
        // 32-bit pointers. Read only the required pointer and UNICODE_STRING.
        std::uint32_t parameters=0;struct Unicode32 {USHORT length,maximum;std::uint32_t buffer;} command{};
        if(!read(wowPeb+0x10,&parameters,sizeof(parameters))||!read(parameters+0x40,&command,sizeof(command)))return {};
        bufferAddress=command.buffer;length=command.length;maximum=command.maximum;
    } else {
        PROCESS_BASIC_INFORMATION basic{};PEB peb{};RTL_USER_PROCESS_PARAMETERS parameters{};
        if(query(process.value,ProcessBasicInformation,&basic,sizeof(basic),nullptr)<0||
           !read(reinterpret_cast<std::uintptr_t>(basic.PebBaseAddress),&peb,sizeof(peb))||
           !read(reinterpret_cast<std::uintptr_t>(peb.ProcessParameters),&parameters,sizeof(parameters)))return {};
        bufferAddress=reinterpret_cast<std::uintptr_t>(parameters.CommandLine.Buffer);length=parameters.CommandLine.Length;maximum=parameters.CommandLine.MaximumLength;
    }
    if(!length||length>maximum||length%sizeof(wchar_t)||length>65532)return {};
    std::wstring value(length/sizeof(wchar_t),L'\0');if(!read(bufferAddress,value.data(),length))return {};return value;
}
Json readJsonFile(const std::filesystem::path& path,bool& readable) {
    readable=false;std::error_code ec;const auto size=std::filesystem::file_size(path,ec);if(ec||size>32*1024*1024)return Json::object();
    std::ifstream stream(path,std::ios::binary);if(!stream)return Json::object();
    try {auto value=Json::parse(stream);readable=value.is_object();return readable?value:Json::object();}catch(...){return Json::object();}
}
// Query only the already verified browser process family. Disk-handle names
// reveal loaded profile directories without reading history, cookies or URLs.
// Unlike Local State's info_cache this changes when a profile is actually used.
bool browserDiskPaths(const std::vector<RawProcess>& family,std::vector<std::wstring>& paths) {
    using Query=NTSTATUS(NTAPI*)(HANDLE,PROCESSINFOCLASS,PVOID,ULONG,PULONG);
    auto query=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationProcess"));
    if(!query||family.empty()||family.size()>128)return false;
    struct Entry {HANDLE handle;ULONG_PTR handleCount,pointerCount;ULONG grantedAccess,typeIndex,attributes,reserved;};
    struct Header {ULONG_PTR count,reserved;};
    constexpr std::size_t maxHandles=32768,maxTotalHandles=262144;
    constexpr ULONG maxBytes=sizeof(Header)+maxHandles*sizeof(Entry);
    const auto started=GetTickCount64();std::size_t total=0;
    for(const auto& expected:family) {
        if(GetTickCount64()-started>500)return false;
        Handle process(OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_DUP_HANDLE|SYNCHRONIZE,FALSE,expected.pid));
        if(!process.value) {
            // Processes may disappear between the process and handle snapshots.
            if(GetLastError()==ERROR_INVALID_PARAMETER)continue;
            return false;
        }
        if(WaitForSingleObject(process.value,0)==WAIT_OBJECT_0)continue;
        if(processBorn(process.value)!=expected.created||processPath(process.value)!=expected.path)return false;
        std::vector<BYTE> buffer(64*1024);ULONG required=0;NTSTATUS status=0;
        for(int attempt=0;attempt<3;++attempt) {
            status=query(process.value,static_cast<PROCESSINFOCLASS>(51),buffer.data(),static_cast<ULONG>(buffer.size()),&required);
            if(status>=0)break;
            if(static_cast<ULONG>(status)!=0xc0000004UL&&static_cast<ULONG>(status)!=0xc0000023UL)break;
            const auto next=std::max<std::size_t>(required,buffer.size()*2);
            if(next>maxBytes)return false;buffer.resize(next);
        }
        if(status<0) {
            if(WaitForSingleObject(process.value,0)==WAIT_OBJECT_0)continue;
            return false;
        }
        if(buffer.size()<sizeof(Header))return false;
        Header header{};std::memcpy(&header,buffer.data(),sizeof(header));
        if(header.count>maxHandles||header.count>(buffer.size()-sizeof(Header))/sizeof(Entry)||total+header.count>maxTotalHandles)return false;
        total+=header.count;
        for(std::size_t index=0;index<header.count;++index) {
            if(index%128==0&&GetTickCount64()-started>500)return false;
            Entry item{};std::memcpy(&item,buffer.data()+sizeof(Header)+index*sizeof(Entry),sizeof(item));
            HANDLE duplicate=nullptr;
            if(!DuplicateHandle(process.value,item.handle,GetCurrentProcess(),&duplicate,0,FALSE,DUPLICATE_SAME_ACCESS))continue;
            Handle file(duplicate);if(GetFileType(file.value)!=FILE_TYPE_DISK)continue;
            // Never query object names for pipe handles: those can block until
            // another process services the pipe. FILE_NAME_OPENED also avoids
            // walking every directory to normalize names on a network share.
            std::wstring path(32768,L'\0');const auto count=GetFinalPathNameByHandleW(file.value,path.data(),static_cast<DWORD>(path.size()),FILE_NAME_OPENED|VOLUME_NAME_DOS);
            if(!count||count>=path.size())return false;
            path.resize(count);paths.push_back(std::move(path));
        }
    }
    return true;
}
std::string inspectChromiumProfiles(const RawProcess& process,const std::string& browserName,const std::vector<RawProcess>& family) {
    const auto command=commandLine(process.pid);if(command.empty())return "Browser launch options cannot be verified.";
    int count=0;auto arguments=CommandLineToArgvW(command.c_str(),&count);if(!arguments)return "Browser launch options cannot be parsed.";
    std::filesystem::path dataPath;std::string issue,startupProfile;
    for(int i=1;i<count;++i) {
        std::wstring argument=arguments[i];
        if(argument==L"--")break; // Chromium treats everything after this as arguments.
        // Chromium on Windows accepts --, - and / switch prefixes. Normalize them so
        // -disable-extensions or /user-data-dir=... cannot slip past these checks.
        const std::size_t prefix=argument.starts_with(L"--")?2:argument.starts_with(L"-")||argument.starts_with(L"/")?1:0;
        if(!prefix)continue;
        argument=L"--"+argument.substr(prefix);
        const auto normalized=lower(argument);
        if(normalized==L"--guest"||normalized.starts_with(L"--guest=")||normalized==L"--disable-extensions"||normalized.starts_with(L"--disable-extensions="))issue="Guest mode and disabled extensions cannot satisfy browser protection.";
        // Both replace or switch off the installed companion only at run time,
        // while the saved profile settings still describe it as enabled.
        if(normalized.starts_with(L"--disable-extensions-except")||normalized.starts_with(L"--load-extension"))issue="Command-line extension loading cannot satisfy browser protection.";
        if(normalized.starts_with(L"--user-data-dir="))dataPath=argument.substr(16);
        else if(normalized==L"--user-data-dir"&&i+1<count)dataPath=arguments[++i];
        else if(normalized.starts_with(L"--profile-directory="))startupProfile=narrowLossy(argument.substr(20));
        else if(normalized==L"--profile-directory"&&i+1<count)startupProfile=narrowLossy(arguments[++i]);
    }
    LocalFree(arguments);if(!issue.empty())return issue;
    if(dataPath.empty()) {
        Handle handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,process.pid));HANDLE rawToken=nullptr;
        if(!handle.value||!OpenProcessToken(handle.value,TOKEN_QUERY|TOKEN_IMPERSONATE|TOKEN_DUPLICATE,&rawToken))return "Browser profile directory cannot be verified.";
        Handle token(rawToken);PWSTR local=nullptr;const auto hr=SHGetKnownFolderPath(FOLDERID_LocalAppData,KF_FLAG_DONT_VERIFY,token.value,&local);
        if(FAILED(hr)||!local){if(local)CoTaskMemFree(local);return "Browser profile directory cannot be verified.";}
        dataPath=local;CoTaskMemFree(local);
        if(browserName=="Edge")dataPath/=L"Microsoft/Edge/User Data";
        else if(browserName=="Chrome Beta")dataPath/=L"Google/Chrome Beta/User Data";
        else if(browserName=="Chrome Dev")dataPath/=L"Google/Chrome Dev/User Data";
        else dataPath/=L"Google/Chrome/User Data";
    }
    if(!dataPath.is_absolute())return "Use an absolute browser user-data directory so loaded profiles can be verified.";
    dataPath=canonical(dataPath.wstring());
    const std::string extensionId=FG_CHROME_EXTENSION_ID,storeId=FG_CHROME_STORE_ID;
    // Test builds load the generated build folder and have no file hardening.
    const std::string installedCompanion=TestBuild?std::string{}:narrowLossy(canonical((executableDirectory()/L"browser-extension").wstring()));
    std::error_code ec;std::set<std::filesystem::path> profiles;
    bool stateReadable=false;const auto state=readJsonFile(dataPath/L"Local State",stateReadable);
    if(stateReadable&&state.contains("profile")&&state.at("profile").is_object()) {
        const auto cache=state.at("profile").value("info_cache",Json::object());
        if(cache.is_object())for(const auto& [name,value]:cache.items()) {
            (void)value;const auto path=std::filesystem::path(widen(name));
            if(!path.empty()&&!path.is_absolute()&&path.filename()==path&&name!="."&&name!="..")profiles.insert(dataPath/path);
        }
    }
    for(std::filesystem::directory_iterator it(dataPath,ec),end;!ec&&it!=end;it.increment(ec)) {
        const auto name=it->path().filename().wstring();std::error_code probe;
        if(name==L"Default"||name.starts_with(L"Profile ")||std::filesystem::exists(it->path()/L"Preferences",probe)) {
            if(name==L"System Profile")continue;
            if(it->is_directory(ec))profiles.insert(it->path());
        }
    }
    if(ec||profiles.empty())return "Browser profiles cannot be verified. Install the companion before activating website blocking.";
    if(profiles.size()>128)return "There are too many browser profiles to verify safely.";
    std::vector<std::wstring> openPaths;
    if(!browserDiskPaths(family,openPaths))return "Loaded browser profile activity cannot be verified. Restart the browser to reconnect protection.";
    std::vector<std::string> names;
    for(const auto& profile:profiles)names.push_back(narrowLossy(profile.filename().wstring()));
    auto loaded=chromiumLoadedProfiles(dataPath.wstring(),openPaths,names);
    // No disk evidence is a verification failure, not permission to use an
    // arbitrary saved/default profile. An explicit launch selection remains
    // covered while its private context initializes without its own disk data.
    if(loaded.empty())return "Loaded browser profiles cannot be verified yet. Install the companion in the profile you open.";
    if(!startupProfile.empty()) {
        const auto selected=std::find_if(names.begin(),names.end(),[&](const auto& name){return lower(widen(name))==lower(widen(startupProfile));});
        if(selected==names.end())return "The selected browser profile cannot be verified.";
        if(std::find(loaded.begin(),loaded.end(),*selected)==loaded.end())loaded.push_back(*selected);
    }
    for(const auto& name:loaded) {
        const auto profile=dataPath/widen(name);
        bool prefsReadable=false,secureReadable=false;
        const auto prefs=readJsonFile(profile/L"Preferences",prefsReadable),secure=readJsonFile(profile/L"Secure Preferences",secureReadable);
        if(!prefsReadable&&!secureReadable)return "Browser profile "+narrowLossy(profile.filename().wstring())+" cannot be read.";
        const auto problem=chromiumCompanionIssue(prefs,secure,extensionId,installedCompanion,storeId);
        if(!problem.empty())return narrowLossy(profile.filename().wstring())+": "+problem;
    }
    return {};
}
}

struct BrowserGuard::Impl {
    mutable std::mutex mutex;
    BrowserGuardState state;
    struct Metadata {std::filesystem::file_time_type modified{};std::uintmax_t size=0;Classification classification;};
    std::map<std::wstring,Metadata> metadata;
    std::map<DWORD,BrowserIdentity> current;
    // Process identity is part of the retry key so PID reuse is never suppressed.
    struct Attempt {std::uint64_t created=0,lastTry=0;std::string path;bool terminated=false;};
    std::map<DWORD,Attempt> attempts;
    std::uint64_t lastScan=0,closed=0,unsupportedClosed=0;
    std::string error;
    Classification classifyProcess(const RawProcess& process) {
        std::error_code ec;const auto modified=std::filesystem::last_write_time(process.path,ec);if(ec)return {};
        const auto size=std::filesystem::file_size(process.path,ec);if(ec)return {};
        const auto found=metadata.find(process.path);
        if(found!=metadata.end()&&found->second.modified==modified&&found->second.size==size)return found->second.classification;
        auto classification=inspectBrowserExecutable(process.path);
        if(metadata.size()>2048)metadata.clear();metadata[process.path]={modified,size,classification};return classification;
    }
    void scan(std::uint64_t now) {
        const auto parents=processParents();if(parents.empty()){error="Process enumeration failed.";return;}
        std::map<DWORD,RawProcess> raw;
        std::map<DWORD,Classification> candidates;
        for(const auto& [pid,parent]:parents) {
            RawProcess process;if(!readProcess(pid,parent,process))continue;
            auto classification=classifyProcess(process);
            if(classification.browser)candidates[pid]=std::move(classification);
            raw[pid]=std::move(process);
        }
        std::vector<BrowserIdentity> roots;current.clear();
        for(const auto& [pid,classification]:candidates) {
            const auto& process=raw.at(pid);bool child=false;auto ancestor=process.parent;
            std::set<DWORD> seen;std::uint64_t childBorn=process.created;
            for(int depth=0;depth<32&&raw.contains(ancestor)&&seen.insert(ancestor).second;++depth) {
                const auto& parent=raw.at(ancestor);
                if(parent.session!=process.session||parent.created>childBorn)break;
                if(candidates.contains(ancestor)&&parent.path==process.path){child=true;break;}
                childBorn=parent.created;ancestor=parent.parent;
            }
            if(child)continue;
            BrowserIdentity identity{pid,process.parent,process.session,process.created,narrowLossy(process.path),classification.name,classification.family,classification.supported,classification.issue};
            if(identity.supported&&identity.family=="chromium") {
                std::vector<RawProcess> family{process};
                for(const auto& [childPid,candidate]:raw) {
                    if(childPid==pid||candidate.path!=process.path||candidate.session!=process.session||candidate.created<process.created)continue;
                    auto ancestor=candidate.parent;auto born=candidate.created;std::set<DWORD> visited;
                    for(int depth=0;depth<32&&visited.insert(ancestor).second;++depth) {
                        if(ancestor==pid) {if(process.created<=born)family.push_back(candidate);break;}
                        const auto parent=raw.find(ancestor);
                        if(parent==raw.end()||parent->second.session!=process.session||parent->second.created>born)break;
                        born=parent->second.created;ancestor=parent->second.parent;
                    }
                }
                // A failed inspection must count against this browser. Letting it
                // escape would abort the scan and leave every browser unchecked.
                try{identity.profileIssue=inspectChromiumProfiles(process,identity.name,family);}
                catch(const std::exception&){identity.profileIssue="Browser profiles cannot be verified.";}
            }
            roots.push_back(identity);current[pid]=std::move(identity);
        }
        state.observe(roots,now);
        for(auto it=attempts.begin();it!=attempts.end();) {
            const auto found=current.find(it->first);
            if(found==current.end()||found->second.created!=it->second.created||found->second.path!=it->second.path)it=attempts.erase(it);else ++it;
        }
        lastScan=now;
    }
    bool ancestry(DWORD browserPid,DWORD hostPid,DWORD session) {
        if(browserPid==hostPid||!current.contains(browserPid)||current.at(browserPid).session!=session)return false;
        const auto parents=processParents();RawProcess host;
        if(!readProcess(hostPid,parents.contains(hostPid)?parents.at(hostPid):0,host,true)||host.session!=session)return false;
        std::set<DWORD> seen;auto child=host;DWORD oldestBrowser=0;
        for(int depth=0;depth<32&&parents.contains(child.pid);++depth) {
            const auto parentPid=parents.at(child.pid);if(!seen.insert(parentPid).second)break;
            RawProcess parent;if(!readProcess(parentPid,parents.contains(parentPid)?parents.at(parentPid):0,parent)||parent.session!=session||parent.created>child.created)break;
            const auto classification=classifyProcess(parent);
            if(classification.browser) {
                if(!classification.supported||classification.family!=current.at(browserPid).family)return false;
                oldestBrowser=parent.pid;
            }
            child=std::move(parent);
        }
        if(oldestBrowser!=browserPid)return false;
        RawProcess browser;if(!readProcess(browserPid,parents.contains(browserPid)?parents.at(browserPid):0,browser))return false;
        const auto& expected=current.at(browserPid);
        return browser.created==expected.created&&narrowLossy(browser.path)==expected.path&&browser.session==expected.session;
    }
    bool terminateOne(const Json& violation,std::string& failure) {
        const DWORD pid=violation.at("pid").get<DWORD>(),session=violation.at("session").get<DWORD>();
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_TERMINATE|SYNCHRONIZE,FALSE,pid));
        if(!process.value){failure="Browser close failed with Windows error "+std::to_string(GetLastError())+".";return false;}
        const auto path=processPath(process.value);
        if(!safeProcess(process.value,pid,session,path)||processBorn(process.value)!=violation.at("created").get<std::uint64_t>()||narrowLossy(path)!=violation.at("path").get<std::string>()) {
            failure="Browser identity changed before termination.";return false;
        }
        if(WaitForSingleObject(process.value,0)==WAIT_OBJECT_0)return true;
        if(!TerminateProcess(process.value,ERROR_ACCESS_DISABLED_BY_POLICY)){failure="Browser close failed with Windows error "+std::to_string(GetLastError())+".";return false;}
        return true;
    }
    bool terminateTree(Json& violation,std::string& failure) {
        const DWORD root=violation.at("pid").get<DWORD>(),session=violation.at("session").get<DWORD>();
        const auto created=violation.at("created").get<std::uint64_t>();
        const auto path=violation.at("path").get<std::string>();
        // Take the descendant identities before closing the root. A child is
        // eligible only through a complete live ancestry chain in this session
        // and only when its canonical image is the same browser executable.
        const auto parents=processParents();std::vector<Json> descendants;
        for(const auto& [pid,parent]:parents) {
            if(pid==root)continue;
            RawProcess candidate;if(!readProcess(pid,parent,candidate)||candidate.session!=session||narrowLossy(candidate.path)!=path||candidate.created<created)continue;
            auto child=candidate;std::set<DWORD> seen;bool descendant=false;
            for(int depth=0;depth<32&&parents.contains(child.pid);++depth) {
                const DWORD ancestor=parents.at(child.pid);if(!seen.insert(ancestor).second)break;
                if(ancestor==root) {descendant=created<=child.created;break;}
                RawProcess item;
                if(!readProcess(ancestor,parents.contains(ancestor)?parents.at(ancestor):0,item)||item.session!=session||item.created>child.created)break;
                child=std::move(item);
            }
            if(descendant)descendants.push_back({{"pid",candidate.pid},{"session",candidate.session},{"created",candidate.created},{"path",narrowLossy(candidate.path)}});
        }
        // Closing the root first prevents it from creating replacement renderer
        // processes while the already captured descendant list is being closed.
        if(!terminateOne(violation,failure))return false;
        std::size_t closedChildren=0,failedChildren=0;
        for(const auto& descendant:descendants) {
            std::string childFailure;
            if(terminateOne(descendant,childFailure))++closedChildren;
            else {
                // A child that naturally exited after the root closed is fine.
                Handle process(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,descendant.at("pid").get<DWORD>()));
                if(process.value&&WaitForSingleObject(process.value,0)!=WAIT_OBJECT_0){++failedChildren;failure=childFailure;}
            }
        }
        violation["descendants_closed"]=closedChildren;violation["descendants_failed"]=failedChildren;
        if(failedChildren)violation["warning"]=failure;
        return true;
    }
};
BrowserGuard::BrowserGuard():impl_(std::make_unique<Impl>()){}
BrowserGuard::~BrowserGuard()=default;
void BrowserGuard::configure(const Json& snapshot) {
    std::scoped_lock lock(impl_->mutex);impl_->state.setActive(browserGuardRequired(snapshot),GetTickCount64());
}
bool BrowserGuard::heartbeat(std::uint32_t browserPid,std::uint32_t session,bool privateAllowed,
                              const std::string& instanceId,std::uint32_t verifiedHostPid) {
    std::scoped_lock lock(impl_->mutex);const auto now=GetTickCount64();
    if(!validInstance(instanceId)){impl_->error="Invalid browser profile instance identifier.";return false;}
    if(!impl_->current.contains(browserPid))impl_->scan(now);
    if(!impl_->current.contains(browserPid)||!impl_->ancestry(browserPid,verifiedHostPid,session)) {
        impl_->error="Native host ancestry or browser publisher could not be verified.";return false;
    }
    return impl_->state.heartbeat(impl_->current.at(browserPid),privateAllowed,instanceId,verifiedHostPid,now);
}
void BrowserGuard::tick(const Audit& audit) {
    Json events=Json::array();
    {
        std::scoped_lock lock(impl_->mutex);auto now=GetTickCount64();
        if(!impl_->lastScan||now-impl_->lastScan>=1000)impl_->scan(now);
        now=GetTickCount64();
        for(auto violation:impl_->state.violations(now)) {
            const auto pid=violation.at("pid").get<DWORD>();const auto created=violation.at("created").get<std::uint64_t>();const auto path=violation.at("path").get<std::string>();
            const auto previous=impl_->attempts.find(pid);
            if(previous!=impl_->attempts.end()&&previous->second.created==created&&previous->second.path==path&&
               (previous->second.terminated||now-previous->second.lastTry<5000))continue;
            std::string failure;const bool terminated=impl_->terminateTree(violation,failure);
            impl_->attempts[pid]={created,now,path,terminated};
            violation["type"]=terminated?"BROWSER_GUARD_CLOSED":"BROWSER_GUARD_ERROR";violation["terminated"]=terminated;
            if(terminated){++impl_->closed;if(!violation.value("supported",false))++impl_->unsupportedClosed;}
            else {impl_->error=failure;violation["error"]=failure;}
            events.push_back(std::move(violation));
        }
    }
    if(audit)for(const auto& event:events)audit(event);
}
Json BrowserGuard::status() const {
    std::scoped_lock lock(impl_->mutex);auto result=impl_->state.status(GetTickCount64());
    result["closed_count"]=impl_->closed;result["unsupported_closed_count"]=impl_->unsupportedClosed;result["error"]=impl_->error;return result;
}
}
