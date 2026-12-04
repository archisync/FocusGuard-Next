#include "protection.h"
#include "shared/client.h"
#include "shared/constants.h"
#include "shared/wire.h"
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <stdexcept>
#include <bcrypt.h>
#include <fstream>
#include <array>
#include <vector>
#include <mutex>
#include "shared/crypto.h"

namespace fg {
namespace {
std::mutex protectionMutex;
std::vector<HANDLE> fileGuards;
void closeGuards(){for(auto handle:fileGuards)CloseHandle(handle);fileGuards.clear();}
void privilege(const wchar_t* name) {
    HANDLE token{};if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&token))throw std::runtime_error("Cannot open protection token.");
    TOKEN_PRIVILEGES state{};state.PrivilegeCount=1;
    bool ok=LookupPrivilegeValueW(nullptr,name,&state.Privileges[0].Luid)!=FALSE;state.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;
    if(ok){SetLastError(ERROR_SUCCESS);ok=AdjustTokenPrivileges(token,FALSE,&state,0,nullptr,nullptr)!=FALSE&&GetLastError()==ERROR_SUCCESS;}
    CloseHandle(token);if(!ok)throw std::runtime_error("Required installation ownership privilege is unavailable.");
}
std::filesystem::path installation() {
    auto path=std::filesystem::weakly_canonical(executableDirectory());
    if(path==path.root_path()||_wcsicmp(path.filename().c_str(),InstallSubdir)!=0||!std::filesystem::exists(path/L"FocusGuardSvc.exe")||
       (GetFileAttributesW(executableDirectory().c_str())&FILE_ATTRIBUTE_REPARSE_POINT)!=0)
        throw std::runtime_error("Protection requires the dedicated installed FocusGuard folder without a reparse point.");
    return path;
}
void guardFiles(const std::filesystem::path& path) {
    if(!fileGuards.empty())return;
    auto hold=[&](const std::filesystem::path& item,bool directory) {
        auto h=CreateFileW(item.c_str(),directory?FILE_READ_ATTRIBUTES:GENERIC_READ,FILE_SHARE_READ|(directory?FILE_SHARE_WRITE:0),nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|(directory?FILE_FLAG_BACKUP_SEMANTICS:FILE_ATTRIBUTE_NORMAL),nullptr);
        if(h==INVALID_HANDLE_VALUE)throw std::runtime_error("Cannot hold rename/delete protection for "+narrow(item.filename().wstring())+": "+std::to_string(GetLastError()));
        BY_HANDLE_FILE_INFORMATION info{};
        if(!GetFileInformationByHandle(h,&info)||(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)!=0) {
            CloseHandle(h);throw std::runtime_error("Rename/delete protection refuses a redirected file: "+narrow(item.filename().wstring()));
        }
        fileGuards.push_back(h);
    };
    try{hold(path,true);for(const auto& item:std::filesystem::directory_iterator(path)){
        if(item.path().extension()==L".exe"||item.path().filename()==L"integrity.json")hold(item.path(),false);
    }}catch(...){closeGuards();throw;}
}
void ordinaryIntegrityPath(const std::filesystem::path& root,const std::filesystem::path& relative) {
    if(relative.empty()||relative.is_absolute()||relative.has_root_name())throw std::runtime_error("Invalid integrity manifest path.");
    auto current=root;
    const auto rootAttributes=GetFileAttributesW(current.c_str());
    if(rootAttributes==INVALID_FILE_ATTRIBUTES||!(rootAttributes&FILE_ATTRIBUTE_DIRECTORY)||(rootAttributes&FILE_ATTRIBUTE_REPARSE_POINT))
        throw std::runtime_error("Integrity check requires an ordinary installation directory.");
    for(auto it=relative.begin();it!=relative.end();++it) {
        if(*it==L"."||*it==L".."||it->empty())throw std::runtime_error("Invalid integrity manifest path.");
        current/=*it;
        const auto attributes=GetFileAttributesW(current.c_str());
        if(attributes==INVALID_FILE_ATTRIBUTES)throw std::runtime_error("Installed file is missing or unreadable: "+narrow(relative.wstring()));
        if(attributes&FILE_ATTRIBUTE_REPARSE_POINT)throw std::runtime_error("Integrity check found a redirected path: "+narrow(relative.wstring()));
        auto next=it;++next;
        if(next!=relative.end()&&!(attributes&FILE_ATTRIBUTE_DIRECTORY))throw std::runtime_error("Invalid installed directory: "+narrow(relative.wstring()));
        if(next==relative.end()&&(attributes&FILE_ATTRIBUTE_DIRECTORY))throw std::runtime_error("Integrity manifest entry is not a file: "+narrow(relative.wstring()));
    }
}
void protectDirectory(bool locked) {
    auto path = installation();
    // Refuse a root path, data folder, or any directory without our service binary.
    if (path == path.root_path() || !std::filesystem::exists(path / L"FocusGuardSvc.exe"))
        throw std::runtime_error("Cannot establish the installation folder for protection.");
    if(_wcsicmp(path.filename().c_str(),InstallSubdir)!=0)
        throw std::runtime_error("The protected installation folder must be named FocusGuard. Choose a dedicated application folder.");
    const wchar_t* sddl = locked ? L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BA)(A;OICI;FRFX;;;BU)" : L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";
    PSECURITY_DESCRIPTOR sd=nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&sd,nullptr)) throw std::runtime_error("Cannot create installation permissions.");
    auto apply=[&](const std::filesystem::path& p) { return SetFileSecurityW(p.c_str(),OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,sd) != 0; };
    bool ok=apply(path);
    std::error_code ec;
    for (auto it=std::filesystem::recursive_directory_iterator(path,std::filesystem::directory_options::skip_permission_denied,ec); it!=std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
        if (ec) {ok=false;break;}
        auto attrs=GetFileAttributesW(it->path().c_str());
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) { if(it->is_directory())it.disable_recursion_pending(); continue; }
        ok=apply(it->path()) && ok;
    }
    LocalFree(sd);
    if(!ok)throw std::runtime_error("Some installation permissions could not be updated.");
}
void protectService(const wchar_t* name, bool locked) {
    SC_HANDLE scm=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);
    if(!scm)throw std::runtime_error("Cannot open Service Control Manager.");
    SC_HANDLE svc=OpenServiceW(scm,name,WRITE_DAC | SERVICE_CHANGE_CONFIG | SERVICE_START);
    if(!svc){CloseServiceHandle(scm);throw std::runtime_error("Cannot update service protection.");}
    const wchar_t* sddl=locked ? L"D:P(A;;GA;;;SY)(A;;CCLCSWLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)" : L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWLOCRRC;;;IU)";
    PSECURITY_DESCRIPTOR sd=nullptr;
    bool ok=ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&sd,nullptr) && SetServiceObjectSecurity(svc,DACL_SECURITY_INFORMATION,sd);
    if(sd)LocalFree(sd);
    SC_ACTION actions[]={{SC_ACTION_RESTART,1000},{SC_ACTION_RESTART,1000},{SC_ACTION_RESTART,1000}};
    SERVICE_FAILURE_ACTIONSW failure{};failure.dwResetPeriod=86400;failure.cActions=3;failure.lpsaActions=actions;
    const bool recovery=ChangeServiceConfig2W(svc,SERVICE_CONFIG_FAILURE_ACTIONS,&failure)!=FALSE;
    CloseServiceHandle(svc);CloseServiceHandle(scm);
    if(!ok)throw std::runtime_error("Cannot set service permissions.");
    if(!recovery)throw std::runtime_error("Cannot configure automatic service recovery.");
}
}
void applyProtection(bool hardMode) {
    std::scoped_lock guard(protectionMutex);
    if constexpr(TestBuild)return;
    if(!isSystem())throw std::runtime_error("Protection is available only in the installed Windows service.");
    privilege(SE_RESTORE_NAME);
    protectDirectory(true);
    guardFiles(installation());
    protectService(ServiceName,hardMode);protectService(WatchdogName,hardMode);
    PSECURITY_DESCRIPTOR sd=nullptr;
    auto sddl=hardMode ? L"D:P(A;;GA;;;SY)(A;;0x00101000;;;BA)(A;;0x00101000;;;IU)" : L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;IU)";
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&sd,nullptr))throw std::runtime_error("Cannot create service process permissions.");
    const bool processProtected=SetKernelObjectSecurity(GetCurrentProcess(),DACL_SECURITY_INFORMATION,sd)!=FALSE;
    LocalFree(sd);
    if(!processProtected)throw std::runtime_error("Cannot apply service process permissions.");
}
void releaseProtection() {
    std::scoped_lock guard(protectionMutex);
    if constexpr(!TestBuild){if(!isSystem())throw std::runtime_error("Only the installed service can release protection.");privilege(SE_RESTORE_NAME);closeGuards();protectDirectory(false);protectService(ServiceName,false);protectService(WatchdogName,false);}
}
Json verifyInstalledIntegrity() {
    try {
        const auto path=executableDirectory();ordinaryIntegrityPath(path,L"integrity.json");
        Json manifest;std::ifstream input(path/L"integrity.json");
        if(!input)throw std::runtime_error("The installation integrity manifest is missing. Reinstall a complete build.");
        input>>manifest;if(!manifest.is_object()||!manifest.contains("FocusGuardSvc.exe")||manifest.size()>128)throw std::runtime_error("Invalid installation integrity manifest.");
        BCRYPT_ALG_HANDLE algorithm{};
        if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)throw std::runtime_error("SHA-256 provider is unavailable.");
        struct Close{BCRYPT_ALG_HANDLE h;~Close(){BCryptCloseAlgorithmProvider(h,0);}}close{algorithm};
        for(const auto& [name,expected]:manifest.items()) {
            const auto relative=std::filesystem::path(widen(name));
            if(relative.is_absolute()||name.find("..")!=std::string::npos||name.find(':')!=std::string::npos)throw std::runtime_error("Invalid integrity manifest path.");
            ordinaryIntegrityPath(path,relative);
            const auto file=path/relative;
            if((GetFileAttributesW(file.c_str())&FILE_ATTRIBUTE_REPARSE_POINT)!=0)throw std::runtime_error("Integrity check found a redirected file: "+name);
            std::ifstream stream(file,std::ios::binary);if(!stream)throw std::runtime_error("Installed file is missing or unreadable: "+name);
            BCRYPT_HASH_HANDLE hash{};if(BCryptCreateHash(algorithm,&hash,nullptr,0,nullptr,0,0)<0)throw std::runtime_error("Cannot begin integrity hash.");
            struct HashClose{BCRYPT_HASH_HANDLE h;~HashClose(){BCryptDestroyHash(h);}}hashClose{hash};
            std::array<unsigned char,65536> bytes{};
            while(stream){stream.read(reinterpret_cast<char*>(bytes.data()),bytes.size());if(stream.gcount()>0&&BCryptHashData(hash,bytes.data(),static_cast<ULONG>(stream.gcount()),0)<0)throw std::runtime_error("Cannot hash installed file.");}
            if(!stream.eof())throw std::runtime_error("Cannot read installed file: "+name);
            crypto::Bytes digest(32);if(BCryptFinishHash(hash,digest.data(),32,0)<0||crypto::hex(digest)!=expected.get<std::string>())throw std::runtime_error("Installed file changed: "+name);
        }
        return {{"integrity_ok",true},{"integrity_error",""},{"integrity_files",manifest.size()}};
    }catch(const std::exception& e){return {{"integrity_ok",false},{"integrity_error",e.what()}};}
}
}
