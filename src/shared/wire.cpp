#include "wire.h"
#include "constants.h"
#include "crypto.h"
#include <sddl.h>
#include <aclapi.h>
#include <wincrypt.h>
#include <array>
#include <algorithm>
#include <stdexcept>

namespace fg {
namespace {
struct Handle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE v = INVALID_HANDLE_VALUE) : h(v) {}
    ~Handle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};
void check(bool ok, const char* text) { if (!ok) throw std::runtime_error(text); }
std::wstring tokenSid(HANDLE token) {
    DWORD length = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &length);
    Bytes buffer(length);
    check(GetTokenInformation(token, TokenUser, buffer.data(), length, &length) != 0, "Cannot verify the Windows user.");
    LPWSTR sid = nullptr;
    check(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &sid) != 0, "Cannot verify the Windows identity.");
    std::wstring out(sid); LocalFree(sid); return out;
}
std::wstring ownSid() {
    Handle token;
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.h) != 0, "Cannot read process identity.");
    return tokenSid(token.h);
}
std::wstring readString(const wchar_t* name) {
    DWORD size = 0;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, RegistryRoot, name, RRF_RT_REG_SZ, nullptr, nullptr, &size) != ERROR_SUCCESS) return {};
    std::wstring result(size / sizeof(wchar_t), L'\0');
    if (RegGetValueW(HKEY_LOCAL_MACHINE, RegistryRoot, name, RRF_RT_REG_SZ, nullptr, result.data(), &size) != ERROR_SUCCESS) return {};
    result.resize(wcsnlen(result.c_str(), result.size())); return result;
}
Bytes secret() {
    DWORD size = 0;
    check(RegGetValueW(HKEY_LOCAL_MACHINE, RegistryRoot, L"IPCSecret", RRF_RT_REG_BINARY, nullptr, nullptr, &size) == ERROR_SUCCESS && size < 8192, "FocusGuard service is not initialized. Install the MSI first.");
    Bytes encrypted(size);
    check(RegGetValueW(HKEY_LOCAL_MACHINE, RegistryRoot, L"IPCSecret", RRF_RT_REG_BINARY, nullptr, encrypted.data(), &size) == ERROR_SUCCESS, "Cannot read service credentials.");
    DATA_BLOB input{size, encrypted.data()}, output{};
    check(CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output) != 0, "Cannot decrypt service credentials.");
    Bytes result(output.pbData, output.pbData + output.cbData);
    SecureZeroMemory(output.pbData, output.cbData); LocalFree(output.pbData);
    check(result.size() == 32, "Service credentials are invalid."); return result;
}
bool equals(const Bytes& a, const Bytes& b) {
    if (a.size() != b.size()) return false;
    unsigned char difference = 0;
    for (std::size_t i=0;i<a.size();++i) difference |= a[i] ^ b[i];
    return difference == 0;
}
void transfer(HANDLE pipe, void* data, DWORD size, bool writing, HANDLE stop = nullptr) {
    auto* bytes = static_cast<unsigned char*>(data);
    while (size) {
        Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        check(event.h != nullptr, "Cannot create IPC event.");
        OVERLAPPED op{}; op.hEvent = event.h;
        DWORD done = 0;
        BOOL ok = writing ? WriteFile(pipe, bytes, size, &done, &op) : ReadFile(pipe, bytes, size, &done, &op);
        if (!ok) {
            check(GetLastError() == ERROR_IO_PENDING, "The FocusGuard service disconnected.");
            HANDLE waits[] = {event.h, stop};
            DWORD state = WaitForMultipleObjects(stop ? 2 : 1, waits, FALSE, std::clamp<DWORD>(machineFlag(L"IpcTimeoutMs",5000),1000,30000));
            if (state != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &op); WaitForSingleObject(event.h, INFINITE);
                throw std::runtime_error("FocusGuard service did not respond in time.");
            }
            check(GetOverlappedResult(pipe, &op, &done, FALSE) != 0, "The FocusGuard service disconnected.");
        }
        check(done > 0, "The FocusGuard service disconnected."); bytes += done; size -= done;
    }
}
void put32(Bytes& out, std::uint32_t n) { for (int i=0;i<4;++i) out.push_back(static_cast<std::uint8_t>(n >> (8*i))); }
std::uint32_t get32(const unsigned char* p) { return p[0] | (std::uint32_t(p[1])<<8) | (std::uint32_t(p[2])<<16) | (std::uint32_t(p[3])<<24); }
void sendFrame(HANDLE pipe, const Bytes& key, const Bytes& challenge, const Json& value, unsigned char direction, HANDLE stop=nullptr) {
    Bytes body = Json::to_cbor(value);
    check(body.size() <= MaxWireBytes, "This response is too large. Export fewer records.");
    Bytes header; put32(header, WireMagic); put32(header, 1); put32(header, static_cast<std::uint32_t>(body.size())); put32(header, direction);
    Bytes input = challenge; input.insert(input.end(), header.begin(), header.end()); input.insert(input.end(), body.begin(), body.end());
    Bytes mac = crypto::hmacSha256(key, input);
    transfer(pipe, header.data(), static_cast<DWORD>(header.size()), true, stop);
    transfer(pipe, mac.data(), static_cast<DWORD>(mac.size()), true, stop);
    transfer(pipe, body.data(), static_cast<DWORD>(body.size()), true, stop);
}
Json readFrame(HANDLE pipe, const Bytes& key, const Bytes& challenge, unsigned char direction, HANDLE stop=nullptr) {
    Bytes header(16), mac(32);
    transfer(pipe, header.data(), 16, false, stop);
    check(get32(header.data()) == WireMagic && get32(header.data()+4) == 1 && get32(header.data()+12) == direction, "IPC protocol mismatch.");
    auto size = get32(header.data()+8);
    check(size > 0 && size <= MaxWireBytes, "IPC message is too large.");
    transfer(pipe, mac.data(), 32, false, stop);
    Bytes body(size); transfer(pipe, body.data(), size, false, stop);
    Bytes input = challenge; input.insert(input.end(), header.begin(), header.end()); input.insert(input.end(), body.begin(), body.end());
    check(equals(mac, crypto::hmacSha256(key,input)), "IPC authentication failed.");
    return Json::from_cbor(body);
}
DWORD authorize(HANDLE pipe, bool& system) {
    check(ImpersonateNamedPipeClient(pipe) != 0, "Cannot verify IPC caller.");
    try {
        Handle token;
        check(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.h) != 0, "Cannot verify IPC token.");
        const auto sid = tokenSid(token.h);
        DWORD session = 0, bytes = 0;
        check(GetTokenInformation(token.h, TokenSessionId, &session, sizeof(session), &bytes) != 0, "Cannot verify caller session.");
        RevertToSelf();
        system = sid == L"S-1-5-18";
        check(system || sid == ownerSid(), "Only the Windows user who installed FocusGuard can manage it.");
        return session;
    } catch (...) { RevertToSelf(); throw; }
}
}

std::wstring ownerSid() { return readString(L"OwnerSid"); }
bool isSystem() { return ownSid() == L"S-1-5-18"; }
void setMachineFlag(const wchar_t* name, DWORD value) {
    HKEY key{};
    check(RegCreateKeyExW(HKEY_LOCAL_MACHINE, RegistryRoot, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) == ERROR_SUCCESS, "Cannot update service state.");
    auto result = RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<BYTE*>(&value), sizeof(value));
    RegCloseKey(key); check(result == ERROR_SUCCESS, "Cannot save service state.");
}
DWORD machineFlag(const wchar_t* name, DWORD fallback) {
    DWORD value=0,size=sizeof(value);
    return RegGetValueW(HKEY_LOCAL_MACHINE, RegistryRoot, name, RRF_RT_REG_DWORD, nullptr, &value, &size) == ERROR_SUCCESS ? value : fallback;
}
void initializeSecurity() {
    auto owner = ownerSid();
    check(!owner.empty() && owner.starts_with(L"S-1-5-"), "The installer must record a valid Windows owner SID before the service can start.");
    std::filesystem::create_directories(dataDirectory());
    // Protected allow-only ACL: avoid Everyone-deny ACEs which also deny SYSTEM.
    auto sddl = TestBuild ? L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + owner + L")" : L"D:P(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BA)(A;OICI;FRFX;;;" + owner + L")";
    PSECURITY_DESCRIPTOR sd = nullptr;
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) != 0, "Cannot construct data folder permissions.");
    auto path = dataDirectory().wstring();
    BOOL result = SetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd); check(result != 0, "Cannot protect the FocusGuard data folder.");
    HKEY key{};
    check(RegOpenKeyExW(HKEY_LOCAL_MACHINE, RegistryRoot, 0, KEY_ALL_ACCESS, &key) == ERROR_SUCCESS, "Cannot open installation settings.");
    DWORD size=0;
    if (RegQueryValueExW(key, L"IPCSecret", nullptr, nullptr, nullptr, &size) == ERROR_FILE_NOT_FOUND) {
        Bytes plain = crypto::randomBytes(32);
        DATA_BLOB input{static_cast<DWORD>(plain.size()),plain.data()},output{};
        if (!CryptProtectData(&input, L"FocusGuard local IPC", nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &output)) { RegCloseKey(key); throw std::runtime_error("Cannot create service credentials."); }
        auto status = RegSetValueExW(key, L"IPCSecret", 0, REG_BINARY, output.pbData, output.cbData);
        SecureZeroMemory(plain.data(), plain.size()); LocalFree(output.pbData);
        if (status != ERROR_SUCCESS) { RegCloseKey(key); throw std::runtime_error("Cannot save service credentials."); }
    }
    auto registrySddl = TestBuild ? L"D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;" + owner + L")" : L"D:P(A;;KA;;;SY)(A;;KR;;;BA)(A;;KR;;;" + owner + L")";
    sd=nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(registrySddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) { RegCloseKey(key); throw std::runtime_error("Cannot protect installation settings."); }
    auto status=RegSetKeySecurity(key, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd); RegCloseKey(key); check(status == ERROR_SUCCESS, "Cannot protect installation settings.");
}
Json Client::call(const std::string& command, const Json& args) const {
    try {
        const auto key = secret();
        if (!WaitNamedPipeW(PipeName, std::clamp<DWORD>(machineFlag(L"IpcTimeoutMs",5000),1000,30000))) throw std::runtime_error("FocusGuard service is offline. Install or start the matching Windows service.");
        Handle pipe(CreateFileW(PipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr));
        check(pipe.h != INVALID_HANDLE_VALUE, "Cannot connect to the FocusGuard service.");
        ULONG serverPid=0;
        check(GetNamedPipeServerProcessId(pipe.h,&serverPid)!=0,"Cannot identify the FocusGuard service process.");
        Handle server(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,serverPid));
        check(server.h!=nullptr,"Cannot verify the FocusGuard service executable.");
        std::wstring serverPath(32768,L'\0');DWORD pathLength=static_cast<DWORD>(serverPath.size());
        check(QueryFullProcessImageNameW(server.h,0,serverPath.data(),&pathLength)!=0,"Cannot verify the FocusGuard service path.");
        serverPath.resize(pathLength);
        const auto installed=readString(L"InstallPath");
        const auto expected=(installed.empty()?executableDirectory():std::filesystem::path(installed))/L"FocusGuardSvc.exe";
        check(_wcsicmp(serverPath.c_str(),expected.c_str())==0,"The named pipe is owned by an unexpected executable.");
        DWORD serverSession=1;
        check(ProcessIdToSessionId(serverPid,&serverSession)!=0 && serverSession==0,"The FocusGuard service is not running in the Windows service session.");
        Bytes challenge(32), proof(32);
        transfer(pipe.h, challenge.data(), 32, false); transfer(pipe.h, proof.data(), 32, false);
        check(equals(proof,crypto::hmacSha256(key,challenge)), "The service could not prove its identity.");
        sendFrame(pipe.h,key,challenge,Json{{"command",command},{"args",args}},1);
        auto response=readFrame(pipe.h,key,challenge,2);
        unsigned char acknowledged=1;
        transfer(pipe.h,&acknowledged,1,true);
        return response;
    } catch (const std::exception& error) { return {{"ok",false},{"error",error.what()},{"offline",true}}; }
}
void servePipe(HANDLE stop, const RequestHandler& handler) {
    const auto key = secret();
    const auto sddl = L"D:P(A;;GA;;;SY)(A;;GRGW;;;" + ownerSid() + L")";
    PSECURITY_DESCRIPTOR sd=nullptr;
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&sd,nullptr) != 0,"Cannot protect IPC endpoint.");
    struct Free { PSECURITY_DESCRIPTOR p; ~Free(){LocalFree(p);} } free{sd};
    SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
    // Keep one instance open for the service lifetime and reconnect it. Closing
    // and recreating it after each client left a window in which any local
    // process could create the name first and deny the service its endpoint.
    Handle pipe;
    auto release=[&]{ if (pipe.h!=INVALID_HANDLE_VALUE) { CloseHandle(pipe.h); pipe.h=INVALID_HANDLE_VALUE; } };
    while (WaitForSingleObject(stop,0) != WAIT_OBJECT_0) {
        if (pipe.h==INVALID_HANDLE_VALUE) {
            pipe.h=CreateNamedPipeW(PipeName,PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,1,65536,65536,5000,&sa);
            // A squatted name must not stop enforcement. Clients verify the server
            // executable, so they cannot be served by the other owner meanwhile.
            if (pipe.h==INVALID_HANDLE_VALUE) { if (WaitForSingleObject(stop,2000)==WAIT_OBJECT_0) break; continue; }
        }
        Handle event(CreateEventW(nullptr,TRUE,FALSE,nullptr)); OVERLAPPED op{}; op.hEvent=event.h;
        BOOL connected=ConnectNamedPipe(pipe.h,&op);
        auto error=GetLastError();
        if (!connected && error==ERROR_IO_PENDING) {
            HANDLE waits[]={stop,event.h};
            auto wait=WaitForMultipleObjects(2,waits,FALSE,INFINITE);
            if (wait!=WAIT_OBJECT_0+1) {CancelIoEx(pipe.h,&op);WaitForSingleObject(event.h,INFINITE);break;}
        } else if (!connected && error!=ERROR_PIPE_CONNECTED) {
            // ERROR_NO_DATA: a client came and went. Anything else resets the instance.
            DisconnectNamedPipe(pipe.h);
            if (error!=ERROR_NO_DATA) release();
            continue;
        }
        try {
            Bytes challenge=crypto::randomBytes(32), proof=crypto::hmacSha256(key,challenge);
            transfer(pipe.h,challenge.data(),32,true,stop);transfer(pipe.h,proof.data(),32,true,stop);
            auto request=readFrame(pipe.h,key,challenge,1,stop);
            bool system=false;
            const auto session=authorize(pipe.h,system);
            ULONG clientPid=0;check(GetNamedPipeClientProcessId(pipe.h,&clientPid)!=0,"Cannot identify IPC process.");
            Json reply;
            try {
                check(request.is_object() && request.contains("command") && request["command"].is_string() && request.value("args",Json::object()).is_object(), "Invalid request.");
                reply=handler(request["command"].get<std::string>(),request.value("args",Json::object()),session,clientPid,system);
            } catch (const std::exception& e) { reply={{"ok",false},{"error",e.what()}}; }
            sendFrame(pipe.h,key,challenge,reply,2,stop);
            // Wait for bounded acknowledgement before disconnecting: DisconnectNamedPipe
            // discards unread output, while FlushFileBuffers could wait forever.
            unsigned char acknowledged=0;transfer(pipe.h,&acknowledged,1,false,stop);
        } catch (...) { /* Reject malformed, unauthenticated or disconnected requests. */ }
        DisconnectNamedPipe(pipe.h);
    }
}
}
