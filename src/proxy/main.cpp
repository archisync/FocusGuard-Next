#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include "client.h"
#include "constants.h"
#include <algorithm>
#include <array>
#include <cctype>
#include <map>
#include <string>

namespace {
bool previewPort(unsigned short& port) {
    int count = 0;
    LPWSTR* args = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!args) return false;
    bool valid = count == 1;
    if (count == 3 && std::wstring(args[1]) == L"--preview-port") {
        unsigned value = 0;
        valid = args[2][0] != L'\0';
        for (const wchar_t* digit = args[2]; valid && *digit; ++digit) {
            if (*digit < L'0' || *digit > L'9') { valid = false; break; }
            value = value * 10 + static_cast<unsigned>(*digit - L'0');
            if (value > 65535) valid = false;
        }
        valid = valid && value >= 1024;
        if (valid) port = static_cast<unsigned short>(value);
    }
    LocalFree(args);
    return valid;
}
std::string escape(const std::string& input) {
    std::string out;
    for (const char c : input) switch (c) {
    case '&': out += "&amp;"; break; case '<': out += "&lt;"; break;
    case '>': out += "&gt;"; break; case '"': out += "&quot;"; break;
    case '\'': out += "&#39;"; break; default: if (static_cast<unsigned char>(c) >= 32) out += c;
    }
    return out;
}
std::string decode(const std::string& text) {
    auto hex = [](char c) { if(c >= '0' && c <= '9') return c - '0'; c = static_cast<char>(std::tolower(static_cast<unsigned char>(c))); return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    std::string result;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '%' && i + 2 < text.size() && hex(text[i+1]) >= 0 && hex(text[i+2]) >= 0) {
            result += static_cast<char>(hex(text[i+1]) * 16 + hex(text[i+2])); i += 2;
        } else result += text[i] == '+' ? ' ' : text[i];
    }
    return result;
}
void sendResponse(SOCKET socket,int status,const std::string& type,const std::string& body) {
    const std::string reason = status == 200 ? "OK" : status == 404 ? "Not Found" : "Bad Request";
    const std::string response = "HTTP/1.1 " + std::to_string(status) + " " + reason +
        "\r\nContent-Type: " + type + "; charset=utf-8\r\nContent-Length: " + std::to_string(body.size()) +
        "\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
        "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'\r\n\r\n" + body;
    size_t offset = 0;
    while (offset < response.size()) {
        const int sent = send(socket,response.data()+offset,static_cast<int>(response.size()-offset),0);
        if (sent <= 0) break;
        offset += sent;
    }
}
std::string page(const std::string& domain) {
    fg::Json decision;
    try { decision = fg::Client{}.call("web.presentation",{{"host",domain}}); } catch (...) {}
    const auto settings=decision.value("settings",fg::Json::object());
    auto enabled=[&](const char* key){return settings.value(key,std::string("true"))!="false";};
    const bool serviceOk = decision.value("ok",false);
    const bool blocked = serviceOk && decision.value("blocked",false);
    const auto profile = blocked ? decision.value("profile_name",std::string("Active profile")) : std::string("No active matching block");
    const auto remaining = std::clamp<std::int64_t>(decision.value("remaining",std::int64_t(0)),0,315360000);
    std::string html = R"html(<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>FocusGuard · Take back your focus</title><style>
:root{color-scheme:dark light;--bg:#0a1422;--card:#101f31;--text:#ebf7ff;--muted:#93b1c7;--line:#273f53;--accent:#38bdf8;--brand:#0284c7}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:16px/1.6 'Segoe UI',sans-serif;min-height:100vh;display:grid;place-items:center;padding:48px 20px}.card{max-width:700px;width:100%;background:var(--card);padding:48px;border:1px solid var(--line);border-radius:20px;box-shadow:0 20px 70px #0003}.brand{display:flex;align-items:center;gap:12px;font-weight:650;font-size:20px}.shield{width:36px;height:40px;display:grid;place-items:center;background:var(--brand);color:#fff;clip-path:polygon(50% 0,94% 15%,88% 67%,50% 100%,12% 67%,6% 15%)}.eyebrow{font-size:12px;letter-spacing:.15em;text-transform:uppercase;color:var(--accent);margin-top:42px}h1{font-size:36px;line-height:1.2;letter-spacing:-1px;overflow-wrap:anywhere;margin:12px 0 18px}.muted{color:var(--muted)}.detail{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;border-block:1px solid var(--line);padding:20px 0;margin:26px 0}.label{font-size:12px;color:var(--muted)}.value{font-size:18px;font-weight:600}blockquote{margin:24px 0;font-size:20px}footer{font-size:12px;color:var(--muted);margin-top:32px}.badge{padding:3px 10px;border-radius:20px;background:#38bdf81a;color:var(--accent);font-size:11px;margin-left:auto}.test{position:fixed;bottom:0;left:0;right:0;background:#f59e0b;color:#211606;text-align:center;font-size:12px;padding:6px}.notice{padding:12px 16px;border-radius:8px;background:#ffffff08;border:1px solid var(--line);font-size:13px}@media(prefers-color-scheme:light){:root{--bg:#f5faff;--card:#fff;--text:#142d41;--muted:#5e798c;--line:#d9e7f1;--accent:#0284c7}}@media(max-width:520px){.card{padding:28px}h1{font-size:28px}}
</style><main class="card"><div class="brand"><span class="shield">✓</span>FocusGuard<span class="badge">LOCAL PREVIEW</span></div><div class="eyebrow">Make room for what matters</div><h1>)html";
    html += escape(domain.empty() ? "Your focus comes first." : domain);
    html += "</h1><p class=\"muted\">";
    html += !serviceOk ? "The FocusGuard service is unavailable. This page cannot determine whether a rule is active."
                      : blocked ? "This website matches an active focus rule. Return to the work you chose to protect."
                                : "This website does not currently match an active block. This is a preview of your focus page.";
    html += "</p>";
    const auto theme=settings.value("web.block_page_theme",std::string("system"));
    if(theme=="light")html+="<style>:root{--bg:#f5faff;--card:#fff;--text:#142d41;--muted:#5e798c;--line:#d9e7f1;--accent:#0284c7}</style>";
    else if(theme=="dark")html+="<style>:root{--bg:#0a1422;--card:#101f31;--text:#ebf7ff;--muted:#93b1c7;--line:#273f53;--accent:#38bdf8}</style>";
    const auto custom=settings.value("web.block_page_custom_message",std::string{});
    if(!custom.empty())html+="<p>"+escape(custom)+"</p>";
    if(enabled("web.block_page_show_profile")||enabled("web.block_page_show_timer")){
        html+="<div class=\"detail\">";
        if(enabled("web.block_page_show_profile"))html+="<div><div class=\"label\">PROFILE</div><div class=\"value\">"+escape(profile)+"</div></div>";
        if(enabled("web.block_page_show_timer"))html+="<div><div class=\"label\">TIME REMAINING</div><div class=\"value\" id=\"timer\">"+
            std::string(blocked?(remaining?"Counting down...":"Until the profile is disabled"):"-")+"</div></div>";
        html+="</div>";
    }
    if(enabled("web.block_page_show_quote"))html += "<blockquote>You do not have to do it all. Choose the next meaningful step.</blockquote>";
    html += "<div class=\"notice\">This local page previews your rules. Windows blocks connections by IP address; websites are not redirected here. HTTPS interception is unavailable.</div><footer>Private by design. This page uses no external resources.</footer></main>";
    if (fg::TestBuild) html += "<div class=\"test\">FocusGuard TEST BUILD - Local block-page preview</div>";
    if (blocked && remaining > 0 && enabled("web.block_page_show_timer")) html += "<script>let remaining=" + std::to_string(remaining) +
        ";function tick(){const t=document.getElementById('timer');t.textContent=remaining>0?Math.floor(remaining/3600)+'h '+Math.floor(remaining%3600/60)+'m '+remaining%60+'s':'Recheck your active profiles';if(remaining>0)remaining--;}tick();setInterval(tick,1000);</script>";
    html += "</html>"; return html;
}
void serve(SOCKET connection, unsigned short previewPort) {
    DWORD timeout = 2000;
    setsockopt(connection,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));
    setsockopt(connection,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));
    std::string request;
    std::array<char,2048> buffer{};
    const auto deadline=GetTickCount64()+2000;
    while (request.find("\r\n\r\n") == std::string::npos && request.size() < 8192) {
        if(GetTickCount64()>=deadline)return;
        const int got = recv(connection,buffer.data(),static_cast<int>(buffer.size()),0);
        if (got <= 0) return;
        request.append(buffer.data(),got);
    }
    const auto lineEnd = request.find("\r\n"), pathEnd = request.find(' ',4);
    if (!request.starts_with("GET ") || lineEnd == std::string::npos || pathEnd == std::string::npos || pathEnd > lineEnd || request.size() >= 8192) {
        sendResponse(connection,400,"text/plain","Only a small local GET request is supported."); return;
    }
    const auto target = request.substr(4,pathEnd-4);
    std::string headers = request.substr(lineEnd);
    std::transform(headers.begin(),headers.end(),headers.begin(),[](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const auto hostStart = headers.find("\r\nhost:");
    if (hostStart == std::string::npos) { sendResponse(connection,400,"text/plain","Local Host header required."); return; }
    auto host = headers.substr(hostStart+7,headers.find("\r\n",hostStart+7)-(hostStart+7));
    while (!host.empty() && host.front() == ' ') host.erase(host.begin());
    while (!host.empty() && host.back() == ' ') host.pop_back();
    const auto port = std::to_string(previewPort);
    if (host != "127.0.0.1:" + port && host != "localhost:" + port) { sendResponse(connection,400,"text/plain","Only the local FocusGuard host is accepted."); return; }
    if (target == "/health") {
        sendResponse(connection,200,"application/json",fg::Json({{"ok",true},{"http",true},{"https",false},
            {"port",previewPort},{"mode","local-block-page-preview"}}).dump()); return;
    }
    if (target != "/" && target != "/blocked" && !target.starts_with("/blocked?")) { sendResponse(connection,404,"text/plain","Not found."); return; }
    std::string domain = "example.com";
    const auto query = target.find('?');
    if (query != std::string::npos) {
        auto params = target.substr(query+1);
        while (!params.empty()) {
            const auto end = params.find('&'); const auto item = params.substr(0,end);
            if (item.starts_with("domain=")) domain = decode(item.substr(7));
            if (end == std::string::npos) break;
            params.erase(0,end+1);
        }
    }
    if (domain.size() > 253) { sendResponse(connection,400,"text/plain","Domain is too long."); return; }
    sendResponse(connection,200,"text/html",page(domain));
}
}
int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int) {
    // An explicit port lets smoke tests coexist with an installed preview. This
    // changes only this loopback listener, never service settings or enforcement.
    unsigned short port = fg::HttpPort;
    if (!previewPort(port)) return 64;
    WSADATA data{}; if (WSAStartup(MAKEWORD(2,2),&data) != 0) return 1;
    SOCKET listener = socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if (listener == INVALID_SOCKET) { WSACleanup(); return 2; }
    BOOL exclusive = TRUE;
    setsockopt(listener,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<const char*>(&exclusive),sizeof(exclusive));
    sockaddr_in address{}; address.sin_family = AF_INET; address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener,reinterpret_cast<sockaddr*>(&address),sizeof(address)) == SOCKET_ERROR || listen(listener,16) == SOCKET_ERROR) {
        closesocket(listener); WSACleanup(); return 3;
    }
    const std::wstring readyName = std::wstring(L"Local\\FocusGuardProxyReady") + (fg::TestBuild ? L"Test" : L"") +
        (port == fg::HttpPort ? std::wstring{} : L"Port" + std::to_wstring(port));
    HANDLE ready = CreateEventW(nullptr,TRUE,FALSE,readyName.c_str());
    if (ready) SetEvent(ready);
    for (;;) {
        SOCKET connection = accept(listener,nullptr,nullptr);
        if (connection == INVALID_SOCKET) break;
        try { serve(connection, port); } catch (...) { sendResponse(connection,400,"text/plain","Unable to prepare this page."); }
        // Send FIN after the response, then drain a bounded rejected request body.
        // Closing with unread POST bytes can otherwise reset an already-sent 400.
        shutdown(connection,SD_SEND);
        char discarded[2048];int drained=0;const auto closeDeadline=GetTickCount64()+2000;
        while(drained<8192 && GetTickCount64()<closeDeadline){int n=recv(connection,discarded,sizeof(discarded),0);if(n<=0)break;drained+=n;}
        closesocket(connection);
    }
    if (ready) { ResetEvent(ready); CloseHandle(ready); }
    closesocket(listener); WSACleanup(); return 0;
}
