#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "updates.h"
#include <windows.h>
#include <winhttp.h>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <cctype>
#include <vector>

namespace fg {
namespace {
std::wstring widen(const std::string& text){
    if(text.empty())return {};
    const int size=MultiByteToWideChar(CP_UTF8,0,text.data(),static_cast<int>(text.size()),nullptr,0);
    std::wstring result(static_cast<size_t>(std::max(size,0)),L'\0');
    if(size>0)MultiByteToWideChar(CP_UTF8,0,text.data(),static_cast<int>(text.size()),result.data(),size);
    return result;
}
std::vector<long long> parts(std::string version){
    if(!version.empty()&&(version[0]=='v'||version[0]=='V'))version.erase(0,1);
    std::vector<long long> numbers;long long current=-1;
    for(char c:version){
        if(std::isdigit(static_cast<unsigned char>(c))){current=(current<0?0:current)*10+(c-'0');if(current>1000000000)return numbers;}
        else if(c=='.'&&current>=0){numbers.push_back(current);current=-1;}
        else break;   // a suffix such as "-beta" ends the numeric part
    }
    if(current>=0)numbers.push_back(current);
    return numbers;
}
struct Handle {
    HINTERNET value=nullptr;
    explicit Handle(HINTERNET h):value(h){}
    ~Handle(){if(value)WinHttpCloseHandle(value);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
    explicit operator bool()const{return value!=nullptr;}
};
std::wstring systemError(const wchar_t* step){
    const DWORD code=GetLastError();
    if(code==ERROR_WINHTTP_TIMEOUT)return L"GitHub did not answer in time. Check your internet connection.";
    if(code==ERROR_WINHTTP_NAME_NOT_RESOLVED||code==ERROR_WINHTTP_CANNOT_CONNECT)return L"GitHub could not be reached. Check your internet connection.";
    if(code==ERROR_WINHTTP_SECURE_FAILURE)return L"The secure connection to GitHub could not be verified.";
    return std::wstring(L"The update check failed while ")+step+L" (error "+std::to_wstring(code)+L").";
}
}

int compareVersions(const std::string& a,const std::string& b){
    const auto left=parts(a),right=parts(b);
    for(size_t i=0;i<std::max(left.size(),right.size());++i){
        const long long x=i<left.size()?left[i]:0,y=i<right.size()?right[i]:0;
        if(x!=y)return x<y?-1:1;
    }
    return 0;
}

UpdateInfo checkLatestRelease(const std::string& repo,const std::string& currentVersion){
    UpdateInfo info;
    // The repository is a build-time constant; refuse anything that is not "owner/name".
    const auto slash=repo.find('/');
    bool valid=!repo.empty()&&slash!=std::string::npos&&slash>0&&slash+1<repo.size()&&repo.find('/',slash+1)==std::string::npos;
    for(char c:repo)valid=valid&&(std::isalnum(static_cast<unsigned char>(c))||c=='-'||c=='_'||c=='.'||c=='/');
    if(!valid){info.error=L"This build has no update source configured.";return info;}

    Handle session(WinHttpOpen(L"FocusGuard-UpdateCheck/1.0",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0));
    if(!session){info.error=systemError(L"starting");return info;}
    WinHttpSetTimeouts(session.value,8000,8000,8000,10000);
    DWORD protocols=WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2|WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    WinHttpSetOption(session.value,WINHTTP_OPTION_SECURE_PROTOCOLS,&protocols,sizeof(protocols));   // TLS 1.3 is ignored where unsupported
    Handle connection(WinHttpConnect(session.value,L"api.github.com",INTERNET_DEFAULT_HTTPS_PORT,0));
    if(!connection){info.error=systemError(L"connecting");return info;}
    const std::wstring path=L"/repos/"+widen(repo)+L"/releases/latest";
    Handle request(WinHttpOpenRequest(connection.value,L"GET",path.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE));
    if(!request){info.error=systemError(L"preparing the request");return info;}
    DWORD redirects=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(request.value,WINHTTP_OPTION_REDIRECT_POLICY,&redirects,sizeof(redirects));
    const wchar_t headers[]=L"Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n";
    if(!WinHttpSendRequest(request.value,headers,static_cast<DWORD>(-1L),WINHTTP_NO_REQUEST_DATA,0,0,0)||!WinHttpReceiveResponse(request.value,nullptr)){
        info.error=systemError(L"contacting GitHub");return info;}
    DWORD status=0,size=sizeof(status);
    WinHttpQueryHeaders(request.value,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&status,&size,WINHTTP_NO_HEADER_INDEX);
    if(status==404){info.error=L"No release has been published yet.";return info;}
    if(status==403||status==429){info.error=L"GitHub is limiting requests right now. Try again later.";return info;}
    if(status!=200){info.error=L"GitHub answered with HTTP "+std::to_wstring(status)+L".";return info;}

    std::string body;
    for(;;){
        DWORD available=0;if(!WinHttpQueryDataAvailable(request.value,&available)){info.error=systemError(L"reading the answer");return info;}
        if(available==0)break;
        if(body.size()+available>2*1024*1024){info.error=L"GitHub's answer was unexpectedly large.";return info;}
        std::string chunk(available,'\0');DWORD read=0;
        if(!WinHttpReadData(request.value,chunk.data(),available,&read)){info.error=systemError(L"reading the answer");return info;}
        body.append(chunk.data(),read);
    }
    try{
        const auto release=nlohmann::json::parse(body);
        if(release.value("draft",false)||release.value("prerelease",false)){info.error=L"No stable release has been published yet.";return info;}
        std::string tag=release.value("tag_name",std::string());
        if(!tag.empty()&&(tag[0]=='v'||tag[0]=='V'))tag.erase(0,1);
        if(parts(tag).empty()){info.error=L"The latest release has no version number.";return info;}
        // Only ever open this project's own release pages.
        const std::string url=release.value("html_url",std::string()),expected="https://github.com/"+repo+"/releases/";
        info.url=widen(url.compare(0,expected.size(),expected)==0?url:expected+"latest");
        info.latest=widen(tag);info.newer=compareVersions(tag,currentVersion)>0;info.ok=true;
    }catch(const std::exception&){info.error=L"GitHub's answer could not be read.";}
    return info;
}
}
