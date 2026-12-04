#include "policy.h"
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "client.h"
#else
#include <arpa/inet.h>
#endif
#include <algorithm>
#include <array>
#include <cctype>
#include <regex>
#include <stdexcept>
#include <cstdio>
#include <limits>

namespace fg {
void TimerClock::restore(std::int64_t epochSeconds,std::uint64_t uptimeMilliseconds) {
    if(epochSeconds<0) throw std::runtime_error("Invalid clock checkpoint.");
    anchored_=true; epoch_=epochSeconds; uptime_=uptimeMilliseconds;
}
std::int64_t TimerClock::sample(std::int64_t wallSeconds,std::uint64_t uptimeMilliseconds,bool protect) {
    if(!protect) { anchored_=false; return wallSeconds; }
    if(wallSeconds<0) throw std::runtime_error("Invalid clock value.");
    if(!anchored_ || uptimeMilliseconds<uptime_) {
        epoch_=anchored_?std::max(epoch_,wallSeconds):wallSeconds;
        uptime_=uptimeMilliseconds; anchored_=true;
    }
    const auto elapsed=(uptimeMilliseconds-uptime_)/1000;
    if(elapsed>static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()-epoch_))
        throw std::runtime_error("Clock value is outside the supported range.");
    return epoch_+static_cast<std::int64_t>(elapsed);
}
namespace {
std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}
std::tm local(std::time_t t) {
    std::tm r{};
#ifdef _WIN32
    localtime_s(&r, &t);
#else
    localtime_r(&t, &r);
#endif
    return r;
}
std::tm toLocal(const TimeZoneRules* zone, std::time_t t) { return zone ? zone->toLocal(t) : local(t); }
std::time_t fromLocal(const TimeZoneRules* zone, std::tm& t) { return zone ? zone->fromLocal(t) : std::mktime(&t); }
std::int64_t floorDiv(std::int64_t a, std::int64_t b) { auto q = a / b; if ((a % b != 0) && ((a < 0) != (b < 0))) --q; return q; }
// Proleptic Gregorian day numbers relative to 1970-01-01 (H. Hinnant's algorithms).
std::int64_t daysFromCivil(std::int64_t y, unsigned m, unsigned d) {
    y -= m <= 2;
    const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
    const auto yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}
void civilFromDays(std::int64_t z, std::int64_t& y, unsigned& m, unsigned& d) {
    z += 719468;
    const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const auto doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1; m = mp < 10 ? mp + 3 : mp - 9;
    y = static_cast<std::int64_t>(yoe) + era * 400 + (m <= 2);
}
// Carries out-of-range fields like std::mktime and fills tm_wday/tm_yday.
// Limited to the years a Windows SYSTEMTIME can represent.
bool normalizeCivil(std::tm& t) {
    std::int64_t seconds = static_cast<std::int64_t>(t.tm_hour) * 3600 + static_cast<std::int64_t>(t.tm_min) * 60 + t.tm_sec;
    const auto carry = floorDiv(seconds, 86400); seconds -= carry * 86400;
    const std::int64_t months = static_cast<std::int64_t>(t.tm_year) * 12 + t.tm_mon;
    const auto yearIndex = floorDiv(months, 12);
    const auto month = static_cast<unsigned>(months - yearIndex * 12) + 1;
    const auto days = daysFromCivil(yearIndex + 1900, month, 1) + t.tm_mday - 1 + carry;
    std::int64_t y = 0; unsigned m = 0, d = 0; civilFromDays(days, y, m, d);
    if (y < 1601 || y > 30827) return false;
    t.tm_year = static_cast<int>(y - 1900); t.tm_mon = static_cast<int>(m) - 1; t.tm_mday = static_cast<int>(d);
    t.tm_hour = static_cast<int>(seconds / 3600); t.tm_min = static_cast<int>(seconds % 3600 / 60); t.tm_sec = static_cast<int>(seconds % 60);
    t.tm_wday = static_cast<int>(days + 4 - floorDiv(days + 4, 7) * 7); // 1970-01-01 was a Thursday.
    t.tm_yday = static_cast<int>(days - daysFromCivil(y, 1, 1)); t.tm_isdst = 0;
    return true;
}
#ifdef _WIN32
constexpr std::int64_t kEpochDifference = 11644473600LL; // 1601-01-01 to 1970-01-01, seconds
class WindowsTimeZone final : public TimeZoneRules {
public:
    // With automatic daylight saving off, Windows uses standard time all year.
    // The *Ex conversions always apply a named zone's daylight rules (even with
    // DynamicDaylightTimeDisabled), so that case uses the fixed offset directly.
    WindowsTimeZone(const DYNAMIC_TIME_ZONE_INFORMATION& info, bool standardOnly)
        : info_(info), standardOnly_(standardOnly), offset_(-60LL * (info.Bias + info.StandardBias)) {}
    std::tm toLocal(std::time_t time) const override {
        if (standardOnly_) {
            const std::int64_t civil = static_cast<std::int64_t>(time) + offset_;
            const auto days = floorDiv(civil, 86400);
            std::tm result{}; result.tm_year = 70; result.tm_mday = 1 + static_cast<int>(days); result.tm_sec = static_cast<int>(civil - days * 86400);
            normalizeCivil(result); return result;
        }
        // Never throw into the service loop. A failed conversion (which valid
        // epoch values do not produce) falls back to the runtime's local zone.
        if (time < 0) return local(time);
        ULARGE_INTEGER ticks{}; ticks.QuadPart = (static_cast<ULONGLONG>(time) + kEpochDifference) * 10000000ULL;
        FILETIME file{ticks.LowPart, ticks.HighPart}; SYSTEMTIME utc{}, civil{};
        if (!FileTimeToSystemTime(&file, &utc) || !SystemTimeToTzSpecificLocalTimeEx(&info_, &utc, &civil)) return local(time);
        std::tm result{}; result.tm_year = civil.wYear - 1900; result.tm_mon = civil.wMonth - 1; result.tm_mday = civil.wDay;
        result.tm_hour = civil.wHour; result.tm_min = civil.wMinute; result.tm_sec = civil.wSecond;
        normalizeCivil(result); return result;
    }
    std::time_t fromLocal(std::tm& time) const override {
        if (!normalizeCivil(time)) return -1;
        if (standardOnly_)
            return static_cast<std::time_t>(daysFromCivil(time.tm_year + 1900, static_cast<unsigned>(time.tm_mon + 1), static_cast<unsigned>(time.tm_mday)) * 86400
                + time.tm_hour * 3600 + time.tm_min * 60 + time.tm_sec - offset_);
        SYSTEMTIME civil{}, utc{};
        civil.wYear = static_cast<WORD>(time.tm_year + 1900); civil.wMonth = static_cast<WORD>(time.tm_mon + 1);
        civil.wDayOfWeek = static_cast<WORD>(time.tm_wday); civil.wDay = static_cast<WORD>(time.tm_mday);
        civil.wHour = static_cast<WORD>(time.tm_hour); civil.wMinute = static_cast<WORD>(time.tm_min); civil.wSecond = static_cast<WORD>(time.tm_sec);
        FILETIME file{};
        if (!TzSpecificLocalTimeToSystemTimeEx(&info_, &civil, &utc) || !SystemTimeToFileTime(&utc, &file)) return -1;
        ULARGE_INTEGER ticks{}; ticks.LowPart = file.dwLowDateTime; ticks.HighPart = file.dwHighDateTime;
        return static_cast<std::time_t>(static_cast<std::int64_t>(ticks.QuadPart / 10000000ULL) - kEpochDifference);
    }
private:
    DYNAMIC_TIME_ZONE_INFORMATION info_;
    bool standardOnly_;
    std::int64_t offset_; // seconds east of UTC in standard time
};
#endif
std::string date(const std::tm& t) { char out[32]{}; std::strftime(out, sizeof(out), "%Y-%m-%d", &t); return out; }
int minute(const std::string& s,bool allowEndOfDay=false) {
    if (s.size() != 5 || s[2] != ':' || !std::isdigit(static_cast<unsigned char>(s[0])) ||
        !std::isdigit(static_cast<unsigned char>(s[1])) || !std::isdigit(static_cast<unsigned char>(s[3])) ||
        !std::isdigit(static_cast<unsigned char>(s[4]))) throw std::runtime_error("Times must use HH:MM in 24-hour format.");
    int h = (s[0]-'0')*10+s[1]-'0', m = (s[3]-'0')*10+s[4]-'0';
    if(allowEndOfDay && h==24 && m==0) return 1440;
    if(h > 23 || m > 59) throw std::runtime_error("Time is outside the valid 24-hour range.");
    return h*60+m;
}
bool validDate(const std::string& s) {
    if(s.size()!=10 || s[4]!='-' || s[7]!='-') return false;
    for (int i=0;i<10;++i) if(i!=4 && i!=7 && !std::isdigit(static_cast<unsigned char>(s[i]))) return false;
    int y=std::stoi(s.substr(0,4)), m=std::stoi(s.substr(5,2)), d=std::stoi(s.substr(8,2));
    static constexpr int lengths[]{31,28,31,30,31,30,31,31,30,31,30,31};
    if(y<1970 || y>9998 || m<1 || m>12) return false;
    int days=lengths[m-1]+(m==2 && y%4==0 && (y%100!=0 || y%400==0));
    return d>=1 && d<=days;
}
std::string patternBody(std::string s) {
    if(s.size()>1 && s.front()=='/' && s.back()=='/') s=s.substr(1,s.size()-2);
    return s;
}
void validateRegex(const std::string& input) {
    std::string s=patternBody(input);
    if(s.size()>256) throw std::runtime_error("Regular expressions are limited to 256 characters.");
    // std::regex is backtracking. Reject constructs that permit nested or ambiguous repetition.
    // This intentionally supports a conservative regular-expression subset for a service-side matcher.
    bool escaped=false, inClass=false;
    for(size_t i=0;i<s.size();++i) {
        char c=s[i];
        if(escaped) { if(c>='1' && c<='9') throw std::runtime_error("Backreferences are not supported."); escaped=false; continue; }
        if(c=='\\') { escaped=true; continue; }
        if(c=='[') inClass=true;
        if(c==']') inClass=false;
        if(!inClass && (c=='(' || c==')' || c=='|' || c=='{'))
            throw std::runtime_error("Use simple regex patterns without groups, alternatives, or counted repetitions.");
    }
    size_t repetitions=0;
    for(char c:s) if(c=='*' || c=='+') ++repetitions;
    if(repetitions>2) throw std::runtime_error("Use at most two unbounded repetitions in a regular expression.");
    try { std::regex p(s, std::regex::ECMAScript | std::regex::icase); }
    catch(const std::regex_error&) { throw std::runtime_error("The regular expression is invalid."); }
}
bool regexMatch(const std::string& p, const std::string& text, bool search=false) {
    if(text.size()>512) return false;
    try { validateRegex(p); std::regex re(patternBody(p),std::regex::ECMAScript|std::regex::icase);
        return search?std::regex_search(text,re):std::regex_match(text,re);
    } catch(...) { return false; }
}
// A process reports one line per window. Each title is matched on its own and
// bounded in length, so a long title or many windows cannot evade a title rule.
bool regexSearchLines(const std::string& p, const std::string& text) {
    try {
        validateRegex(p); const std::regex re(patternBody(p),std::regex::ECMAScript|std::regex::icase);
        for(std::size_t begin=0;begin<text.size();) {
            auto end=text.find('\n',begin); if(end==std::string::npos) end=text.size();
            if(end>begin) { const auto line=truncateUtf8(text.substr(begin,end-begin),512); if(std::regex_search(line,re)) return true; }
            begin=end+1;
        }
    } catch(...) { }
    return false;
}
int ipAddress(const std::string& value, std::array<unsigned char,16>& data) {
    if(inet_pton(AF_INET,value.c_str(),data.data())==1) return 4;
    if(inet_pton(AF_INET6,value.c_str(),data.data())==1) return 16;
    return 0;
}
bool ipMatches(const std::string& network, const std::string& host, bool cidr) {
    auto slash=network.find('/');
    if(cidr && slash==std::string::npos) return false;
    std::array<unsigned char,16> a{}, b{};
    int size=ipAddress(network.substr(0,slash),a);
    if(!size || ipAddress(host,b)!=size) return false;
    int bits=size*8;
    if(cidr) {
        std::string suffix=network.substr(slash+1);
        if(suffix.empty() || suffix.size()>3 || suffix.find_first_not_of("0123456789")!=std::string::npos) return false;
        bits=std::stoi(suffix);
        if(bits<0 || bits>size*8) return false;
    }
    for(int i=0;i<bits/8;++i) if(a[i]!=b[i]) return false;
    return !(bits%8) || ((a[bits/8] ^ b[bits/8]) & (0xff << (8-bits%8)))==0;
}
}

std::string truncateUtf8(std::string text, std::size_t maximum) {
    if(text.size()<=maximum) return text;
    // Back up over continuation bytes so the cut lands on a character boundary.
    while(maximum>0 && (static_cast<unsigned char>(text[maximum])&0xC0)==0x80) --maximum;
    text.resize(maximum); return text;
}
std::string normalizeHost(std::string s) {
    if(s.size()>2048) return {};
    auto first=s.find_first_not_of(" \t\r\n");
    if(first==std::string::npos) return {};
    s=s.substr(first,s.find_last_not_of(" \t\r\n")-first+1);
    auto scheme=s.find("://"); if(scheme!=std::string::npos) s.erase(0,scheme+3);
    s=s.substr(0,s.find_first_of("/?#"));
    auto at=s.rfind('@'); if(at!=std::string::npos) s.erase(0,at+1);
    if(!s.empty() && s.front()=='[') {
        auto end=s.find(']'); if(end==std::string::npos) return {}; s=s.substr(1,end-1);
    } else if(std::count(s.begin(),s.end(),':')==1) s=s.substr(0,s.find(':'));
    while(!s.empty() && s.back()=='.') s.pop_back();
    if(s.size()>253 || s.find_first_of(" \t\r\n\\")!=std::string::npos) return {};
    return lower(s);
}
bool wildcardMatches(const std::string& pattern, const std::string& text) {
    size_t p=0,t=0,star=std::string::npos,retry=0;
    while(t<text.size()) {
        if(p<pattern.size() && (pattern[p]=='?' || pattern[p]==text[t])) { ++p; ++t; }
        else if(p<pattern.size() && pattern[p]=='*') { star=p++; retry=t; }
        else if(star!=std::string::npos) { p=star+1; t=++retry; }
        else return false;
    }
    while(p<pattern.size() && pattern[p]=='*') ++p;
    return p==pattern.size();
}
const std::map<std::string,std::vector<std::string>>& builtinCategories() {
    static const std::map<std::string,std::vector<std::string>> categories{
        {"Social Media",{"facebook.com","instagram.com","x.com","twitter.com","tiktok.com","reddit.com","snapchat.com","threads.net","pinterest.com","tumblr.com"}},
        {"Video Streaming",{"youtube.com","youtu.be","netflix.com","twitch.tv","vimeo.com","dailymotion.com","hulu.com","disneyplus.com","primevideo.com","bilibili.com"}},
        {"Gaming",{"steampowered.com","steamcommunity.com","epicgames.com","roblox.com","battle.net","ea.com","gog.com","itch.io","chess.com","poki.com"}},
        {"News",{"cnn.com","bbc.com","bbc.co.uk","nytimes.com","theguardian.com","reuters.com","apnews.com","foxnews.com","aljazeera.com"}},
        {"Shopping",{"amazon.com","ebay.com","aliexpress.com","walmart.com","etsy.com","temu.com","daraz.com.bd","target.com"}},
        {"Messaging",{"discord.com","discord.gg","web.whatsapp.com","telegram.org","web.telegram.org","messenger.com","slack.com"}},
        {"Adult Content",{"pornhub.com","xvideos.com","xnxx.com","xhamster.com","redtube.com","youporn.com"}},
        {"Gambling",{"bet365.com","stake.com","pokerstars.com","draftkings.com","fanduel.com","betway.com"}}
    }; return categories;
}
bool websiteMatches(const std::string& match,const std::string& value,const std::string& input) {
    auto host=normalizeHost(input); if(host.empty()) return false;
    if(match=="exact") return host==normalizeHost(value);
    if(match=="domain") {const auto root=normalizeHost(value);return !root.empty()&&(host==root||host.ends_with("."+root));}
    if(match=="wildcard") return wildcardMatches(lower(value),host);
    if(match=="regex") return regexMatch(value,host);
    if(match=="ip" || match=="cidr") return ipMatches(lower(value),host,match=="cidr");
    if(match=="category") {
        auto it=builtinCategories().find(value); if(it==builtinCategories().end()) return false;
        for(const auto& d:it->second) if(host==d || (host.size()>d.size() && host.ends_with("."+d))) return true;
    }
    return false;
}
bool appMatches(const std::string& match,const std::string& value,const std::string& name,const std::string& path,const std::string& pfn,const std::string& title) {
    if(match=="exe_name") return lower(value)==lower(name);
    if(match=="exe_path") {
        auto a=lower(value),b=lower(path); std::replace(a.begin(),a.end(),'/','\\'); std::replace(b.begin(),b.end(),'/','\\');
        return a==b;
    }
    if(match=="store_pfn") return lower(value)==lower(pfn);
    if(match=="window_title") return value.starts_with('/')?regexSearchLines(value,title):lower(title).find(lower(value))!=std::string::npos;
    return false;
}
void validateRule(const std::string& target,const std::string& match,const std::string& value) {
    if(value.empty() || value.size()>2048 || value.find('\0')!=std::string::npos) throw std::runtime_error("Enter a rule value of 1 to 2048 characters.");
    if(target=="website") {
        if(match=="regex") validateRegex(value);
        else if(match=="ip" || match=="cidr") { if(!ipMatches(value,value.substr(0,value.find('/')),match=="cidr")) throw std::runtime_error("Enter a valid IPv4 or IPv6 address or CIDR network."); }
        else if(match=="category") { if(!builtinCategories().contains(value)) throw std::runtime_error("Unknown website category."); }
        else if(match=="exact"||match=="domain") { if(normalizeHost(value).empty() || value.find_first_of("*?")!=std::string::npos) throw std::runtime_error("Enter a valid hostname, URL or IP address."); }
        else if(match=="wildcard") { if(value.size()>253 || value.find_first_of(" /\\\t\r\n")!=std::string::npos) throw std::runtime_error("Wildcard rules must be hostnames, such as *.example.com."); }
        else throw std::runtime_error("Unknown website match type.");
    } else if(target=="app") {
        if(match!="exe_name" && match!="exe_path" && match!="store_pfn" && match!="window_title") throw std::runtime_error("Unknown application match type.");
        if(match=="exe_name" && (value.find_first_of("/\\")!=std::string::npos || !lower(value).ends_with(".exe"))) throw std::runtime_error("Use an executable name such as game.exe.");
        if(match=="exe_path" && !(value.size()>3 && std::isalpha(static_cast<unsigned char>(value[0])) && value[1]==':' && (value[2]=='\\' || value[2]=='/')) && !value.starts_with("\\\\")) throw std::runtime_error("Use a complete application path.");
        if(match=="window_title" && value.starts_with('/')) validateRegex(value);
        if(match=="store_pfn") {
            // <package name>_<13-character publisher ID>. Anything else, such as an
            // executable name, would never match and silently do nothing.
            const auto at=value.rfind('_');
            const auto name=at==std::string::npos?std::string{}:value.substr(0,at),publisher=at==std::string::npos?std::string{}:value.substr(at+1);
            if(name.size()<3 || name.size()>50 || name.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-")!=std::string::npos ||
               publisher.size()!=13 || publisher.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")!=std::string::npos)
                throw std::runtime_error("Use a Store package family name, such as Microsoft.WindowsCalculator_8wekyb3d8bbwe. Pick a running app from the list or run Get-AppxPackage in PowerShell.");
        }
    } else throw std::runtime_error("Unknown rule target.");
}
void validateSchedule(const Json& s) {
    const auto recurrence=s.value("recurrence","weekly");
    if(recurrence!="daily" && recurrence!="weekly" && recurrence!="one_time" && recurrence!="custom") throw std::runtime_error("Unknown recurrence type.");
    auto start=s.value("start_date",""),end=s.value("end_date","");
    if((!start.empty() && !validDate(start)) || (!end.empty() && !validDate(end)) || (!start.empty() && !end.empty() && end<start)) throw std::runtime_error("Enter a valid date range using YYYY-MM-DD.");
    if(recurrence=="one_time" && (start.empty() || end.empty())) throw std::runtime_error("One-time schedules need both a start and end date.");
    int days=s.value("days",127); if(days<0 || days>127 || ((recurrence=="weekly" || recurrence=="custom") && days==0)) throw std::runtime_error("Select at least one day of the week.");
    if(!s.contains("windows") || !s["windows"].is_array() || s["windows"].empty() || s["windows"].size()>32) throw std::runtime_error("Add 1 to 32 time windows.");
    for(const auto& w:s["windows"]) {
        int a=minute(w.at("start").get<std::string>()),b=minute(w.at("end").get<std::string>(),true);
        if(a==b) throw std::runtime_error("Start and end time must differ. For all day use 00:00 to 23:59.");
    }
    for(const auto* key:{"pre_minutes","post_minutes"}) if(s.value(key,0)<0 || s.value(key,0)>1440) throw std::runtime_error("Hard-mode buffers must be between 0 and 1440 minutes.");
    for(const auto* key:{"work_minutes","break_minutes"}) if(s.value(key,25)<1 || s.value(key,25)>1440) throw std::runtime_error("Work and break durations must be between 1 and 1440 minutes.");
    if(s.value("grace_seconds",0)<0 || s.value("grace_seconds",0)>3600) throw std::runtime_error("Grace period must be between 0 and 3600 seconds.");
}
ScheduleState evaluateSchedule(const Json& s,std::time_t now,const TimeZoneRules* zone) {
    ScheduleState result;
    if(!s.value("enabled",true)) return result;
    const auto recurrence=s.value("recurrence","weekly");
    auto base=toLocal(zone,now); base.tm_hour=12; base.tm_min=0; base.tm_sec=0;
    std::string first=s.value("start_date",""),last=s.value("end_date","");
    // Calendar arithmetic through mktime preserves local-time windows across DST changes.
    // Three previous anchor days cover overnight windows with the maximum pre/post buffer.
    for(int offset=-3;offset<=370;++offset) {
        auto day=base; day.tm_mday+=offset; day.tm_isdst=-1;
        auto anchor=fromLocal(zone,day); if(anchor==-1) continue;
        std::string iso=date(day);
        if((!first.empty() && iso<first) || (!last.empty() && iso>last)) continue;
        if((recurrence=="weekly" || recurrence=="custom") && !(s.value("days",127)&(1<<day.tm_wday))) continue;
        for(const auto& w:s.at("windows")) {
            int start=minute(w.at("start")),end=minute(w.at("end"),true);
            auto begin=day,finish=day; begin.tm_hour=start/60; begin.tm_min=start%60; begin.tm_sec=0; begin.tm_isdst=-1;
            finish.tm_hour=end/60; finish.tm_min=end%60; finish.tm_sec=0; finish.tm_isdst=-1;
            if(end<=start) ++finish.tm_mday;
            auto from=fromLocal(zone,begin),to=fromLocal(zone,finish);
            if(from==-1 || to==-1 || to<=from) continue;
            if(from>now && (!result.nextActivation || from<result.nextActivation)) result.nextActivation=from;
            bool active=now>=from && now<to;
            result.active=result.active||active;
            if(s.value("hard_mode",false) && now>=from-s.value("pre_minutes",0)*60 && now<to+s.value("post_minutes",0)*60) {
                result.hard=true; result.hardRemaining=std::max(result.hardRemaining,static_cast<std::int64_t>(to+s.value("post_minutes",0)*60-now));
            }
            if(!active) continue;
            if(now<from+s.value("grace_seconds",0)) {
                auto remaining=std::min<std::int64_t>(to-now,from+s.value("grace_seconds",0)-now);
                if(!result.graceRemaining || remaining<result.graceRemaining) result.graceRemaining=remaining;
                continue;
            }
            auto remaining=static_cast<std::int64_t>(to-now);
            if(s.value("breaks",false)) {
                auto work=s.value("work_minutes",25)*60,rest=s.value("break_minutes",5)*60;
                auto elapsed=(now-from-s.value("grace_seconds",0))%(work+rest);
                if(elapsed>=work) {
                    result.inBreak=true;
                    auto remaining=std::min<std::int64_t>(to-now,work+rest-elapsed);
                    if(!result.breakRemaining || remaining<result.breakRemaining) result.breakRemaining=remaining;
                    continue;
                }
                remaining=std::min(remaining,static_cast<std::int64_t>(work-elapsed));
            }
            result.blocking=true; result.remaining=std::max(result.remaining,remaining);
        }
        if(offset>7 && result.nextActivation) break;
    }
    if(result.blocking) { result.inBreak=false; result.breakRemaining=0; result.graceRemaining=0; }
    // One-time dates can be more than a year away; compute directly from their first eligible day.
    if(!result.nextActivation && !first.empty() && first>date(base)) {
        auto future=base; future.tm_year=std::stoi(first.substr(0,4))-1900; future.tm_mon=std::stoi(first.substr(5,2))-1; future.tm_mday=std::stoi(first.substr(8,2)); future.tm_isdst=-1;
        auto at=fromLocal(zone,future);
        if(at>now+370LL*86400) { auto next=evaluateSchedule(s,at-86400,zone); result.nextActivation=next.nextActivation; }
    }
    return result;
}
#ifdef _WIN32
std::string currentWindowsTimeZone() {
    DYNAMIC_TIME_ZONE_INFORMATION info{};
    if(GetDynamicTimeZoneInformation(&info)==TIME_ZONE_ID_INVALID || !info.TimeZoneKeyName[0]) return {};
    try { return narrow(info.TimeZoneKeyName)+(info.DynamicDaylightTimeDisabled?"|1":"|0"); } catch(...) { return {}; }
}
std::unique_ptr<TimeZoneRules> windowsTimeZone(const std::string& identity) {
    const auto separator=identity.rfind('|');
    if(separator==std::string::npos || separator==0 || separator+2!=identity.size()) return nullptr;
    std::wstring key;
    try { key=widen(identity.substr(0,separator)); } catch(...) { return nullptr; }
    for(DWORD index=0;index<4096;++index) {
        DYNAMIC_TIME_ZONE_INFORMATION info{};
        if(EnumDynamicTimeZoneInformation(index,&info)!=ERROR_SUCCESS) return nullptr;
        if(_wcsicmp(info.TimeZoneKeyName,key.c_str())!=0) continue;
        return std::make_unique<WindowsTimeZone>(info,identity.back()=='1');
    }
    return nullptr;
}
#endif
}
