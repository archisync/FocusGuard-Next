#include "engine.h"
#include "policy.h"
#include "crypto.h"
#include <windows.h>
#include <sqlite3.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <thread>

namespace {
int checks=0;
void check(bool passed,const char* expression,int line) {
    ++checks; if(!passed) throw std::runtime_error(std::string("Line ")+std::to_string(line)+": "+expression);
}
void stage(const char* name) { std::cout<<"[core] "<<name<<std::endl; }
#define CHECK(...) check((__VA_ARGS__),#__VA_ARGS__,__LINE__)
using fg::Json;
constexpr const char* password="correct horse battery";
struct Workspace {
    std::filesystem::path path=std::filesystem::temp_directory_path()/("FocusGuard-core-tests-"+fg::crypto::hex(fg::crypto::randomBytes(12)));
    Workspace() { std::filesystem::create_directories(path); }
    ~Workspace() { std::error_code ec; std::filesystem::remove_all(path,ec); }
};
Json ok(fg::Engine& e,const std::string& command,const Json& args=Json::object()) {
    auto result=e.dispatch(command,args);
    if(!result.value("ok",false)) throw std::runtime_error(command+": "+result.dump());
    ++checks; return result;
}
void fails(fg::Engine& e,const std::string& command,const Json& args=Json::object()) {
    auto result=e.dispatch(command,args); CHECK(!result.value("ok",false)); CHECK(result.contains("error"));
}
void setup(fg::Engine& e) { ok(e,"setup",{{"password",password},{"confirm",password},{"hint","test fixture"}}); }
Json rule(int profile,const std::string& value,const std::string& match="exact",const std::string& list="blocklist",const std::string& target="website") {
    return {{"id",0},{"profile_id",profile},{"target",target},{"value",value},{"match",match},{"list",list},{"enabled",true}};
}
std::time_t localDate(int year,int month,int day,int hour,int minute,int second=0) {
    std::tm tm{}; tm.tm_year=year-1900; tm.tm_mon=month-1; tm.tm_mday=day; tm.tm_hour=hour; tm.tm_min=minute; tm.tm_sec=second; tm.tm_isdst=-1;
    return std::mktime(&tm);
}
std::string timeOf(std::time_t t) { std::tm tm{}; localtime_s(&tm,&t); char value[6]; std::strftime(value,sizeof(value),"%H:%M",&tm); return value; }
void fixtureSql(const std::filesystem::path& path,const std::string& sql) {
    sqlite3* database=nullptr; const auto utf8=path.u8string();
    CHECK(sqlite3_open_v2(reinterpret_cast<const char*>(utf8.c_str()),&database,SQLITE_OPEN_READWRITE,nullptr)==SQLITE_OK);
    char* message=nullptr; const auto result=sqlite3_exec(database,sql.c_str(),nullptr,nullptr,&message);
    std::string error=message?message:""; sqlite3_free(message); sqlite3_close(database);
    if(result!=SQLITE_OK) throw std::runtime_error("Fixture SQL failed: "+error);
    ++checks;
}
Json schedule(std::string start="09:00",std::string end="17:00") {
    return {{"id",0},{"profile_id",1},{"name","Work"},{"enabled",true},{"recurrence","weekly"},{"days",2},
        {"windows",Json::array({{{"start",start},{"end",end}}})},{"hard_mode",false},{"pre_minutes",0},{"post_minutes",0},
        {"breaks",false},{"work_minutes",25},{"break_minutes",5},{"grace_seconds",0}};
}
void matchingTests() {
    CHECK(fg::normalizeHost(" HTTPS://Example.COM:443/path?q=x ")=="example.com");
    CHECK(fg::normalizeHost("[2001:db8::1]:443")=="2001:db8::1");
    CHECK(fg::normalizeHost("example.com.")=="example.com");
    CHECK(fg::websiteMatches("exact","example.com","EXAMPLE.COM"));
    CHECK(!fg::websiteMatches("exact","example.com","www.example.com"));
    for(const auto* host:{"reddit.com","www.reddit.com","deep.www.reddit.com","https://reddit.com/r/funny","https://www.reddit.com:443/r/funny?sort=new"})
        CHECK(fg::websiteMatches("domain","reddit.com",host));
    for(const auto* host:{"notreddit.com","reddit.com.evil.example","https://reddit.com@safe.example/","https://safe.example/?url=reddit.com"})
        CHECK(!fg::websiteMatches("domain","reddit.com",host));
    CHECK(fg::websiteMatches("wildcard","*.example.com","a.b.example.com"));
    CHECK(!fg::websiteMatches("wildcard","*.example.com","example.com"));
    CHECK(!fg::websiteMatches("wildcard","*.example.com","badexample.com"));
    CHECK(fg::websiteMatches("wildcard","*example*","myexample.org"));
    CHECK(fg::websiteMatches("regex",R"(/^social\.[a-z]+$/)","social.example"));
    CHECK(!fg::websiteMatches("regex",R"(/^social\.[a-z]+$/)","notsocial.example"));
    CHECK(!fg::websiteMatches("regex","(a+)+$",std::string(200,'a')+"!"));
    CHECK(fg::websiteMatches("ip","127.0.0.1","127.0.0.1:80"));
    CHECK(!fg::websiteMatches("ip","127.0.0.1","127.0.0.2"));
    CHECK(fg::websiteMatches("ip","2001:db8::1","[2001:db8:0:0:0:0:0:1]"));
    CHECK(fg::websiteMatches("cidr","192.168.4.0/24","192.168.4.255"));
    CHECK(!fg::websiteMatches("cidr","192.168.4.0/24","192.168.5.1"));
    CHECK(fg::websiteMatches("cidr","0.0.0.0/0","192.168.1.1"));
    CHECK(fg::websiteMatches("cidr","2001:db8::/32","2001:db8:beef::1"));
    CHECK(!fg::websiteMatches("cidr","2001:db8::/32","2001:db9::1"));
    CHECK(!fg::websiteMatches("cidr","192.168.1.0/99","192.168.1.0"));
    CHECK(fg::websiteMatches("category","Social Media","www.reddit.com"));
    CHECK(!fg::websiteMatches("category","Social Media","notreddit.com"));
    CHECK(fg::appMatches("exe_name","GAME.EXE","game.exe","","",""));
    CHECK(fg::appMatches("exe_path","C:/Games/Game.exe","game.exe","c:\\games\\game.exe","",""));
    CHECK(!fg::appMatches("exe_path","C:/Games/Game.exe","game.exe","c:\\other\\game.exe","",""));
    CHECK(fg::appMatches("store_pfn","Package_abcd","","","package_ABCD",""));
    for(const auto* valid:{"Microsoft.WindowsCalculator_8wekyb3d8bbwe","5319275A.WhatsAppDesktop_cv1g1gvanyjgm","Claude_pzs8sxrjxfjjc"}) fg::validateRule("app","store_pfn",valid);
    for(const auto* invalid:{"WhatsApp.Root.exe","Microsoft.WindowsCalculator","Calculator_8wekyb3d8bbw","C:\\Program Files\\WindowsApps\\App_1.0_x64__8wekyb3d8bbwe","Ab_8wekyb3d8bbwe","Bad Name_8wekyb3d8bbwe"}) {
        bool rejected=false; try { fg::validateRule("app","store_pfn",invalid); } catch(const std::exception&) { rejected=true; } CHECK(rejected);
    }
    CHECK(fg::appMatches("window_title","social","","","","Social feed - Browser"));
    CHECK(fg::appMatches("window_title","/social.+feed/","","","","A SOCIAL news feed"));
    CHECK(!fg::appMatches("exe_name","game.exe","notgame.exe","","",""));
}
void schedulingTests() {
    auto s=schedule(); fg::validateSchedule(s);
    auto start=fg::evaluateSchedule(s,localDate(2025,3,3,9,0)); CHECK(start.active && start.blocking); CHECK(start.remaining==8*3600);
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,3,8,59)).active);
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,3,17,0)).active);
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,4,10,0)).active);
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,3,17,0)).nextActivation==localDate(2025,3,10,9,0));
    s=schedule("22:00","02:00");
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,3,23,0)).blocking);
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,4,1,0)).blocking); // Tuesday belongs to Monday anchor.
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,3,1,0)).blocking);
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,4,2,0)).blocking);
    s["windows"].push_back({{"start","12:00"},{"end","13:00"}});
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,3,12,30)).blocking);
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,3,13,30)).blocking);
    s=schedule(); s["hard_mode"]=true; s["pre_minutes"]=15; s["post_minutes"]=10;
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,3,8,45)).hard);
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,3,8,45)).blocking);
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,3,17,9)).hard);
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,3,17,10)).hard);
    s["grace_seconds"]=30;
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,3,9,0,29)).active);
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,3,9,0,29)).blocking);
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,3,9,0,30)).blocking);
    s["breaks"]=true;
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,3,9,25,29)).blocking);
    auto rest=fg::evaluateSchedule(s,localDate(2025,3,3,9,25,30)); CHECK(rest.active && rest.hard && !rest.blocking);
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,3,9,30,30)).blocking);
    CHECK(rest.inBreak && rest.breakRemaining==300 && rest.graceRemaining==0);
    auto grace=fg::evaluateSchedule(s,localDate(2025,3,3,9,0,15)); CHECK(grace.graceRemaining==15 && !grace.inBreak);
    s["windows"].push_back({{"start","09:20"},{"end","10:00"}});
    auto overlap=fg::evaluateSchedule(s,localDate(2025,3,3,9,26)); CHECK(overlap.blocking && !overlap.inBreak && overlap.breakRemaining==0);
    s=schedule(); s["recurrence"]="one_time"; s["start_date"]="2025-03-03"; s["end_date"]="2025-03-05";
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,4,10,0)).blocking);
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,6,10,0)).blocking);
    s["recurrence"]="custom";
    CHECK(!fg::evaluateSchedule(s,localDate(2025,3,4,10,0)).blocking);
    s["recurrence"]="daily";
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,5,10,0)).blocking);
    s["enabled"]=false; CHECK(!fg::evaluateSchedule(s,localDate(2025,3,5,10,0)).active);
    s=schedule(); s["recurrence"]="one_time"; s["start_date"]="2030-01-01"; s["end_date"]="2030-01-01";
    CHECK(fg::evaluateSchedule(s,localDate(2025,3,3,10,0)).nextActivation==localDate(2030,1,1,9,0));
    bool rejected=false; try { auto invalid=schedule(); invalid["windows"][0]["end"]="99:00"; fg::validateSchedule(invalid); } catch(...) { rejected=true; } CHECK(rejected);
    rejected=false; try { s["start_date"]="2030-02-30"; fg::validateSchedule(s); } catch(...) { rejected=true; } CHECK(rejected);
    auto allDay=schedule("00:00","24:00"); fg::validateSchedule(allDay);
    CHECK(fg::evaluateSchedule(allDay,localDate(2025,3,3,0,0)).blocking);
    CHECK(fg::evaluateSchedule(allDay,localDate(2025,3,3,23,59)).remaining==60);
    CHECK(!fg::evaluateSchedule(allDay,localDate(2025,3,4,0,0)).active);
    rejected=false;try{fg::validateSchedule(schedule("24:00","01:00"));}catch(...){rejected=true;}CHECK(rejected);
    rejected=false;try{fg::validateSchedule(schedule("00:00","24:01"));}catch(...){rejected=true;}CHECK(rejected);
    rejected=false;try{fg::validateSchedule(schedule("00:00","00:00"));}catch(...){rejected=true;}CHECK(rejected);
}
std::time_t utcDate(int year,int month,int day,int hour,int minute,int second=0) {
    std::tm tm{}; tm.tm_year=year-1900; tm.tm_mon=month-1; tm.tm_mday=day; tm.tm_hour=hour; tm.tm_min=minute; tm.tm_sec=second;
    return _mkgmtime(&tm);
}
void recordedTimeZoneTests() {
    // Rules for the current zone must agree with the C runtime path exactly.
    if(const auto current=fg::windowsTimeZone(fg::currentWindowsTimeZone())) {
        for(const auto& s:{schedule(),schedule("22:00","02:00"),schedule("00:00","24:00")})
            for(const auto when:{localDate(2025,3,3,8,59),localDate(2025,3,3,9,0),localDate(2025,3,3,23,0),localDate(2025,3,4,1,0),localDate(2025,7,7,12,0)}) {
                const auto crt=fg::evaluateSchedule(s,when),recorded=fg::evaluateSchedule(s,when,current.get());
                CHECK(crt.active==recorded.active && crt.blocking==recorded.blocking && crt.remaining==recorded.remaining && crt.nextActivation==recorded.nextActivation);
            }
    }
    // A recorded zone keeps windows fixed whatever zone this machine uses.
    const auto pacific=fg::windowsTimeZone("Pacific Standard Time|0"); CHECK(pacific!=nullptr);
    auto daily=schedule(); daily["recurrence"]="daily";
    CHECK(!fg::evaluateSchedule(daily,utcDate(2025,7,1,15,59),pacific.get()).active);
    const auto summer=fg::evaluateSchedule(daily,utcDate(2025,7,1,16,0),pacific.get()); CHECK(summer.blocking && summer.remaining==8*3600);
    CHECK(fg::evaluateSchedule(daily,utcDate(2025,1,15,17,0),pacific.get()).blocking);
    CHECK(!fg::evaluateSchedule(daily,utcDate(2025,1,15,16,59),pacific.get()).active);
    // Daylight saving starts 2025-03-09: the evening before is PST, the next window PDT.
    CHECK(fg::evaluateSchedule(daily,utcDate(2025,3,9,2,0),pacific.get()).nextActivation==utcDate(2025,3,9,16,0));
    // Weekdays follow the recorded zone's date (2025-03-03 is a Monday).
    CHECK(fg::evaluateSchedule(schedule(),utcDate(2025,3,3,17,0),pacific.get()).blocking);
    CHECK(!fg::evaluateSchedule(schedule(),utcDate(2025,3,4,17,0),pacific.get()).active);
    const auto standard=fg::windowsTimeZone("Pacific Standard Time|1"); CHECK(standard!=nullptr);
    CHECK(!fg::evaluateSchedule(daily,utcDate(2025,7,1,16,0),standard.get()).active);
    CHECK(fg::evaluateSchedule(daily,utcDate(2025,7,1,17,0),standard.get()).blocking);
    for(const auto* invalid:{"","Pacific Standard Time","Pacific Standard Time|01","|0","No Such Zone|0"}) CHECK(fg::windowsTimeZone(invalid)==nullptr);
}
void cryptoTests() {
    auto first=fg::crypto::hashPassword(password),second=fg::crypto::hashPassword(password);
    CHECK(first!=second); CHECK(fg::crypto::verifyPassword(password,first)); CHECK(!fg::crypto::verifyPassword("wrong password",first)); CHECK(!fg::crypto::verifyPassword(password,"broken"));
    CHECK(fg::crypto::unhex(fg::crypto::hex({0,1,254,255}))==fg::crypto::Bytes({0,1,254,255}));
    auto mac=fg::crypto::hmacSha256(fg::crypto::Bytes(20,0x0b),{'H','i',' ','T','h','e','r','e'});
    CHECK(fg::crypto::hex(mac)=="b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    std::string data="{\"message\":\"Private backup content\"}";
    auto encrypted=fg::crypto::encryptBackup(data,password); CHECK(fg::crypto::decryptBackup(encrypted,password)==data);
    CHECK(encrypted!=fg::crypto::encryptBackup(data,password));
    bool rejected=false; try { fg::crypto::decryptBackup(encrypted,"wrong password"); } catch(...) { rejected=true; } CHECK(rejected);
    encrypted.back()^=1; rejected=false; try { fg::crypto::decryptBackup(encrypted,password); } catch(...) { rejected=true; } CHECK(rejected);
    encrypted=fg::crypto::encryptBackup(data,password); encrypted[12]^=1; rejected=false; try { fg::crypto::decryptBackup(encrypted,password); } catch(...) { rejected=true; } CHECK(rejected);
}
void engineTests(const std::filesystem::path& path) {
    int profile2=0;
    {
        fg::Engine e(path); CHECK(e.snapshot()["first_run"].get<bool>());
#ifndef FG_TEST_BUILD
        fails(e,"lock.set",{{"enabled",true}});
        CHECK(!e.snapshot()["locked"].get<bool>());
#endif
        setup(e); CHECK(!e.snapshot()["first_run"].get<bool>());
        CHECK(e.snapshot()["profiles"].size()==1); CHECK(!e.decideWebsite("reddit.com")["blocked"].get<bool>());
        CHECK(!e.snapshot()["settings"].contains("general.password_hash"));
        fails(e,"profile.delete",{{"id",1}});
        fails(e,"settings.save",{{"values",{{"general.password_hash","malicious"}}}});
        fails(e,"settings.save",{{"values",{{"app.polling_interval_ms","0"}}}});
        fails(e,"schedule.save",{{"profile_id",1},{"name","Invalid"},{"windows",Json::array()}});
        auto first=ok(e,"rule.save",rule(1,"example.com"));
        ok(e,"profile.activate",{{"id",1},{"active",true}}); CHECK(e.decideWebsite("example.com")["blocked"].get<bool>());
        ok(e,"rule.save",rule(1,"example.com","exact","allowlist")); CHECK(!e.decideWebsite("example.com")["blocked"].get<bool>());
        profile2=ok(e,"profile.save",{{"name","Second"},{"description","Independent block wins"},{"priority",10}})["id"];
        ok(e,"rule.save",rule(profile2,"example.com")); ok(e,"profile.activate",{{"id",profile2},{"active",true}});
        auto d=e.decideWebsite("example.com"); CHECK(d["blocked"].get<bool>()); CHECK(d["profile_id"]==profile2);
        ok(e,"rule.save",rule(profile2,"game.exe","exe_name","blocklist","app")); CHECK(e.decideApp("GAME.EXE","C:\\game.exe","","")["blocked"].get<bool>());
        ok(e,"rule.save",rule(1,"game.exe","exe_name","allowlist","app")); CHECK(e.decideApp("game.exe","","","")["blocked"].get<bool>());
        fails(e,"override",{{"profile_id",profile2},{"target_type","website"},{"target","example.com"},{"password","wrong"}});
        ok(e,"override",{{"profile_id",profile2},{"target_type","website"},{"target","example.com"},{"password",password},{"seconds",60}}); CHECK(!e.decideWebsite("example.com")["blocked"].get<bool>());
        ok(e,"lock.set",{{"enabled",true}}); CHECK(e.snapshot()["locked"].get<bool>()); CHECK(e.decideWebsite("example.com")["blocked"].get<bool>()); CHECK(e.snapshot()["overrides"].empty());
        fails(e,"override",{{"profile_id",profile2},{"target_type","profile"},{"password",password}});
        fails(e,"profile.activate",{{"id",profile2},{"active",false}});
        fails(e,"profile.activate",{{"id",1},{"active",true}});
        fails(e,"rule.save",rule(profile2,"newsite.example"));
        fails(e,"test.reset_locks"); fails(e,"test.stop_schedules"); fails(e,"test.clear"); ok(e,"uninstall.authorize");
        fails(e,"lock.set",{{"enabled",false},{"password","wrong"}}); CHECK(e.snapshot()["locked"].get<bool>());
        ok(e,"lock.set",{{"enabled",false},{"password",password}});
        ok(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",0}}); CHECK(e.snapshot()["hard_mode"].get<bool>());
        fails(e,"override",{{"profile_id",profile2},{"target_type","profile"},{"password",password}});
        fails(e,"profile.activate",{{"id",profile2},{"active",false}});
        fails(e,"rule.delete",{{"id",first["id"]},{"target","website"}});
        fails(e,"rule.save",rule(profile2,"example.com","exact","allowlist"));
        fails(e,"settings.save",{{"values",{{"web.blocking_enabled","false"}}}});
        fails(e,"password.change",{{"current",password},{"password","newpassword"},{"confirm","newpassword"}});
        fails(e,"test.reset_locks"); fails(e,"test.stop_schedules"); fails(e,"test.clear"); fails(e,"uninstall.authorize",{{"password",password}});
        ok(e,"rule.save",rule(profile2,"another.example")); CHECK(e.decideWebsite("another.example")["blocked"].get<bool>());
        ok(e,"hard.set",{{"enabled",false},{"password",password}}); CHECK(!e.snapshot()["hard_mode"].get<bool>());
        auto exported=ok(e,"export.profile",{{"id",profile2}})["data"];
        CHECK(!exported["profile"].contains("is_active")); CHECK(!exported["profile"].contains("hard_mode"));
        auto imported=ok(e,"import.profile",{{"data",exported}})["id"];
        auto importedState=e.snapshot(); for(const auto& p:importedState["profiles"]) if(p["id"]==imported) CHECK(!p["effective_active"].get<bool>());
        auto count=e.snapshot()["profiles"].size(); auto invalid=exported; invalid["profile"]["website_rules"].push_back({{"match","unknown"},{"value","bad"}});
        fails(e,"import.profile",{{"data",invalid}}); CHECK(e.snapshot()["profiles"].size()==count); // Atomic rollback.
        e.recordBlock(profile2,"website","example.com"); CHECK(!e.snapshot()["events"].empty());
        e.recordBlock(profile2,"app","game.exe");
        auto totals=ok(e,"stats.summary"); CHECK(totals["website_blocks_today"]==1); CHECK(totals["kills_today"]==1); CHECK(totals["total_blocks"]==2);
        auto backup=ok(e,"export.backup",{{"password",password}})["data"];
        ok(e,"profile.delete",{{"id",profile2}}); CHECK(!e.decideWebsite("example.com")["blocked"].get<bool>());
        fails(e,"import.backup",{{"password","wrong"},{"data",backup}});
        ok(e,"import.backup",{{"password",password},{"data",backup}});
        CHECK(e.snapshot()["profiles"].size()==count); CHECK(!e.snapshot()["events"].empty());
        auto restoredState=e.snapshot(); for(const auto& p:restoredState["profiles"]) CHECK(!p["effective_active"].get<bool>());
        ok(e,"password.verify",{{"password",password}});
        ok(e,"profile.activate",{{"id",profile2},{"active",true}});
        ok(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",2}});
        fails(e,"hard.set",{{"enabled",false},{"password",password}});
        fails(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",1}});
    }
    {
        fg::Engine e(path); CHECK(e.snapshot()["hard_mode"].get<bool>()); CHECK(e.decideWebsite("example.com")["blocked"].get<bool>());
        std::this_thread::sleep_for(std::chrono::milliseconds(2100)); e.tick(); CHECK(!e.snapshot()["hard_mode"].get<bool>());
        ok(e,"profile.activate",{{"id",profile2},{"active",false}}); CHECK(!e.decideWebsite("example.com")["blocked"].get<bool>());
    }
}
void allowListEngineTests(const std::filesystem::path& path) {
    int second=0,webAllowId=0,appAllowId=0;
    {
        fg::Engine e(path); setup(e);
        auto webAllow=rule(1,"work.example","domain","allowlist");
        auto appAllow=rule(1,"C:/Work/Editor.exe","exe_path","allowlist","app");
        webAllowId=ok(e,"rule.save",webAllow)["id"];
        // Saving a list in an inactive profile does not activate blocking.
        CHECK(!e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(!e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        ok(e,"profile.activate",{{"id",1},{"active",true}});
        // An allow-only profile needs no block rule or wildcard to deny the rest.
        for(const auto* target:{"work.example","https://www.work.example/documents","https://work.example:443/tasks"})
            CHECK(!e.decideWebsite(target)["blocked"].get<bool>());
        for(const auto* target:{"outside.example","notwork.example","work.example.attacker.example"}) {
            const auto decision=e.decideWebsite(target); CHECK(decision["blocked"].get<bool>()); CHECK(decision["profile_id"]==1);
        }
        // The website list does not implicitly restrict applications.
        CHECK(!e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        appAllowId=ok(e,"rule.save",appAllow)["id"];
        CHECK(!e.decideApp("EDITOR.EXE","c:\\work\\editor.exe","","")["blocked"].get<bool>());
        CHECK(e.decideApp("Editor.exe","C:/Elsewhere/Editor.exe","","")["blocked"].get<bool>());
        CHECK(e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        // System and FocusGuard safety exemptions are verified by the monitor.
        // A bare executable name or untrusted path is not proof of identity.
        CHECK(e.decideApp("FocusGuard.exe","C:/Downloads/FocusGuard.exe","","")["blocked"].get<bool>());
        CHECK(e.decideApp("svchost.exe","C:/Downloads/svchost.exe","","")["blocked"].get<bool>());
        // Matching allow entries take precedence over their own profile's block entries.
        ok(e,"rule.save",rule(1,"work.example","domain"));
        ok(e,"rule.save",rule(1,"Editor.exe","exe_name","blocklist","app"));
        CHECK(!e.decideWebsite("work.example")["blocked"].get<bool>());
        CHECK(!e.decideApp("Editor.exe","C:/Work/Editor.exe","","")["blocked"].get<bool>());
        // Disabled allow entries do not enable allow-only mode or grant an exception.
        webAllow["id"]=webAllowId; webAllow["enabled"]=false; ok(e,"rule.save",webAllow);
        CHECK(!e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(e.decideWebsite("work.example")["blocked"].get<bool>());
        CHECK(e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        appAllow["id"]=appAllowId; appAllow["enabled"]=false; ok(e,"rule.save",appAllow);
        CHECK(!e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        CHECK(e.decideApp("Editor.exe","C:/Work/Editor.exe","","")["blocked"].get<bool>());
        webAllow["enabled"]=true; appAllow["enabled"]=true;
        ok(e,"rule.save",webAllow); ok(e,"rule.save",appAllow);
        second=ok(e,"profile.save",{{"name","Independent allow-only profile"},{"priority",10}})["id"];
        ok(e,"rule.save",rule(second,"www.work.example","exact","allowlist"));
        ok(e,"rule.save",rule(second,"Editor.exe","exe_name","allowlist","app"));
        ok(e,"rule.save",rule(second,"outside.example","domain","allowlist"));
        ok(e,"rule.save",rule(second,"game.exe","exe_name","allowlist","app"));
        ok(e,"profile.activate",{{"id",second},{"active",true}});
        CHECK(!e.decideWebsite("www.work.example")["blocked"].get<bool>());
        CHECK(e.decideWebsite("work.example")["blocked"].get<bool>());
        CHECK(e.decideWebsite("work.example")["profile_id"]==second);
        // A later profile's allow cannot undo another active profile's restriction.
        CHECK(e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(e.decideWebsite("outside.example")["profile_id"]==1);
        CHECK(!e.decideApp("Editor.exe","C:/Work/Editor.exe","","")["blocked"].get<bool>());
        CHECK(e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        ok(e,"settings.save",{{"values",{{"web.blocking_enabled","false"}}}});
        CHECK(!e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        ok(e,"settings.save",{{"values",{{"web.blocking_enabled","true"},{"app.blocking_enabled","false"}}}});
        CHECK(e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(!e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        ok(e,"settings.save",{{"values",{{"app.blocking_enabled","true"}}}});
    }
    {
        fg::Engine e(path);
        // Both the saved rules and manual activation survive service recreation.
        CHECK(!e.decideWebsite("www.work.example")["blocked"].get<bool>());
        CHECK(e.decideWebsite("work.example")["profile_id"]==second);
        CHECK(e.decideWebsite("outside.example")["profile_id"]==1);
        CHECK(!e.decideApp("Editor.exe","C:/Work/Editor.exe","","")["blocked"].get<bool>());
        CHECK(e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        // An ordinary authenticated override is scoped to one target and profile.
        ok(e,"override",{{"profile_id",1},{"target_type","website"},{"target","outside.example"},{"password",password},{"seconds",60}});
        CHECK(!e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(e.decideWebsite("elsewhere.example")["blocked"].get<bool>());
        ok(e,"lock.set",{{"enabled",true}});
        CHECK(e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(e.snapshot()["overrides"].empty());
        fails(e,"override",{{"profile_id",1},{"target_type","profile"},{"password",password}});
        auto relaxed=rule(1,"*","wildcard","allowlist"); relaxed["id"]=webAllowId;
        fails(e,"rule.save",relaxed);
        ok(e,"lock.set",{{"enabled",false},{"password",password}});
        ok(e,"profile.activate",{{"id",second},{"active",false}});
        CHECK(!e.decideWebsite("work.example")["blocked"].get<bool>());
        ok(e,"profile.activate",{{"id",1},{"active",false}});
        CHECK(!e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(!e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        ok(e,"profile.activate",{{"id",1},{"active",true}});
        ok(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",120}});
        CHECK(e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(!e.decideWebsite("work.example")["blocked"].get<bool>());
        CHECK(e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        fails(e,"override",{{"profile_id",1},{"target_type","profile"},{"password",password}});
        fails(e,"rule.save",relaxed);
        fails(e,"rule.delete",{{"id",appAllowId},{"target","app"}});
    }
}
void scheduledAllowListTests(const std::filesystem::path& path) {
    {
        fg::Engine e(path); setup(e);
        ok(e,"rule.save",rule(1,"work.example","domain","allowlist"));
        ok(e,"rule.save",rule(1,"Editor.exe","exe_name","allowlist","app"));
        auto allDay=schedule("00:00","24:00"); allDay["recurrence"]="daily"; allDay["enabled"]=false;
        const auto id=ok(e,"schedule.save",allDay)["id"];
        CHECK(!e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(!e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        allDay["id"]=id; allDay["enabled"]=true; ok(e,"schedule.save",allDay);
        CHECK(!e.snapshot()["profiles"][0]["is_active"].get<bool>());
        CHECK(e.snapshot()["profiles"][0]["scheduled"].get<bool>());
        CHECK(e.decideWebsite("outside.example")["blocked"].get<bool>());
        CHECK(!e.decideWebsite("www.work.example")["blocked"].get<bool>());
        CHECK(e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
        CHECK(!e.decideApp("Editor.exe","C:/Work/Editor.exe","","")["blocked"].get<bool>());
        fails(e,"override",{{"profile_id",1},{"target_type","profile"},{"password",password}});
    }
    fg::Engine e(path);
    CHECK(e.snapshot()["profiles"][0]["scheduled"].get<bool>());
    CHECK(e.decideWebsite("outside.example")["blocked"].get<bool>());
    CHECK(!e.decideWebsite("work.example")["blocked"].get<bool>());
    CHECK(e.decideApp("game.exe","C:/Games/game.exe","","")["blocked"].get<bool>());
}
void defaultInitializationTests(const std::filesystem::path& path) {
    {
        fg::Engine e(path);
        auto snapshot=e.snapshot(); const auto& settings=snapshot.at("settings");
        CHECK(settings.at("general.language")=="en-US");
        CHECK(settings.at("ui.theme")=="system");
        CHECK(settings.at("web.blocking_enabled")=="true");
        CHECK(settings.at("app.blocking_enabled")=="true");
        CHECK(settings.at("protection.tamper_check_interval")=="30");
        CHECK(settings.at("notif.enabled")=="true");
        CHECK(settings.at("backup.keep_count")=="5");
        CHECK(settings.at("advanced.ipc_timeout_ms")=="5000");
        ok(e,"settings.save",{{"values",{{"ui.theme","dark"}}}});
    }
    fg::Engine reopened(path);
    CHECK(reopened.snapshot().at("settings").at("ui.theme")=="dark");
}
void supportedSettingsTests(const std::filesystem::path& path) {
    {
        fg::Engine e(path); setup(e);
        ok(e,"rule.save",rule(1,"game.exe","exe_name","blocklist","app"));
        ok(e,"profile.activate",{{"id",1},{"active",true}});
        CHECK(e.decideApp("game.exe","","","").at("blocked").get<bool>());

        // Unknown future settings stay unavailable and managed fields stay read-only.
        fails(e,"settings.save",{{"values",{{"future.unsupported_setting","true"}}}});
        CHECK(!e.snapshot().at("settings").contains("future.unsupported_setting"));
        fails(e,"settings.save",{{"values",{{"future.polling_interval_ms","120"}}}});
        CHECK(!e.snapshot().at("settings").contains("future.polling_interval_ms"));
        fails(e,"settings.save",{{"values",{{"general.language","en-US"}}}});

        // Json object keys are sorted: the supported update is attempted before the
        // unsupported key fails. Both persisted state and policy must roll back.
        fails(e,"settings.save",{{"values",{{"app.blocking_enabled","false"},{"future.unsupported_setting","true"}}}});
        auto unchanged=e.snapshot();
        CHECK(unchanged.at("settings").at("app.blocking_enabled")=="true");
        CHECK(!unchanged.at("settings").contains("future.unsupported_setting"));
        CHECK(e.decideApp("game.exe","","","").at("blocked").get<bool>());

        ok(e,"settings.save",{{"values",{{"app.blocking_enabled","false"}}}});
        CHECK(!e.decideApp("game.exe","","","").at("blocked").get<bool>());
    }
    fg::Engine reopened(path); auto persisted=reopened.snapshot();
    CHECK(persisted.at("settings").at("app.blocking_enabled")=="false");
    CHECK(!persisted.at("settings").contains("future.unsupported_setting"));
    CHECK(!reopened.decideApp("game.exe","","","").at("blocked").get<bool>());
    ok(reopened,"settings.save",{{"values",{{"app.blocking_enabled","true"}}}});
    CHECK(reopened.decideApp("game.exe","","","").at("blocked").get<bool>());
}
void scheduleEngineTests(const std::filesystem::path& path) {
    fg::Engine e(path); setup(e); ok(e,"rule.save",rule(1,"scheduled.example"));
    auto t=std::time(nullptr); auto s=schedule(timeOf(t-120),timeOf(t+600)); s["recurrence"]="daily"; s["hard_mode"]=true;
    ok(e,"override",{{"profile_id",1},{"target_type","profile"},{"password",password},{"seconds",900}});
    ok(e,"schedule.save",s); CHECK(e.snapshot()["hard_mode"].get<bool>()); CHECK(e.snapshot()["overrides"].empty());
    CHECK(e.decideWebsite("scheduled.example")["blocked"].get<bool>());
    fails(e,"hard.set",{{"enabled",false},{"password",password}}); fails(e,"profile.activate",{{"id",1},{"active",false}});
    s["id"]=1; fails(e,"schedule.delete",{{"id",1}}); fails(e,"schedule.save",s);
    fails(e,"test.reset_locks"); fails(e,"test.stop_schedules"); fails(e,"test.clear");
    auto exported=ok(e,"export.profile",{{"id",1}})["data"];
    fg::Engine second(path.parent_path()/"schedule-import.db"); setup(second); auto newId=ok(second,"import.profile",{{"data",exported}})["id"];
    CHECK(!second.snapshot()["hard_mode"].get<bool>()); CHECK(!second.snapshot()["schedules"][0]["enabled"].get<bool>());
    CHECK(second.snapshot()["schedules"][0]["profile_id"]==newId);
}
void additiveHardScheduleTests(const std::filesystem::path& path) {
    int first=0,added=0;
    {
        fg::Engine e(path);setup(e);
        ok(e,"rule.save",rule(1,"reddit.com","domain"));ok(e,"profile.activate",{{"id",1},{"active",true}});
        auto s=schedule("00:00","24:00");s["enabled"]=false;first=ok(e,"schedule.save",s)["id"];
        ok(e,"lock.set",{{"enabled",true}});ok(e,"uninstall.authorize");fails(e,"schedule.save",s);
        ok(e,"lock.set",{{"enabled",false},{"password",password}});
        ok(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",120}});
        s["name"]="Added during Hard Mode";s["enabled"]=true;s["recurrence"]="daily";
        added=ok(e,"schedule.save",s)["id"];CHECK(added!=first);CHECK(e.snapshot()["schedules"].size()==2);
        s["id"]=added;s["enabled"]=false;fails(e,"schedule.save",s);fails(e,"schedule.delete",{{"id",added}});
        s["id"]=first;s["windows"][0]["end"]="01:00";fails(e,"schedule.save",s);fails(e,"schedule.delete",{{"id",first}});
        fails(e,"uninstall.authorize");fails(e,"hard.set",{{"enabled",false},{"password",password}});
        CHECK(e.decideWebsite("www.reddit.com/r/funny")["blocked"].get<bool>());
    }
    fg::Engine reopened(path);const auto snapshot=reopened.snapshot();CHECK(snapshot["hard_mode"].get<bool>());CHECK(snapshot["schedules"].size()==2);
    for(const auto& s:snapshot["schedules"]){CHECK(s["windows"][0]["end"]=="24:00");if(s["id"]==added)CHECK(s["enabled"].get<bool>());else CHECK(!s["enabled"].get<bool>());}
    CHECK(reopened.decideWebsite("https://www.reddit.com/r/funny")["blocked"].get<bool>());
    fails(reopened,"schedule.delete",{{"id",added}});fails(reopened,"uninstall.authorize");
}
void presentationTests(const std::filesystem::path& path) {
    {
        fg::Engine e(path);setup(e);
        const auto settings=e.snapshot()["settings"];
        ok(e,"web.presentation.save",{{"message","A focused minute matters."},{"values",{{"web.blocking_enabled","false"}}},{"key","general.password_hash"}});
        auto changed=e.snapshot()["settings"];CHECK(changed["web.block_page_custom_message"]=="A focused minute matters.");changed["web.block_page_custom_message"]=settings["web.block_page_custom_message"];CHECK(changed==settings);
        fails(e,"web.presentation.save",{{"message",true}});fails(e,"web.presentation.save",{{"message",std::string("x\0y",3)}});fails(e,"web.presentation.save",{{"message",std::string(1001,'a')}});
        std::string unicode;for(int i=0;i<1000;++i)unicode+="\xE0\xA6\x95";
        ok(e,"web.presentation.save",{{"message",unicode}});CHECK(e.snapshot()["settings"]["web.block_page_custom_message"]==unicode);
        fails(e,"web.presentation.save",{{"message",unicode+"x"}});
        ok(e,"web.presentation.save",{{"message",""}});CHECK(e.snapshot()["settings"]["web.block_page_custom_message"]=="");
        ok(e,"web.presentation.save",{{"message","Persisted message"}});
        ok(e,"lock.set",{{"enabled",true}});fails(e,"web.presentation.save",{{"message","Changed while locked"}});
        ok(e,"lock.set",{{"enabled",false},{"password",password}});
        ok(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",0}});fails(e,"web.presentation.save",{{"message","Changed during Hard Mode"}});
        ok(e,"hard.set",{{"enabled",false},{"password",password}});
        auto s=schedule("00:00","24:00");s["recurrence"]="daily";ok(e,"schedule.save",s);
        CHECK(e.snapshot()["profiles"][0]["scheduled"].get<bool>());fails(e,"web.presentation.save",{{"message","Changed during schedule"}});
        ok(e,"uninstall.authorize");
    }
    fg::Engine reopened(path);CHECK(reopened.snapshot()["settings"]["web.block_page_custom_message"]=="Persisted message");
    ok(reopened,"uninstall.authorize");
}
void authThrottleTests(const std::filesystem::path& path) {
    {
        fg::Engine e(path); setup(e);
        for(int i=0;i<5;++i) fails(e,"password.verify",{{"password","incorrect"}});
        fails(e,"password.verify",{{"password",password}}); // Rate limit applies even to a correct password until cooldown.
    }
    fg::Engine reopened(path); fails(reopened,"password.verify",{{"password",password}}); // Failed authentication persists across restarts.
}
void normalScheduleOverrideTests(const std::filesystem::path& path) {
    fg::Engine e(path); setup(e); ok(e,"rule.save",rule(1,"scheduled.example"));
    ok(e,"override",{{"profile_id",1},{"target_type","profile"},{"password",password},{"seconds",900}});
    auto now=std::time(nullptr); auto s=schedule(timeOf(now-120),timeOf(now+600)); s["recurrence"]="daily";
    ok(e,"schedule.save",s); CHECK(!e.snapshot()["hard_mode"].get<bool>()); CHECK(e.snapshot()["overrides"].empty());
    CHECK(e.decideWebsite("scheduled.example")["blocked"].get<bool>());
    fails(e,"override",{{"profile_id",1},{"target_type","profile"},{"password",password},{"seconds",900}});
    fails(e,"override",{{"profile_id",1},{"target_type","website"},{"target","scheduled.example"},{"password",password},{"seconds",900}});
}
void sharedScheduleTests(const std::filesystem::path& path) {
    fg::Engine e(path); setup(e);
    int second=ok(e,"profile.save",{{"name","Second schedule target"}})["id"];
    int third=ok(e,"profile.save",{{"name","Third schedule target"}})["id"];
    auto s=schedule(); s["enabled"]=false; s["profile_ids"]=Json::array({second,1,third});
    s["windows"].push_back({{"start","20:00"},{"end","22:00"}});
    int id=ok(e,"schedule.save",s)["id"]; s["id"]=id;
    auto saved=e.snapshot().at("schedules");
    CHECK(saved.size()==1); CHECK(saved[0]["profile_id"]==second);
    CHECK(saved[0]["profile_ids"]==Json::array({second,1,third})); CHECK(saved[0]["windows"].size()==2);

    auto invalid=s; invalid["profile_ids"]=Json::array({1,999999}); invalid["name"]="Must roll back";
    fails(e,"schedule.save",invalid); CHECK(e.snapshot().at("schedules")[0]["name"]=="Work");
    CHECK(e.snapshot().at("schedules")[0]["profile_ids"]==Json::array({second,1,third}));
    invalid=s; invalid["profile_ids"]=Json::array({1,1}); fails(e,"schedule.save",invalid);
    invalid["profile_ids"]=Json::array(); fails(e,"schedule.save",invalid);
    invalid["profile_ids"]=Json::array({true}); fails(e,"schedule.save",invalid);
    invalid=s; invalid["windows"][1]["start"]="25:00"; fails(e,"schedule.save",invalid);
    CHECK(e.snapshot().at("schedules")[0]["windows"]==s["windows"]);

    auto profileExport=ok(e,"export.profile",{{"id",third}})["data"];
    CHECK(profileExport["schedules"].size()==1); CHECK(!profileExport["schedules"][0].contains("profile_ids"));
    fg::Engine receiver(path.parent_path()/"shared-backup-receiver.db"); setup(receiver);
    auto archive=ok(e,"export.backup",{{"password",password}})["data"].get<std::string>();
    auto decoded=Json::parse(fg::crypto::decryptBackup(fg::crypto::unhex(archive),password));
    CHECK(decoded["version"]==3); CHECK(decoded["schedules"].size()==1);
    CHECK(decoded["schedules"][0]["profile_ids"]==Json::array({second,1,third}));
    for(const auto& p:decoded["profiles"]) CHECK(p["schedules"].empty());
    ok(receiver,"import.backup",{{"password",password},{"data",archive}});
    auto restored=receiver.snapshot(); CHECK(restored["schedules"].size()==1);
    CHECK(restored["schedules"][0]["profile_ids"]==Json::array({second,1,third}));
    CHECK(restored["schedules"][0]["windows"]==s["windows"]); CHECK(!restored["schedules"][0]["enabled"].get<bool>());
    auto badBackup=decoded; badBackup["schedules"][0]["profile_ids"]=Json::array({999999});
    auto badArchive=fg::crypto::hex(fg::crypto::encryptBackup(badBackup.dump(),password));
    fails(receiver,"import.backup",{{"password",password},{"data",badArchive}});
    CHECK(receiver.snapshot()["schedules"][0]["profile_ids"]==restored["schedules"][0]["profile_ids"]);
    CHECK(receiver.snapshot()["profiles"].size()==restored["profiles"].size());

    // A portable single-profile import intentionally binds only its newly imported profile.
    int imported=ok(receiver,"import.profile",{{"data",profileExport}})["id"];
    auto importedSchedules=receiver.snapshot()["schedules"];
    CHECK(importedSchedules.size()==2); CHECK(importedSchedules[1]["profile_ids"]==Json::array({imported}));
    ok(e,"profile.delete",{{"id",second}}); auto afterPrimary=e.snapshot()["schedules"];
    CHECK(afterPrimary.size()==1); CHECK(afterPrimary[0]["id"]==id); CHECK(afterPrimary[0]["profile_id"]==1);
    CHECK(afterPrimary[0]["profile_ids"]==Json::array({1,third}));
    ok(e,"profile.delete",{{"id",third}}); CHECK(e.snapshot()["schedules"][0]["profile_ids"]==Json::array({1}));
    s["profile_ids"]=Json::array({1}); s["windows"]=Json::array({{{"start","07:00"},{"end","08:00"}}});
    ok(e,"schedule.save",s); CHECK(e.snapshot()["schedules"].size()==1); CHECK(e.snapshot()["schedules"][0]["windows"].size()==1);
    ok(e,"schedule.delete",{{"id",id}}); CHECK(e.snapshot()["schedules"].empty());
}
void scheduleMigrationTests(const std::filesystem::path& path) {
    {
        fg::Engine e(path); auto s=schedule("22:00","02:00"); s["enabled"]=false;
        s["windows"].push_back({{"start","12:00"},{"end","13:00"}}); ok(e,"schedule.save",s);
    }
    fixtureSql(path,"DROP TABLE schedule_profiles; PRAGMA user_version=1;");
    {
        fg::Engine migrated(path); auto schedules=migrated.snapshot()["schedules"];
        CHECK(schedules.size()==1); CHECK(schedules[0]["profile_id"]==1);
        CHECK(schedules[0]["profile_ids"]==Json::array({1})); CHECK(schedules[0]["windows"].size()==2);
        CHECK(schedules[0]["windows"][0]["start"]=="22:00"); CHECK(!schedules[0]["enabled"].get<bool>());
    }
    fg::Engine reopened(path); CHECK(reopened.snapshot()["schedules"].size()==1);
    CHECK(reopened.snapshot()["schedules"][0]["profile_ids"]==Json::array({1}));
}
void sharedHardTimerTests(const std::filesystem::path& path) {
    std::int64_t scheduledUntil=0;
    {
        fg::Engine e(path); setup(e); int second=ok(e,"profile.save",{{"name","Second hard target"}})["id"];
        ok(e,"rule.save",rule(1,"first.example")); ok(e,"rule.save",rule(second,"second.example"));
        auto now=std::time(nullptr); auto s=schedule(timeOf(now-120),timeOf(now+600));
        s["recurrence"]="daily"; s["profile_ids"]=Json::array({1,second}); s["hard_mode"]=true; s["post_minutes"]=5;
        ok(e,"schedule.save",s); auto state=e.snapshot();
        CHECK(state["hard_mode"].get<bool>()); CHECK(!state["hard_indefinite"].get<bool>());
        CHECK(state["hard_remaining"].get<std::int64_t>()>780); CHECK(state["hard_remaining"].get<std::int64_t>()<=900);
        scheduledUntil=state["hard_until"];
        CHECK(e.decideWebsite("first.example")["blocked"].get<bool>()); CHECK(e.decideWebsite("second.example")["blocked"].get<bool>());
        for(const auto& p:state["profiles"]) { CHECK(p["effective_active"].get<bool>()); CHECK(p["scheduled"].get<bool>()); }
        fails(e,"profile.activate",{{"id",second},{"active",false}});
        fails(e,"profile.delete",{{"id",second}}); fails(e,"schedule.delete",{{"id",1}});
    }
    const auto now=std::time(nullptr);
    fixtureSql(path,"INSERT INTO hard_mode_triggers(trigger_type,active,expires_at,created_at) VALUES('countdown',1,"+std::to_string(now+60)+","+std::to_string(now)+");");
    { fg::Engine e(path); CHECK(e.snapshot()["hard_until"]==scheduledUntil); CHECK(!e.snapshot()["hard_indefinite"].get<bool>()); }
    fixtureSql(path,"UPDATE hard_mode_triggers SET expires_at="+std::to_string(now+1800)+" WHERE trigger_type='countdown';");
    { fg::Engine e(path); CHECK(e.snapshot()["hard_until"]==now+1800); }
    fixtureSql(path,"INSERT INTO hard_mode_triggers(trigger_type,active,expires_at,created_at) VALUES('manual',1,0,"+std::to_string(now)+");");
    { fg::Engine e(path); CHECK(e.snapshot()["hard_indefinite"].get<bool>()); CHECK(e.snapshot()["hard_until"]==0); CHECK(e.snapshot()["hard_remaining"]==0); }
}
void hardDurationValidationTests(const std::filesystem::path& path) {
    fg::Engine e(path); setup(e);
    fails(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",-1}});
    fails(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",366LL*86400}});
    fails(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",1.5}});
    fails(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",std::numeric_limits<std::uint64_t>::max()}});
    CHECK(!e.snapshot()["hard_mode"].get<bool>());
    ok(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",365LL*86400}});
    CHECK(!e.snapshot()["hard_indefinite"].get<bool>()); CHECK(e.snapshot()["hard_remaining"].get<std::int64_t>()>364LL*86400);
    fails(e,"hard.set",{{"enabled",false},{"password",password}});
}
void automaticBackupTests(const std::filesystem::path& path) {
    fg::Engine source(path); setup(source); ok(source,"rule.save",rule(1,"saved.example"));
    const std::string archivePassword="service-owned-random-key-for-this-fixture";
    auto result=source.exportAutomaticBackup(archivePassword); CHECK(result.value("ok",false));
    fg::Engine receiver(path.parent_path()/"automatic-backup-receiver.db"); setup(receiver);
    CHECK(!receiver.importAutomaticBackup(result["data"],archivePassword,"incorrect").value("ok",false));
    CHECK(!receiver.importAutomaticBackup(result["data"],"wrong-archive-key",password).value("ok",false));
    ok(receiver,"lock.set",{{"enabled",true}});
    CHECK(!receiver.importAutomaticBackup(result["data"],archivePassword,password).value("ok",false));
    ok(receiver,"lock.set",{{"enabled",false},{"password",password}});
    CHECK(receiver.importAutomaticBackup(result["data"],archivePassword,password).value("ok",false));
    CHECK(receiver.snapshot()["profiles"][0]["website_rules"][0]["value"]=="saved.example");
    CHECK(!receiver.snapshot()["profiles"][0]["effective_active"].get<bool>());
    ok(receiver,"password.verify",{{"password",password}});
    // Legacy version-2 backups with per-profile schedules remain readable.
    auto legacyProfile=ok(source,"export.profile",{{"id",1}})["data"]; legacyProfile["source_id"]=1;
    auto legacySchedule=schedule(); legacySchedule.erase("profile_id"); legacySchedule.erase("id"); legacyProfile["schedules"].push_back(legacySchedule);
    Json legacy{{"format","FocusGuard Backup"},{"version",2},{"profiles",Json::array({legacyProfile})}};
    auto legacyArchive=fg::crypto::hex(fg::crypto::encryptBackup(legacy.dump(),password));
    ok(receiver,"import.backup",{{"data",legacyArchive},{"password",password}});
    CHECK(receiver.snapshot()["schedules"].size()==1); CHECK(receiver.snapshot()["schedules"][0]["profile_ids"]==Json::array({1}));
    CHECK(!receiver.snapshot()["schedules"][0]["enabled"].get<bool>());
}
void completeStatisticsTests(const std::filesystem::path& path) {
    int second=0;
    { fg::Engine e(path); second=ok(e,"profile.save",{{"name","Statistics profile"}})["id"]; }
    auto now=static_cast<std::int64_t>(std::time(nullptr));
    fixtureSql(path,"BEGIN; WITH RECURSIVE events(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM events WHERE n<12050) INSERT INTO block_events(profile_id,event_type,target,blocked_at) SELECT 1,'website','bulk.example',"+std::to_string(now-120)+" FROM events;"
        "INSERT INTO block_events(profile_id,event_type,target,blocked_at) VALUES("+std::to_string(second)+",'app','game.exe',"+std::to_string(now-60)+"),("+std::to_string(second)+",'app','game.exe',"+std::to_string(now-60)+"),("+std::to_string(second)+",'app','game.exe',"+std::to_string(now-60)+");"
        "WITH RECURSIVE events(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM events WHERE n<7) INSERT INTO block_events(profile_id,event_type,target,blocked_at) SELECT 1,'website','older.example',"+std::to_string(now-90000)+" FROM events;"
        "INSERT INTO block_events(profile_id,event_type,target,blocked_at) VALUES(1,'website','future.example',"+std::to_string(now+3600)+"); COMMIT;");
    fg::Engine e(path); auto day=ok(e,"stats.summary");
    CHECK(e.snapshot()["events"].size()==500); CHECK(day["total"]==12053); CHECK(day["total_blocks"]==12053);
    CHECK(day["website_blocks"]==12050); CHECK(day["app_blocks"]==3); CHECK(day["targets"].size()==2);
    CHECK(day["targets"][0]["target"]=="bulk.example"); CHECK(day["targets"][0]["count"]==12050);
    CHECK(day["targets_truncated"]==false); CHECK(day["other_target_blocks"]==0); CHECK(day["hourly_available"]==true);
    std::int64_t hourly=0,daily=0; for(const auto& bucket:day["hourly"]) hourly+=bucket["count"].get<std::int64_t>(); for(const auto& bucket:day["daily"]) daily+=bucket["count"].get<std::int64_t>();
    CHECK(hourly==12053); CHECK(daily==12053); CHECK(day["hourly"].size()>=24);
    auto filtered=ok(e,"stats.summary",{{"profile_id",second}}); CHECK(filtered["total"]==3); CHECK(filtered["targets"][0]["profile_name"]=="Statistics profile");
    auto all=ok(e,"stats.summary",{{"since",0},{"to",now+1}}); CHECK(all["total"]==12060);
    CHECK(all["hourly_available"]==false); CHECK(all["hourly"].empty());
    auto summary=ok(e,"stats.summary",{{"summary_only",true}}); CHECK(summary["total"]==day["total"]); CHECK(summary["kills_today"]==day["kills_today"]); CHECK(!summary.contains("targets")); CHECK(!summary.contains("hourly"));
    auto exact=ok(e,"stats.summary",{{"range",{{"from",now-130},{"to",now-110},{"profile_id",1}}}}); CHECK(exact["total"]==12050);
    auto future=ok(e,"stats.summary",{{"from",0},{"to",now+3601}}); CHECK(future["total"]==12061);
    auto empty=ok(e,"stats.summary",{{"profile_id",99999}}); CHECK(empty["total"]==0); CHECK(empty["targets"].empty());
    fails(e,"stats.summary",{{"hours",0}}); fails(e,"stats.summary",{{"from",now},{"to",now}}); fails(e,"stats.summary",{{"profile_id",-1}});
    fails(e,"stats.summary",{{"to",std::numeric_limits<std::int64_t>::min()}}); fails(e,"stats.summary",{{"to",std::numeric_limits<std::int64_t>::max()}});
}
void boundedStatisticsTests(const std::filesystem::path& path) {
    {fg::Engine e(path);}
    const auto now=static_cast<std::int64_t>(std::time(nullptr));
    fixtureSql(path,"WITH RECURSIVE events(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM events WHERE n<1005) INSERT INTO block_events(profile_id,event_type,target,blocked_at) SELECT 1,'app','unique-'||n||'.exe',"+std::to_string(now-60)+" FROM events;");
    fg::Engine e(path);const auto stats=ok(e,"stats.summary");
    CHECK(stats["total"]==1005); CHECK(stats["app_blocks"]==1005); CHECK(stats["targets"].size()==1000); CHECK(stats["targets_limit"]==1000); CHECK(stats["targets_truncated"]==true); CHECK(stats["other_target_blocks"]==5);
    std::int64_t listed=0,hourly=0,daily=0;
    for(const auto& target:stats["targets"])listed+=target["count"].get<std::int64_t>();
    for(const auto& bucket:stats["hourly"])hourly+=bucket["count"].get<std::int64_t>();
    for(const auto& bucket:stats["daily"])daily+=bucket["count"].get<std::int64_t>();
    CHECK(listed+stats["other_target_blocks"].get<std::int64_t>()==1005); CHECK(hourly==1005); CHECK(daily==1005);
}
void protectedClockTests(const std::filesystem::path& path) {
    fg::TimerClock clock;
    const auto start=static_cast<std::int64_t>(localDate(2026,9,7,9,15));
    CHECK(clock.sample(start,100000,true)==start);
    CHECK(clock.sample(start+86400,160000,true)==start+60);
    CHECK(clock.sample(start-86400,220000,true)==start+120);
    CHECK(clock.sample(start-86400,220999,true)==start+120);
    auto protectedState=fg::evaluateSchedule(schedule("09:00","10:00"),clock.sample(start+86400,280000,true));
    CHECK(protectedState.active); CHECK(protectedState.remaining==42*60);
    fg::TimerClock restarted; restarted.restore(start+180,280000);
    CHECK(restarted.sample(start+86400,340000,true)==start+240);
    CHECK(restarted.sample(start-86400,100,true)==start+180); // reboot cannot move behind the persisted checkpoint
    CHECK(restarted.sample(start-86400,1100,true)==start+181);
    CHECK(restarted.sample(start+86400,1200,false)==start+86400);
    CHECK(restarted.sample(start+86401,2200,true)==start+86401); // enabling starts a fresh anchor
    {
        fg::Engine e(path); setup(e);
        ok(e,"settings.save",{{"values",{{"protection.block_clock_change","true"}}}});
        CHECK(e.snapshot()["clock_protected"]==true);
    }
    // Simulate a persisted protected clock that differs from today's wall clock.
    // The engine uses this clock for both schedule evaluation and new countdowns.
    const auto guarded=static_cast<std::int64_t>(std::time(nullptr))-3600;
    const auto checkpoint=Json{{"epoch",guarded},{"uptime",GetTickCount64()}}.dump();
    fixtureSql(path,"UPDATE security SET value='"+checkpoint+"' WHERE key='timer_clock_checkpoint';");
    {
        fg::Engine e(path); auto state=e.snapshot();
        CHECK(state["evaluation_time"].get<std::int64_t>()>=guarded); CHECK(state["evaluation_time"].get<std::int64_t>()<guarded+5);
        ok(e,"override",{{"profile_id",1},{"target_type","profile"},{"password",password},{"seconds",60}});
        state=e.snapshot(); CHECK(state["overrides"].size()==1);
        CHECK(state["overrides"][0]["expires_at"].get<std::int64_t>()-state["evaluation_time"].get<std::int64_t>()<=60);
        auto s=schedule(timeOf(guarded-120),timeOf(guarded+600)); s["recurrence"]="daily";
        ok(e,"schedule.save",s); CHECK(e.snapshot()["schedules"][0]["active"]==true); CHECK(e.snapshot()["overrides"].empty());
        ok(e,"hard.set",{{"enabled",true},{"password",password},{"seconds",600}});
        state=e.snapshot(); CHECK(state["hard_mode"]==true); CHECK(state["hard_remaining"].get<int>()>595); CHECK(state["hard_remaining"].get<int>()<=600);
        CHECK(state["hard_until"].get<std::int64_t>()<static_cast<std::int64_t>(std::time(nullptr)));
        fails(e,"settings.save",{{"values",{{"protection.block_clock_change","false"}}}});
    }
    {
        fg::Engine e(path); const auto state=e.snapshot(); CHECK(state["clock_protected"]==true); CHECK(state["hard_mode"]==true);
        CHECK(state["hard_remaining"].get<int>()>590); CHECK(state["schedules"][0]["active"]==true);
    }
}
void ephemeralAppBlockTests(const std::filesystem::path& path) {
    {
        fg::Engine e(path); setup(e);
        ok(e,"settings.save",{{"values",{{"app.log_kills","false"},{"web.log_blocked_requests","false"}}}});
        for(int i=1;i<=130;++i) e.recordBlock(1,"app","game-"+std::to_string(i)+".exe");
        e.recordBlock(1,"website","private.example");
        auto state=e.snapshot(); const auto& recent=state["recent_app_blocks"];
        CHECK(state["events"].empty()); CHECK(recent.size()==128); CHECK(recent.front()["id"]==3); CHECK(recent.back()["id"]==130);
        CHECK(recent.back()["profile_id"]==1); CHECK(recent.back()["event_type"]=="app"); CHECK(recent.back()["target"]=="game-130.exe"); CHECK(recent.back()["blocked_at"].get<std::int64_t>()>0);
        CHECK(std::none_of(state["logs"].begin(),state["logs"].end(),[](const Json& log){return log["event_type"]=="APP_KILLED"||log["event_type"]=="DOMAIN_BLOCKED";}));
        CHECK(ok(e,"stats.summary",{{"summary_only",true}})["total"]==0);
        ok(e,"settings.save",{{"values",{{"app.log_kills","true"}}}}); e.recordBlock(1,"app","recorded.exe");
        state=e.snapshot(); CHECK(state["events"].size()==1); CHECK(state["recent_app_blocks"].size()==128); CHECK(state["recent_app_blocks"].back()["id"]==131);
        auto allDay=schedule("00:00","24:00"); allDay["enabled"]=false; ok(e,"schedule.save",allDay);
    }
    {
        fg::Engine e(path); auto state=e.snapshot(); CHECK(state["recent_app_blocks"].empty()); CHECK(state["events"].size()==1);
        CHECK(state["schedules"][0]["windows"][0]["end"]=="24:00");
        e.recordBlock(1,"app","new-session.exe"); state=e.snapshot(); CHECK(state["recent_app_blocks"][0]["id"]==1); CHECK(state["events"].size()==2);
    }
}
}
int main() {
    try {
        stage("Create temporary workspace");
        Workspace workspace;
        stage("Domain and application matching"); matchingTests();
        stage("Schedule evaluation"); schedulingTests();
        stage("Recorded time zones for deferred zone changes"); recordedTimeZoneTests();
        stage("Password hashing and backup encryption"); cryptoTests();
        stage("Default settings initialization and reopen"); defaultInitializationTests(workspace.path/"defaults.db");
        stage("Supported settings, atomic rollback and persistence"); supportedSettingsTests(workspace.path/"settings.db");
        stage("Persistent engine commands and locks"); engineTests(workspace.path/"core.db");
        stage("Allow-only profiles, target isolation and persistent activation"); allowListEngineTests(workspace.path/"allow-only.db");
        stage("Scheduled allow-only activation and restart"); scheduledAllowListTests(workspace.path/"scheduled-allow-only.db");
        stage("Hard schedule enforcement and profile imports"); scheduleEngineTests(workspace.path/"schedule.db");
        stage("Additive Hard schedules and persisted removal restrictions"); additiveHardScheduleTests(workspace.path/"additive-hard.db");
        stage("Scoped browser message editing and unrestricted ordinary uninstall"); presentationTests(workspace.path/"presentation.db");
        stage("Authentication throttling across restart"); authThrottleTests(workspace.path/"auth.db");
        stage("Normal schedule override denial"); normalScheduleOverrideTests(workspace.path/"normal-schedule.db");
        stage("Shared schedule CRUD and backup associations"); sharedScheduleTests(workspace.path/"shared-schedules.db");
        stage("Version-1 schedule migration"); scheduleMigrationTests(workspace.path/"schedule-migration.db");
        stage("Shared hard schedules and maximum lock timers"); sharedHardTimerTests(workspace.path/"shared-hard.db");
        stage("Long countdown validation"); hardDurationValidationTests(workspace.path/"hard-duration.db");
        stage("Service-only automatic backups and legacy restore"); automaticBackupTests(workspace.path/"automatic-backup.db");
        stage("Complete database statistics and range filters"); completeStatisticsTests(workspace.path/"statistics.db");
        stage("Bounded statistics lists with complete aggregate totals"); boundedStatisticsTests(workspace.path/"bounded-statistics.db");
        stage("Protected clocks, schedule evaluation and restart"); protectedClockTests(workspace.path/"clock.db");
        stage("Ephemeral application events without persistent logging"); ephemeralAppBlockTests(workspace.path/"ephemeral.db");
        std::cout<<"Passed "<<checks<<" FocusGuard core checks.\n"; return 0;
    } catch(const std::exception& e) { std::cerr<<"FAILED: "<<e.what()<<'\n'; return 1; }
}
