#include "service/browser_policy.h"
#include "service/app_safety.h"
#include "constants.h"
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <fstream>
#include <filesystem>
#include "crypto.h"

namespace {
using fg::Json;
int checks=0;
void check(bool result,const char* expression,int line) {
    ++checks; if(!result) throw std::runtime_error("Line "+std::to_string(line)+": "+expression);
}
#define CHECK(...) check((__VA_ARGS__),#__VA_ARGS__,__LINE__)
bool contains(const Json& array,const std::string& value) { return std::find(array.begin(),array.end(),value)!=array.end(); }
Json rule(const std::string& value,const std::string& match="exact",const std::string& list="blocklist") {
    return {{"value",value},{"match",match},{"list",list},{"enabled",true}};
}
Json profile(int id,const Json& rules) { return {{"id",id},{"effective_active",true},{"website_rules",rules}}; }
Json snapshot(const Json& profiles) {
    return {{"profiles",profiles},{"settings",{{"web.blocking_enabled","true"},{"web.dns_block_enabled","true"},{"web.block_incognito_extra","true"}}},
        {"hard_mode",false},{"locked",false},{"evaluation_time",2000000000LL},{"overrides",Json::array()}};
}
void exactAndDisabled() {
    auto data=snapshot(Json::array({profile(1,Json::array({rule("example.com")}))}));
    auto plan=fg::buildBrowserPlan(data);
    CHECK(plan["blocks"]==Json::array({".example.com"})); CHECK(plan["allows"].empty()); CHECK(plan["hosts"]==Json::array({"example.com"}));
    CHECK(plan["limited_patterns"]==0); CHECK(plan["incognito_disabled"]==true); CHECK(plan["dns_enabled"]==true);
    data["settings"]["web.dns_block_enabled"]="false"; CHECK(fg::buildBrowserPlan(data)["dns_enabled"]==false);
    data["profiles"][0]["website_rules"][0]["enabled"]=false; CHECK(fg::buildBrowserPlan(data)["blocks"].empty());
    data["profiles"][0]["website_rules"][0]["enabled"]=true; data["profiles"][0]["effective_active"]=false; CHECK(fg::buildBrowserPlan(data)["blocks"].empty());
    data["profiles"][0]["effective_active"]=true; data["settings"]["web.blocking_enabled"]="false"; plan=fg::buildBrowserPlan(data);
    CHECK(plan["blocks"].empty()); CHECK(plan["hosts"].empty()); CHECK(plan["incognito_disabled"]==false);
}
void domainRules() {
    auto data=snapshot(Json::array({profile(1,Json::array({rule("reddit.com","domain")}))}));
    auto plan=fg::buildBrowserPlan(data);
    CHECK(contains(plan["blocks"],"reddit.com"));CHECK(plan["allows"].empty());CHECK(contains(plan["hosts"],"reddit.com"));CHECK(plan["limited_patterns"]==0);
    data["profiles"][0]["website_rules"].push_back(rule("work.reddit.com","domain","allowlist"));plan=fg::buildBrowserPlan(data);
    CHECK(contains(plan["blocks"],"reddit.com"));CHECK(contains(plan["allows"],"work.reddit.com"));CHECK(!contains(plan["hosts"],"work.reddit.com"));
    data["profiles"].push_back(profile(2,Json::array({rule("work.reddit.com","domain")})));plan=fg::buildBrowserPlan(data);
    CHECK(plan["allows"].empty());CHECK(contains(plan["hosts"],"work.reddit.com"));
}
void wildcardAllowAndBlockWins() {
    auto data=snapshot(Json::array({profile(1,Json::array({rule("*.example.com","wildcard"),rule("work.example.com","exact","allowlist")}))}));
    auto plan=fg::buildBrowserPlan(data);
    CHECK(contains(plan["blocks"],"example.com")); CHECK(contains(plan["blocks"],".example.com")); CHECK(contains(plan["allows"],".work.example.com"));
    CHECK(contains(plan["hosts"],"example.com")); CHECK(!contains(plan["hosts"],"work.example.com")); CHECK(plan["limited_patterns"]==0);
    data["profiles"].push_back(profile(2,Json::array({rule("work.example.com")}))); plan=fg::buildBrowserPlan(data);
    CHECK(contains(plan["blocks"],".work.example.com")); CHECK(!contains(plan["allows"],".work.example.com")); CHECK(contains(plan["hosts"],"work.example.com"));
    // A category covers its root and subdomains. A same-profile category allow
    // removes those regions without relaxing an independent profile's block.
    data=snapshot(Json::array({profile(1,Json::array({rule("Social Media","category"),rule("reddit.com","exact","allowlist")}))}));
    plan=fg::buildBrowserPlan(data); CHECK(contains(plan["blocks"],"facebook.com")); CHECK(contains(plan["hosts"],"facebook.com")); CHECK(!contains(plan["hosts"],"reddit.com")); CHECK(contains(plan["allows"],".reddit.com"));
    data["profiles"][0]["website_rules"].push_back(rule("Social Media","category","allowlist")); plan=fg::buildBrowserPlan(data);
    CHECK(contains(plan["blocks"],"https://*")); CHECK(contains(plan["allows"],"facebook.com")); CHECK(plan["hosts"].empty());
    data["profiles"].push_back(profile(2,Json::array({rule("reddit.com")}))); CHECK(contains(fg::buildBrowserPlan(data)["hosts"],"reddit.com"));
}
void overrides() {
    auto data=snapshot(Json::array({profile(1,Json::array({rule("example.com")}))}));
    data["overrides"].push_back({{"profile_id",1},{"target_type","website"},{"target","example.com"},{"expires_at",2000000600LL}});
    CHECK(fg::buildBrowserPlan(data)["blocks"].empty());
    data["overrides"][0]["expires_at"]=2000000000LL; CHECK(contains(fg::buildBrowserPlan(data)["hosts"],"example.com"));
    data["overrides"][0]["expires_at"]=1999999999LL; CHECK(contains(fg::buildBrowserPlan(data)["hosts"],"example.com"));
    data["overrides"][0]["expires_at"]=2000000600LL; data["overrides"][0]["target_type"]="profile"; CHECK(fg::buildBrowserPlan(data)["blocks"].empty());
    data["hard_mode"]=true; CHECK(contains(fg::buildBrowserPlan(data)["hosts"],"example.com"));
    data["hard_mode"]=false; data["locked"]=true; CHECK(contains(fg::buildBrowserPlan(data)["hosts"],"example.com"));
    data["locked"]=false; data["profiles"].push_back(profile(2,Json::array({rule("example.com")}))); CHECK(contains(fg::buildBrowserPlan(data)["hosts"],"example.com"));
}
void unrepresentablePrecedence() {
    auto data=snapshot(Json::array({profile(1,Json::array({rule("example.com"),rule("*.example.com","wildcard","allowlist")}))}));
    auto plan=fg::buildBrowserPlan(data);
    CHECK(plan["limited_patterns"].get<int>()>0); CHECK(plan["blocks"]==Json::array({".example.com"})); CHECK(plan["allows"].empty()); CHECK(plan["hosts"]==Json::array({"example.com"}));
    data["profiles"][0]["website_rules"]=Json::array({rule("^private\\.example$","regex"),rule("2001:db8::/32","cidr")});
    plan=fg::buildBrowserPlan(data); CHECK(plan["limited_patterns"].get<int>()>=2); CHECK(plan["hosts"].empty());
}
bool plannedBlock(const Json& plan,const std::string& host) {
    int score=-1;bool blocked=contains(plan["blocks"],"https://*");
    for(const auto* type:{"blocks","allows"})for(const auto& entry:plan[type]) {
        auto name=entry.get<std::string>();const bool exact=name.starts_with('.');
        if(exact)name.erase(0,1);
        if(host==name||(!exact&&host.ends_with("."+name))) {
            const int current=static_cast<int>(name.size());
            if(current>score){score=current;blocked=std::string(type)=="blocks";}
            else if(current==score&&std::string(type)=="allows")blocked=false;
        }
    }
    return blocked;
}
void allowOnlyPlanning() {
    auto data=snapshot(Json::array({profile(1,Json::array({rule("study.example","domain","allowlist")}))}));
    auto plan=fg::buildBrowserPlan(data);
    CHECK(plan["allow_only"]==true);CHECK(plan["limited_patterns"]==0);CHECK(contains(plan["blocks"],"https://*"));CHECK(contains(plan["blocks"],"http://*"));
    CHECK(!contains(plan["blocks"],"*")); // browser and extension pages stay reachable
    for(const auto* host:{"study.example","www.study.example","deep.www.study.example"})CHECK(!plannedBlock(plan,host));
    for(const auto* host:{"video.example","notstudy.example","study.example.evil"})CHECK(plannedBlock(plan,host));
    data["profiles"][0]["website_rules"].push_back(rule("study.example","domain"));
    CHECK(!plannedBlock(fg::buildBrowserPlan(data),"study.example")); // same-profile allow wins
    data["profiles"].push_back(profile(2,Json::array({rule("lesson.study.example","domain","allowlist")})));
    plan=fg::buildBrowserPlan(data);
    CHECK(plannedBlock(plan,"study.example"));CHECK(!plannedBlock(plan,"lesson.study.example"));CHECK(!plannedBlock(plan,"www.lesson.study.example"));
    data["profiles"].push_back(profile(3,Json::array({rule("lesson.study.example","domain")})));
    plan=fg::buildBrowserPlan(data);CHECK(plannedBlock(plan,"lesson.study.example"));CHECK(plannedBlock(plan,"www.lesson.study.example"));
    data["profiles"][2]["effective_active"]=false;data["profiles"][1]["website_rules"][0]["value"]="unrelated.example";
    plan=fg::buildBrowserPlan(data);
    for(const auto* host:{"study.example","lesson.study.example","unrelated.example","video.example"})CHECK(plannedBlock(plan,host));
    data=snapshot(Json::array({profile(1,Json::array({rule("study.example","exact","allowlist")}))}));
    plan=fg::buildBrowserPlan(data);CHECK(!plannedBlock(plan,"study.example"));CHECK(plannedBlock(plan,"www.study.example"));
    data["profiles"][0]["website_rules"][0]["enabled"]=false;plan=fg::buildBrowserPlan(data);
    CHECK(plan["allow_only"]==false);CHECK(plan["blocks"].empty());
    data["profiles"][0]["website_rules"][0]["enabled"]=true;
    data["overrides"].push_back({{"profile_id",1},{"target_type","profile"},{"expires_at",2000000001LL}});
    CHECK(fg::buildBrowserPlan(data)["blocks"].empty());
    data["evaluation_time"]=2000000001LL;CHECK(plannedBlock(fg::buildBrowserPlan(data),"video.example"));
    data["evaluation_time"]=2000000000LL;data["hard_mode"]=true;CHECK(plannedBlock(fg::buildBrowserPlan(data),"video.example"));
    data["hard_mode"]=false;data["overrides"][0]["target_type"]="website";data["overrides"][0]["target"]="video.example";
    plan=fg::buildBrowserPlan(data);CHECK(!plannedBlock(plan,"video.example"));CHECK(plannedBlock(plan,"www.video.example"));
    data["locked"]=true;CHECK(plannedBlock(fg::buildBrowserPlan(data),"video.example"));
    data["settings"]["web.blocking_enabled"]="false";plan=fg::buildBrowserPlan(data);CHECK(plan["blocks"].empty());CHECK(plan["allow_only"]==false);
    data=snapshot(Json::array({profile(1,Json::array({rule("/^lesson[0-9]+\\.example$/","regex","allowlist")}))}));
    plan=fg::buildBrowserPlan(data);CHECK(plan["allow_only"]==true);CHECK(plan["limited_patterns"].get<int>()>0);
    CHECK(!contains(plan["blocks"],"https://*")); // companion gates regex without making valid matches unreachable
    // An unrelated enterprise block cannot cause our allow-only fallback to
    // deny its entire permitted set when we preserve the enterprise's policies.
    data=snapshot(Json::array({profile(1,Json::array({rule("study.example","domain","allowlist"),rule("video.example","domain")}))}));
    plan=fg::buildBrowserPlan(data,true);
    CHECK(!contains(plan["blocks"],"https://*"));CHECK(plan["allows"].empty());
    CHECK(!plannedBlock(plan,"study.example"));CHECK(!plannedBlock(plan,"www.study.example"));
    CHECK(plannedBlock(plan,"video.example"));CHECK(plan["limited_patterns"].get<int>()>0);
    CHECK(!contains(plan["blocks"],"http://*"));CHECK(plan["allow_only"]==true);
    data["profiles"][0]["website_rules"][0]["match"]="exact";
    plan=fg::buildBrowserPlan(data,true);
    CHECK(!plannedBlock(plan,"study.example"));CHECK(plannedBlock(plan,"video.example"));
    // Disjoint active allow lists have no permitted set, so universal denial
    // remains valid even when an independent administrator also blocks sites.
    data["profiles"].push_back(profile(2,Json::array({rule("other.example","domain","allowlist")})));
    plan=fg::buildBrowserPlan(data,true);
    CHECK(plan["allows"].empty());CHECK(contains(plan["blocks"],"https://*"));CHECK(contains(plan["blocks"],"http://*"));
    CHECK(plannedBlock(plan,"study.example"));CHECK(plannedBlock(plan,"other.example"));
    data=snapshot(Json::array({profile(1,Json::array({rule("video.example","domain")}))}));
    plan=fg::buildBrowserPlan(data,true);CHECK(plannedBlock(plan,"www.video.example"));CHECK(plan["limited_patterns"]==0);
    data["overrides"].push_back({{"profile_id",1},{"target_type","website"},{"target","work.video.example"},{"expires_at",2000000001LL}});
    plan=fg::buildBrowserPlan(data,true);CHECK(plan["allows"].empty());CHECK(!plannedBlock(plan,"work.video.example"));CHECK(plannedBlock(plan,"video.example"));
}
void trustedAppExemptions() {
    auto protectedPath=[](const std::wstring& path){return fg::protectedAppImagePath(path,L"C:\\Program Files\\FocusGuard-Test",L"C:\\Windows",L"C:\\Program Files",L"C:\\ProgramData");};
    for(const auto* name:{L"FocusGuard.exe",L"FocusGuardSvc.exe",L"FocusGuardWatchdog.exe",L"FocusGuardHelper.exe",L"FocusGuardProxy.exe",L"FocusGuardBrowserHost.exe"}) {
        CHECK(protectedPath(std::wstring(L"C:\\Program Files\\FocusGuard-Test\\")+name));
        CHECK(!protectedPath(std::wstring(L"C:\\Users\\User\\Downloads\\")+name));
    }
    CHECK(!protectedPath(L"C:\\Program Files\\FocusGuard-Test\\FocusGuardGame.exe"));
    CHECK(!protectedPath(L"C:\\Program Files\\FocusGuard-Test-copy\\FocusGuard.exe"));
    CHECK(!protectedPath(L"C:\\Program Files\\FocusGuard-Test\\..\\game\\FocusGuard.exe"));
    CHECK(!protectedPath(L"C:\\Program Files\\FocusGuard-Test\\game.exe"));
    for(const auto* name:{L"svchost.exe",L"dwm.exe",L"csrss.exe",L"msiexec.exe",L"consent.exe",L"conhost.exe"}) {
        CHECK(protectedPath(std::wstring(L"C:\\Windows\\System32\\")+name));
        CHECK(!protectedPath(std::wstring(L"C:\\Users\\User\\Downloads\\")+name));
    }
    CHECK(protectedPath(L"C:\\Windows\\explorer.exe"));
    CHECK(protectedPath(L"C:\\Windows\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\SearchHost.exe"));
    CHECK(protectedPath(L"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1\\MsMpEng.exe"));
    CHECK(protectedPath(L"C:\\Program Files\\Windows Defender\\NisSrv.exe"));
    CHECK(protectedPath(L"c:/WINDOWS/System32/Consent.EXE"));
    CHECK(!protectedPath(L"C:\\Windows-backup\\System32\\svchost.exe"));
    CHECK(!protectedPath(L"C:\\Windows\\Temp\\svchost.exe"));
    CHECK(!protectedPath(L"C:\\Windows\\System32\\game.exe"));
    CHECK(!protectedPath(L"C:\\Windows\\System32\\cmd.exe"));
    CHECK(!protectedPath(L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"));
    CHECK(protectedPath(L"C:\\Windows\\SysWOW64\\msiexec.exe"));
    CHECK(!protectedPath(L"C:\\Program Files\\Windows Defender-copy\\MsMpEng.exe"));
    // Session components observed on a live Windows 10 22H2 desktop, plus the lock
    // screen, accessibility tools, IMEs and the touch keyboard.
    for(const auto* path:{L"C:\\Windows\\System32\\ApplicationFrameHost.exe",L"C:\\Windows\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\TextInputHost.exe",
        L"C:\\Windows\\SystemApps\\Microsoft.Windows.Search_cw5n1h2txyewy\\SearchApp.exe",L"C:\\Windows\\SystemApps\\Microsoft.LockApp_cw5n1h2txyewy\\LockApp.exe",
        L"C:\\Windows\\System32\\smartscreen.exe",L"C:\\Windows\\System32\\CredentialUIBroker.exe",L"C:\\Windows\\splwow64.exe",L"C:\\Windows\\System32\\PickerHost.exe",
        L"C:\\Windows\\System32\\Narrator.exe",L"C:\\Windows\\System32\\osk.exe",L"C:\\Windows\\System32\\Magnify.exe",L"C:\\Windows\\System32\\AtBroker.exe",
        L"C:\\Windows\\System32\\InputMethod\\CHS\\ChsIME.exe",L"C:\\Windows\\IME\\IMEJP\\IMJPDCT.EXE",
        L"C:\\Program Files\\Common Files\\microsoft shared\\ink\\TabTip.exe",
        L"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26090.9-0\\DefenderSessionHelper.exe"})CHECK(protectedPath(path));
    for(const auto* path:{L"C:\\Users\\User\\Downloads\\Narrator.exe",L"C:\\Users\\User\\AppData\\Local\\TextInputHost.exe",L"C:\\Program Files\\Game\\TabTip.exe",
        L"C:\\Windows\\System32\\InputMethodX\\game.exe",L"C:\\Windows\\System32\\InputMethod\\..\\cmd.exe",L"C:\\Windows\\IME-copy\\game.exe",
        L"C:\\Windows\\System32\\InputMethod\\CHS\\notes.txt",L"C:\\Windows\\ImmersiveControlPanel\\SystemSettings.exe",
        L"C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\155.0.4283.45\\msedgewebview2.exe"})CHECK(!protectedPath(path));
    CHECK(protectedPath(L"C:\\Windows\\System32\\CompPkgSrv.exe"));CHECK(protectedPath(L"C:\\Windows\\System32\\oobe\\UserOOBEBroker.exe"));
    CHECK(!protectedPath(L"C:\\Windows\\System32\\oobe\\game.exe"));
    // Windows inbox package identity counts only for images in Windows folders.
    auto packaged=[](const std::wstring& path,const std::wstring& family){return fg::protectedAppImagePath(path,L"C:\\Program Files\\FocusGuard",L"C:\\Windows",L"C:\\Program Files",L"C:\\ProgramData",family);};
    CHECK(packaged(L"C:\\Windows\\System32\\backgroundTaskHost.exe",L"MicrosoftWindows.Client.CBS_cw5n1h2txyewy"));
    CHECK(!packaged(L"C:\\Windows\\System32\\backgroundTaskHost.exe",L"Microsoft.Todos_8wekyb3d8bbwe"));
    CHECK(!packaged(L"C:\\Windows\\System32\\backgroundTaskHost.exe",L""));
    CHECK(!packaged(L"C:\\Users\\User\\Downloads\\game.exe",L"Evil.Game_cw5n1h2txyewy"));
    CHECK(!packaged(L"C:\\Windows\\ImmersiveControlPanel\\SystemSettings.exe",L"windows.immersivecontrolpanel_cw5n1h2txyewy"));
}
void hostsSections() {
    const std::string label=fg::TestBuild?"FocusGuard-Test":"FocusGuard",other=fg::TestBuild?"FocusGuard":"FocusGuard-Test";
    const auto begin="# BEGIN "+label+" managed hosts",end="# END "+label+" managed hosts";
    const std::string original="127.0.0.1 localhost\r\n# BEGIN "+other+" managed hosts\r\n0.0.0.0 other.example\r\n# END "+other+" managed hosts\r\n# Keep this comment\r\n";
    auto rendered=fg::renderHostsSection(original,Json::array({"blocked.example","192.0.2.1"}));
    CHECK(rendered.starts_with(original)); CHECK(rendered.find("0.0.0.0 blocked.example\r\n:: blocked.example\r\n")!=std::string::npos); CHECK(rendered.find("0.0.0.0 192.0.2.1")==std::string::npos);
    CHECK(fg::renderHostsSection(rendered,Json::array({"blocked.example","192.0.2.1"}))==rendered);
    auto replaced=fg::renderHostsSection(rendered,Json::array({"new.example"})); CHECK(replaced.starts_with(original)); CHECK(replaced.find("blocked.example")==std::string::npos); CHECK(replaced.find("new.example")!=std::string::npos);
    CHECK(fg::renderHostsSection(replaced,Json::array())==original); CHECK(fg::renderHostsSection(original,Json::array())==original);
    CHECK(fg::renderHostsSection(begin+"\n0.0.0.0 old.example\n"+end,Json::array()).empty());
    const std::vector<std::string> malformed{begin+"\n",end+"\n",end+"\n"+begin+"\n",begin+"\n"+begin+"\n"+end+"\n",begin+"\n"+end+"\n"+end+"\n","prefix "+begin+"\n"+end+"\n",begin+" suffix\n"+end+"\n",begin+"\ninline "+end+"\n",begin+"\n"+end+" suffix\n"};
    for(const auto& text:malformed){bool threw=false;try{fg::renderHostsSection(text,Json::array());}catch(const std::exception&){threw=true;}CHECK(threw);}
    bool threw=false;try{fg::renderHostsSection(original,Json::array({"bad.example\n127.0.0.1 injected.example"}));}catch(const std::exception&){threw=true;}CHECK(threw);
}
void invalidOwnershipJournals() {
    const auto folder=std::filesystem::temp_directory_path()/("FocusGuard-policy-tests-"+fg::crypto::hex(fg::crypto::randomBytes(12)));
    std::filesystem::create_directories(folder);
    struct Cleanup {std::filesystem::path folder;~Cleanup(){std::error_code ec;std::filesystem::remove_all(folder,ec);}} cleanup{folder};
    const auto file=folder/L"ownership.json";
    auto rejects=[&](const std::string& text) {
        {std::ofstream stream(file,std::ios::binary|std::ios::trunc);stream<<text;}
        fg::BrowserPolicy policy(file); // construction must never take the service down
        CHECK(!policy.status().value("browser_policy_ready",true));
        CHECK(!policy.status().value("browser_policy_journal_valid",true));
        CHECK(!policy.status().value("browser_policy_error",std::string{}).empty());
        policy.apply(snapshot(Json::array({profile(1,Json::array({rule("never-written.example")}))})));
        CHECK(!policy.status().value("browser_policy_journal_valid",true));
        bool threw=false;try{policy.clear();}catch(const std::exception&){threw=true;}CHECK(threw);
        std::ifstream stream(file,std::ios::binary);const std::string after{std::istreambuf_iterator<char>(stream),std::istreambuf_iterator<char>()};
        CHECK(after==text); // invalid ownership never rewrites its journal or machine policy
    };
    rejects("[");rejects("{}");rejects("null");rejects("[42]");
    Json valid=Json::array({{{"key","SOFTWARE\\Policies\\Google\\Chrome\\URLBlocklist"},{"name","1"},{"value",".example.com"},{"before",nullptr}}});
    for(const auto* missing:{"key","name","value","before"}){auto broken=valid;broken[0].erase(missing);rejects(broken.dump());}
    for(const Json& invalid:{Json(true),Json(1.5),Json(-1),Json(4294967296ULL),Json::object(),Json::array()}) {
        auto broken=valid;broken[0]["before"]=invalid;rejects(broken.dump());
    }
    auto broken=valid;broken[0]["key"]="SOFTWARE\\Unrelated";rejects(broken.dump());
    broken=valid;broken[0]["key"]=7;rejects(broken.dump());
    broken=valid;broken[0]["name"]=Json::array();rejects(broken.dump());
    broken=valid;broken[0]["name"]="2001";rejects(broken.dump());
    broken=valid;broken[0]["name"]="0001";rejects(broken.dump());
    broken=valid;broken.push_back(valid[0]);rejects(broken.dump());
    // An existing directory at the journal path is an unreadable journal, not a
    // new installation. These calls still cannot reach registry or hosts writes.
    fg::BrowserPolicy directory(folder);CHECK(!directory.status().value("browser_policy_journal_valid",true));
    directory.apply(Json::object());bool threw=false;try{directory.clear();}catch(const std::exception&){threw=true;}CHECK(threw);
    {std::ofstream stream(file,std::ios::binary|std::ios::trunc);stream<<valid.dump();}
    fg::BrowserPolicy readable(file);CHECK(readable.status().value("browser_policy_journal_valid",false));
    fg::BrowserPolicy missing(folder/L"new.json");CHECK(missing.status().value("browser_policy_journal_valid",false));
    // The valid-journal instances are deliberately never applied or cleared.
}
}
int main() {
    try {
        exactAndDisabled(); domainRules(); wildcardAllowAndBlockWins(); overrides(); unrepresentablePrecedence(); allowOnlyPlanning(); trustedAppExemptions(); hostsSections(); invalidOwnershipJournals();
        std::cout<<"Passed "<<checks<<" browser policy planner checks without modifying registry or hosts.\n"; return 0;
    } catch(const std::exception& error) { std::cerr<<"FAILED: "<<error.what()<<'\n'; return 1; }
}
