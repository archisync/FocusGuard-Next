#include "service/browser_guard.h"
#include <iostream>
#include <stdexcept>

namespace {
int checks=0;
void check(bool success,const char* expression,int line) {
    ++checks;if(!success)throw std::runtime_error("Line "+std::to_string(line)+": "+expression);
}
#define CHECK(...) check((__VA_ARGS__),#__VA_ARGS__,__LINE__)
using fg::Json;
fg::BrowserIdentity browser(std::uint32_t pid=123,std::uint64_t created=1000) {
    return {pid,90,1,created,"c:\\browser\\chrome.exe","Chrome","chromium",true,{}};
}
constexpr const char* profileA="11111111-1111-1111-1111-111111111111";
constexpr const char* profileB="22222222-2222-2222-2222-222222222222";
void activationTests() {
    Json snapshot={{"settings",{{"web.blocking_enabled","true"}}},{"profiles",Json::array({
        {{"effective_active",true},{"website_rules",Json::array({{{"enabled",true},{"list","blocklist"}}})}}})}};
    CHECK(fg::browserGuardRequired(snapshot));
    snapshot["settings"]["web.blocking_enabled"]="false";CHECK(!fg::browserGuardRequired(snapshot));
    snapshot["settings"]["web.blocking_enabled"]="true";
    snapshot["profiles"][0]["effective_active"]=false;CHECK(!fg::browserGuardRequired(snapshot));
    snapshot["profiles"][0]["effective_active"]=true;
    snapshot["profiles"][0]["website_rules"][0]["enabled"]=false;CHECK(!fg::browserGuardRequired(snapshot));
    snapshot["profiles"][0]["website_rules"][0]["enabled"]=true;
    snapshot["profiles"][0]["website_rules"][0]["list"]="allowlist";CHECK(fg::browserGuardRequired(snapshot));
    // Allow-only profiles require the same companion and private permission.
    // Disabled rules or profiles must not unexpectedly activate enforcement.
    snapshot["profiles"][0]["website_rules"][0]["enabled"]=false;CHECK(!fg::browserGuardRequired(snapshot));
    snapshot["profiles"][0]["website_rules"][0]["enabled"]=true;
    snapshot["profiles"][0]["effective_active"]=false;CHECK(!fg::browserGuardRequired(snapshot));
    snapshot["profiles"][0]["effective_active"]=true;
    snapshot["settings"]["web.blocking_enabled"]="false";CHECK(!fg::browserGuardRequired(snapshot));
    snapshot["settings"]["web.blocking_enabled"]="true";
    snapshot["profiles"][0]["website_rules"]=Json::array();
    snapshot["profiles"][0]["app_rules"]=Json::array({{{"enabled",true},{"list","allowlist"}}});
    CHECK(!fg::browserGuardRequired(snapshot)); // app-only allow lists are separate
    snapshot["profiles"].push_back({{"effective_active",true},{"website_rules",Json::array({{{"enabled",true},{"list","allowlist"}}})}});
    CHECK(fg::browserGuardRequired(snapshot));
    fg::BrowserGuardState state;auto chrome=browser();state.observe({chrome},0);
    state.setActive(fg::browserGuardRequired(snapshot),1000);
    CHECK(state.violations(30999).empty());CHECK(state.violations(31000).size()==1);
    CHECK(state.heartbeat(chrome,true,profileA,500,31001));CHECK(state.violations(31001).empty());
    CHECK(!fg::browserGuardRequired(Json::object()));
}
void deadlineTests() {
    fg::BrowserGuardState state;auto chrome=browser();state.observe({chrome},0);
    CHECK(state.violations(100000).empty());
    state.setActive(true,100000);CHECK(state.violations(129999).empty());
    CHECK(state.status(129000)["browsers"][0]["remaining_seconds"]==1);
    CHECK(state.violations(130000).size()==1);
    // A valid heartbeat rescues the browser before it is terminated.
    CHECK(state.heartbeat(chrome,true,profileA,500,130000));
    CHECK(state.violations(159999).empty());CHECK(state.violations(160000).size()==1);
    // Re-observation does not keep resetting an existing PID's deadline.
    state.observe({chrome},159999);CHECK(state.violations(160000).size()==1);
    state.setActive(false,160000);CHECK(state.violations(999999).empty());
    state.setActive(true,1000000);CHECK(state.violations(1029999).empty());CHECK(state.violations(1030000).size()==1);
    // Reused PIDs have a fresh identity and cannot inherit a healthy heartbeat.
    chrome.created=2000;state.observe({chrome},1030000);
    CHECK(!state.heartbeat(browser(),true,profileA,500,1030001));
    CHECK(state.violations(1059999).empty());CHECK(state.violations(1060000).size()==1);
    state.observe({},1060000);CHECK(state.violations(9999999).empty());
}
void instanceTests() {
    fg::BrowserGuardState state;auto chrome=browser();state.observe({chrome},100);state.setActive(true,100);
    CHECK(!state.heartbeat(chrome,true,"short",500,100));
    CHECK(!state.heartbeat(chrome,true,profileA,0,100));
    CHECK(state.heartbeat(chrome,true,profileA,500,100));
    CHECK(state.heartbeat(chrome,false,profileB,501,100));
    for(std::uint64_t now=1000;now<30100;now+=1000) {
        CHECK(state.heartbeat(chrome,true,profileA,500,now));
        CHECK(state.heartbeat(chrome,false,profileB,501,now));
    }
    CHECK(state.violations(30099).empty());CHECK(state.violations(30100).size()==1);
    CHECK(state.violations(30100)[0]["reason"]=="Allow the companion in incognito or private windows.");
    CHECK(state.heartbeat(chrome,true,profileB,501,30101));CHECK(state.violations(30101).empty());
    CHECK(state.status(30101)["browsers"][0]["compliant"]==true);
    // Losing private permission after a healthy period starts one new deadline.
    CHECK(state.heartbeat(chrome,false,profileA,500,31000));
    CHECK(state.heartbeat(chrome,false,profileA,500,60000));
    CHECK(state.heartbeat(chrome,true,profileB,501,60000));
    CHECK(state.violations(60999).empty());CHECK(state.violations(61000).size()==1);
    // Another browser process does not affect this browser's deadline.
    auto edge=browser(200,5000);edge.name="Edge";state.observe({chrome,edge},61000);
    CHECK(state.heartbeat(edge,true,profileA,600,61000));CHECK(state.violations(61000).size()==1);
}
void profileTests() {
    fg::BrowserGuardState state;auto chrome=browser();state.observe({chrome},10);state.setActive(true,10);
    CHECK(state.heartbeat(chrome,true,profileA,500,10));
    chrome.profileIssue="Profile 2: Companion is missing.";state.observe({chrome},1000);
    CHECK(state.status(1000)["browsers"][0]["profile_issue"]==chrome.profileIssue);
    for(std::uint64_t now=2000;now<=30000;now+=2000){state.observe({chrome},now);CHECK(state.heartbeat(chrome,true,profileA,500,now));}
    CHECK(state.violations(30999).empty());CHECK(state.violations(31000).size()==1);
    CHECK(state.violations(31000)[0]["reason"]==chrome.profileIssue);
    chrome.profileIssue="Profile 3: Companion is missing.";state.observe({chrome},31001);
    CHECK(state.violations(31001).size()==1); // changing the failing profile is not a new grace period
    chrome.profileIssue.clear();state.observe({chrome},31002);CHECK(state.violations(31002).empty());
    CHECK(state.status(31002)["browsers"][0]["profile_issue"]=="");
    auto unsupported=browser(201,6000);unsupported.supported=false;unsupported.name="Unsupported Browser";
    state.observe({chrome,unsupported},31003);CHECK(state.violations(31003).size()==1);
    CHECK(!state.heartbeat(unsupported,true,profileA,700,31003));
}
void preferencesTests() {
    const std::string id="pijfklmaobggppcbbflfmofaijdcnjgc";
    const Json blank=Json::object();Json good={{"extensions",{{"settings",{{id,{{"state",1},{"incognito",true},{"disable_reasons",Json::array()}}}}}}}};
    CHECK(fg::chromiumProfileIssue(blank,blank,id).find("missing")!=std::string::npos);
    CHECK(fg::chromiumProfileIssue(good,blank,id).empty());CHECK(fg::chromiumProfileIssue(blank,good,id).empty());
    auto disabled=good;disabled["extensions"]["settings"][id]["state"]=0;
    CHECK(fg::chromiumProfileIssue(good,disabled,id).find("disabled")!=std::string::npos);
    auto privateOff=good;privateOff["extensions"]["settings"][id]["incognito"]=false;
    CHECK(fg::chromiumProfileIssue(blank,privateOff,id).find("incognito")!=std::string::npos);
    auto reason=good;reason["extensions"]["settings"][id]["disable_reasons"]=Json::array({1});
    CHECK(fg::chromiumProfileIssue(blank,reason,id).find("disabled")!=std::string::npos);
    reason["extensions"]["settings"][id]["disable_reasons"]=0;CHECK(fg::chromiumProfileIssue(blank,reason,id).empty());
    reason["extensions"]["settings"][id].erase("state");CHECK(fg::chromiumProfileIssue(blank,reason,id).empty());
    reason["extensions"]["settings"][id].erase("disable_reasons");CHECK(fg::chromiumProfileIssue(blank,reason,id).empty());
    // Actual Edge Secure Preferences can omit both state and disable_reasons.
    // This may pass the disk check but cannot establish runtime compliance.
    fg::BrowserGuardState guard;auto edge=browser();edge.name="Edge";edge.profileIssue=fg::chromiumProfileIssue(blank,reason,id);
    guard.observe({edge},1000);guard.setActive(true,1000);CHECK(!guard.status(1000)["browsers"][0].value("compliant",true));
    CHECK(guard.violations(30999).empty());CHECK(guard.violations(31000).size()==1);
    CHECK(guard.heartbeat(edge,false,profileA,500,31000));CHECK(!guard.status(31000)["browsers"][0].value("compliant",true));
    CHECK(guard.violations(61000).size()==1);
    CHECK(guard.heartbeat(edge,true,profileA,500,61001));CHECK(guard.status(61001)["browsers"][0].value("compliant",false));CHECK(guard.violations(61001).empty());
    CHECK(guard.violations(91001).size()==1); // a live heartbeat remains mandatory
    for(const auto* field:{"state","disable_reasons"})for(const Json& malformed:{Json(),Json("enabled"),Json(true),Json::object()}) {
        auto invalid=reason;invalid["extensions"]["settings"][id][field]=malformed;CHECK(!fg::chromiumProfileIssue(blank,invalid,id).empty());
    }
    auto noPrivate=reason;noPrivate["extensions"]["settings"][id].erase("incognito");CHECK(!fg::chromiumProfileIssue(blank,noPrivate,id).empty());
    noPrivate["extensions"]["settings"][id]["incognito"]=false;CHECK(!fg::chromiumProfileIssue(blank,noPrivate,id).empty());
    auto withheld=good;withheld["extensions"]["settings"][id]["withholding_permissions"]=true;CHECK(!fg::chromiumProfileIssue(blank,withheld,id).empty());
    withheld["extensions"]["settings"][id]["withholding_permissions"]="false";CHECK(!fg::chromiumProfileIssue(blank,withheld,id).empty());
    withheld["extensions"]["settings"][id]["withholding_permissions"]=false;CHECK(fg::chromiumProfileIssue(blank,withheld,id).empty());
    CHECK(!fg::chromiumProfileIssue(Json::array(),Json::array(),id).empty());
    // A copied companion keeps this ID through the manifest key. Production pins
    // the loaded folder to the protected installation; case and slashes may differ.
    const std::string installed="c:\\program files\\focusguard\\browser-extension";
    auto pinned=good;pinned["extensions"]["settings"][id]["path"]="C:\\Program Files\\FocusGuard\\browser-extension\\";
    CHECK(fg::chromiumProfileIssue(blank,pinned,id,installed).empty());
    pinned["extensions"]["settings"][id]["path"]="C:/Program Files/FocusGuard/browser-extension";
    CHECK(fg::chromiumProfileIssue(blank,pinned,id,installed).empty());
    pinned["extensions"]["settings"][id]["path"]="C:\\Users\\Test\\Desktop\\browser-extension";
    CHECK(fg::chromiumProfileIssue(blank,pinned,id,installed).find("installed")!=std::string::npos);
    CHECK(fg::chromiumProfileIssue(blank,pinned,id).empty()); // test builds do not pin
    pinned["extensions"]["settings"][id]["path"]="C:\\Program Files\\FocusGuard\\browser-extension-copy";
    CHECK(!fg::chromiumProfileIssue(blank,pinned,id,installed).empty());
    pinned["extensions"]["settings"][id].erase("path");CHECK(!fg::chromiumProfileIssue(blank,pinned,id,installed).empty());
    pinned["extensions"]["settings"][id]["path"]=Json::array();CHECK(!fg::chromiumProfileIssue(blank,pinned,id,installed).empty());
    // Chrome Web Store copy: accepted only when Chrome records a store install.
    const std::string store="abcdefghijklmnopabcdefghijklmnop";
    Json storeOnly={{"extensions",{{"settings",{{store,{{"state",1},{"incognito",true},{"from_webstore",true},{"path","abcdefghijklmnopabcdefghijklmnop\\1.1.20_0"}}}}}}}};
    CHECK(fg::chromiumCompanionIssue(blank,storeOnly,id,installed,store).empty());
    CHECK(!fg::chromiumCompanionIssue(blank,storeOnly,id,installed,"").empty()); // no store ID configured
    auto sideloaded=storeOnly;sideloaded["extensions"]["settings"][store]["from_webstore"]=false;
    CHECK(fg::chromiumCompanionIssue(blank,sideloaded,id,installed,store).find("outside the store")!=std::string::npos);
    sideloaded["extensions"]["settings"][store].erase("from_webstore");CHECK(!fg::chromiumCompanionIssue(blank,sideloaded,id,installed,store).empty());
    auto storePrivateOff=storeOnly;storePrivateOff["extensions"]["settings"][store]["incognito"]=false;
    CHECK(fg::chromiumCompanionIssue(blank,storePrivateOff,id,installed,store).find("incognito")!=std::string::npos);
    auto both=storeOnly;both["extensions"]["settings"][id]=good["extensions"]["settings"][id];both["extensions"]["settings"][id]["path"]="C:\\Program Files\\FocusGuard\\browser-extension";
    CHECK(fg::chromiumCompanionIssue(blank,both,id,installed,store).empty());
    CHECK(fg::chromiumCompanionIssue(blank,blank,id,installed,store).find("missing")!=std::string::npos);
}
void loadedProfileTests() {
    const std::wstring directory=L"C:\\Users\\Test\\AppData\\Local\\Google\\Chrome Beta\\User Data";
    const std::vector<std::string> saved={"Default","Profile 1","Profile 2","Profile 3","Profile 4","Profile 5","Profile 6","Profile 7","Profile 10","Guest Profile"};
    std::vector<std::wstring> open={directory+L"\\Default\\History",directory+L"\\Default\\Network\\Cookies",directory+L"\\Local State",directory+L"\\ShaderCache\\index"};
    auto selected=fg::chromiumLoadedProfiles(directory,open,saved);
    CHECK(selected==std::vector<std::string>{"Default"}); // eight unused saved profiles do not fail compliance
    fg::BrowserGuardState state;auto chrome=browser();chrome.name="Chrome Beta";
    state.observe({chrome},100);state.setActive(true,100);
    for(std::uint64_t now=100;now<=60100;now+=2000)CHECK(state.heartbeat(chrome,true,profileA,500,now));
    CHECK(state.violations(60100).empty());
    // A second loaded profile is detected even when the first has a healthy
    // native host. Its missing companion still enforces the full deadline.
    open.push_back(directory+L"\\Profile 1\\Local Storage\\leveldb\\LOCK");
    selected=fg::chromiumLoadedProfiles(directory,open,saved);CHECK(selected==std::vector<std::string>({"Default","Profile 1"}));
    chrome.profileIssue="Profile 1: "+fg::chromiumProfileIssue(Json::object(),Json::object(),"test-extension");
    state.observe({chrome},61000);
    for(std::uint64_t now=62000;now<=92000;now+=2000)CHECK(state.heartbeat(chrome,true,profileA,500,now));
    CHECK(state.violations(90999).empty());CHECK(state.violations(91000).size()==1);
    // Unloading the profile removes its disk evidence and failure without
    // changing the deadline for other still-loaded noncompliant profiles.
    open.pop_back();selected=fg::chromiumLoadedProfiles(directory,open,saved);CHECK(selected==std::vector<std::string>{"Default"});
    chrome.profileIssue.clear();state.observe({chrome},92001);CHECK(state.violations(92001).empty());
    CHECK(fg::chromiumLoadedProfiles(directory,{},saved).empty());
    CHECK(fg::chromiumLoadedProfiles(directory,{directory+L" old\\Profile 1\\History",directory+L"\\Profile 1-old\\History"},saved).empty());
    CHECK(fg::chromiumLoadedProfiles(directory,{L"\\\\?\\C:\\USERS\\TEST\\APPDATA\\LOCAL\\GOOGLE\\CHROME BETA\\USER DATA\\PROFILE 2\\Network\\Cookies"},saved)==std::vector<std::string>{"Profile 2"});
    CHECK(fg::chromiumLoadedProfiles(directory,{directory+L"\\Guest Profile\\Network\\Cookies"},saved)==std::vector<std::string>{"Guest Profile"});
    CHECK(fg::chromiumLoadedProfiles(directory,{directory+L"\\..\\History"},{".."}).empty());
    // Split regular/private contexts share a profile identity. Closing one
    // native host leaves the other heartbeat healthy beyond the grace period.
    CHECK(state.heartbeat(chrome,true,profileA,501,93000));
    for(std::uint64_t now=94000;now<=126000;now+=2000)CHECK(state.heartbeat(chrome,true,profileA,500,now));
    CHECK(state.status(126000)["browsers"][0]["instances"]==1);CHECK(state.violations(126000).empty());
}
void browserIdentificationTests() {
    // Exact metadata read from the affected LibreWolf 148.0-1 installation.
    fg::BrowserExecutable libreWolf{"C:\\Program Files\\LibreWolf\\librewolf.exe","LibreWolf","LibreWolf","Mozilla Corporation","librewolf.exe","",true,true};
    auto result=fg::classifyBrowserExecutable(libreWolf);CHECK(result.browser);CHECK(result.supported);CHECK(result.family=="firefox");CHECK(result.name=="LibreWolf");
    // The narrow unsigned exception does not accept a bad signature, a portable
    // copy, an unrelated publisher or name-only masquerading as LibreWolf.
    auto changed=libreWolf;changed.signatureAbsent=false;CHECK(!fg::classifyBrowserExecutable(changed).supported);
    changed=libreWolf;changed.registeredLibreWolf=false;CHECK(!fg::classifyBrowserExecutable(changed).supported);
    changed=libreWolf;changed.publisher="Unrelated Publisher";CHECK(!fg::classifyBrowserExecutable(changed).supported);
    changed=libreWolf;changed.originalFilename="browser.exe";CHECK(!fg::classifyBrowserExecutable(changed).supported);
    changed=libreWolf;changed.company="Other Browser Vendor";CHECK(!fg::classifyBrowserExecutable(changed).supported);
    changed=libreWolf;changed.product="Other Browser";CHECK(!fg::classifyBrowserExecutable(changed).supported);
    changed=libreWolf;changed.publisher="OSSign (Scheibling Consulting AB)";changed.signatureAbsent=false;changed.registeredLibreWolf=false;CHECK(fg::classifyBrowserExecutable(changed).supported);
    // Regression: these real helper metadata strings appeared in false closure
    // events. Product/description text does not make a helper a web browser.
    fg::BrowserExecutable coldTurkey{"C:\\Program Files\\Cold Turkey\\CTMsgHostFirefox.exe","Blocker","CTMsgHostFirefox","Cold Turkey Software Inc.","CTMsgHostFirefox.exe",""};
    CHECK(!fg::classifyBrowserExecutable(coldTurkey).browser);
    fg::BrowserExecutable edgeHelper{"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\153.0.4234.32\\identity_helper.exe","Microsoft Edge","PWA Identity Proxy Host","Microsoft Corporation","identity_helper.exe","Microsoft Corporation"};
    CHECK(!fg::classifyBrowserExecutable(edgeHelper).browser);
    auto firefoxHelper=edgeHelper;firefoxHelper.path="C:\\Program Files\\LibreWolf\\nmhproxy.exe";firefoxHelper.product="LibreWolf";firefoxHelper.description="Native Messaging Proxy";firefoxHelper.originalFilename="nmhproxy.exe";
    CHECK(!fg::classifyBrowserExecutable(firefoxHelper).browser);
    fg::BrowserExecutable chrome{"C:\\Program Files\\Google\\Chrome Beta\\Application\\chrome.exe","Google Chrome","Google Chrome","Google LLC","chrome.exe","Google LLC"};
    CHECK(fg::classifyBrowserExecutable(chrome).supported);CHECK(fg::classifyBrowserExecutable(chrome).name=="Chrome Beta");
    chrome.path="C:\\Program Files\\Google\\Chrome Dev\\Application\\chrome.exe";CHECK(fg::classifyBrowserExecutable(chrome).name=="Chrome Dev");
    auto edge=edgeHelper;edge.path="C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";edge.description="Microsoft Edge";edge.originalFilename="msedge.exe";CHECK(fg::classifyBrowserExecutable(edge).supported);
    fg::BrowserExecutable firefox{"C:\\Program Files\\Mozilla Firefox Beta\\firefox.exe","Firefox","Firefox","Mozilla Corporation","firefox.exe","Mozilla Corporation"};
    CHECK(fg::classifyBrowserExecutable(firefox).supported);CHECK(fg::classifyBrowserExecutable(firefox).name=="Firefox Beta");
    firefox.path="C:\\Tor Browser\\Browser\\firefox.exe";CHECK(!fg::classifyBrowserExecutable(firefox).supported);
    firefox.path="C:\\Renamed\\other.exe";CHECK(fg::classifyBrowserExecutable(firefox).browser);CHECK(!fg::classifyBrowserExecutable(firefox).supported);
    fg::BrowserExecutable brave{"C:\\Browser\\brave.exe","Brave","Brave Web Browser","Brave Software","brave.exe","Brave Software"};
    CHECK(fg::classifyBrowserExecutable(brave).browser);CHECK(!fg::classifyBrowserExecutable(brave).supported);
    // Supported unsigned LibreWolf receives the required 30-second setup grace.
    fg::BrowserGuardState state;auto identity=browser();identity.name=result.name;identity.family=result.family;identity.supported=result.supported;
    state.observe({identity},1000);state.setActive(true,1000);CHECK(state.violations(1000).empty());CHECK(state.violations(30999).empty());CHECK(state.violations(31000).size()==1);
    CHECK(state.heartbeat(identity,true,profileA,500,31000));CHECK(state.violations(31000).empty());
    CHECK(state.heartbeat(identity,false,profileA,500,32000));CHECK(state.violations(62000).size()==1);
}
}
int main(int argc,char** argv) {
    try {
        // Explicit read-only diagnostic: the guard remains inactive throughout.
        // No configure/heartbeat call can activate enforcement in this path.
        if(argc==2&&std::string(argv[1])=="--inspect-running") {
            fg::BrowserGuard guard;guard.tick([](const Json&){});std::cout<<guard.status().dump(2)<<'\n';return 0;
        }
        activationTests();deadlineTests();instanceTests();profileTests();preferencesTests();loadedProfileTests();browserIdentificationTests();std::cout<<checks<<" browser guard checks passed. No host processes were enumerated or terminated.\n";return 0;
    }
    catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
