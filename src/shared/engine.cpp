#include "engine.h"
#include "policy.h"
#include "crypto.h"
#include "settings.h"
#include <windows.h>
#include <sqlite3.h>
#include <algorithm>
#include <chrono>
#include <cctype>
#include <ctime>
#include <map>
#include <limits>
#include <set>
#include <stdexcept>
#include <string_view>

namespace fg {
namespace {
std::int64_t nowSeconds() { return static_cast<std::int64_t>(std::time(nullptr)); }
Json success() { return {{"ok",true}}; }
void require(bool condition,const std::string& message) { if(!condition) throw std::runtime_error(message); }
std::int64_t integerField(const Json& data,const char* key,std::int64_t fallback) {
    if(!data.contains(key)) return fallback;
    const auto& value=data.at(key);
    require(value.is_number_integer(),std::string(key)+" must be a whole number.");
    if(value.is_number_unsigned()) require(value.get<std::uint64_t>()<=static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()),std::string(key)+" is too large.");
    return value.get<std::int64_t>();
}
std::vector<int> scheduleProfileIds(const Json& schedule) {
    Json ids=schedule.contains("profile_ids")?schedule.at("profile_ids"):Json::array({schedule.value("profile_id",Json())});
    require(ids.is_array() && !ids.empty() && ids.size()<=256,"Select between 1 and 256 profiles for this schedule.");
    std::vector<int> result; std::set<int> seen;
    for(const auto& item:ids) {
        auto id=integerField(Json{{"profile",item}},"profile",0);
        require(id>0 && id<=std::numeric_limits<int>::max(),"A selected profile ID is invalid.");
        require(seen.insert(static_cast<int>(id)).second,"Each profile may be selected only once.");
        result.push_back(static_cast<int>(id));
    }
    return result;
}
bool targetsProfile(const Json& schedule,int id) {
    if(schedule.contains("profile_ids")) {
        const auto& ids=schedule.at("profile_ids"); return std::find(ids.begin(),ids.end(),id)!=ids.end();
    }
    return schedule.value("profile_id",0)==id;
}
void removeScheduleRuntime(Json& schedule) {
    for(auto* field:{"id","active","blocking","hard_active","remaining","hard_remaining","in_break","break_remaining","grace_remaining","next_activation","created_at","updated_at"}) schedule.erase(field);
}
std::string textField(const Json& j,const char* key,std::string fallback,size_t maximum,bool empty=true) {
    auto value=j.value(key,fallback);
    require(value.size()<=maximum && value.find('\0')==std::string::npos && (empty || value.find_first_not_of(" \t\r\n")!=std::string::npos),std::string("Invalid ")+key+". Check its length and value.");
    return value;
}
std::string ruleTable(const std::string& target) {
    if(target=="website") return "website_rules";
    if(target=="app") return "app_rules";
    throw std::runtime_error("Choose website or application rules.");
}
void booleans(Json& row,std::initializer_list<const char*> names) { for(const auto* key:names) if(row.contains(key)) row[key]=row[key].get<int>()!=0; }
Json defaultSettings() {
    return {
        {"general.language","en-US"},{"general.check_for_updates","false"},{"general.start_with_windows","true"},{"general.start_minimized","true"},{"general.minimize_to_tray","true"},
        {"ui.theme","system"},{"ui.accent_color","#0284C7"},{"ui.font_size_scale","1.0"},{"ui.sidebar_width","200"},{"ui.show_status_bar","true"},{"ui.show_toolbar","true"},{"ui.compact_mode","false"},{"ui.tray_icon_style","color"},{"ui.window_opacity","1.0"},
        {"web.blocking_enabled","true"},{"web.block_page_theme","system"},{"web.block_page_show_timer","true"},{"web.block_page_show_quote","true"},{"web.block_page_custom_message",""},{"web.block_page_show_profile","true"},{"web.dns_block_enabled","true"},{"web.dns_refresh_interval","60"},{"web.log_blocked_requests","true"},{"web.override_duration","900"},{"web.block_incognito_extra","false"},
        {"app.blocking_enabled","true"},{"app.detection_method","wmi_primary"},{"app.polling_interval_ms","500"},{"app.show_block_screen","true"},{"app.block_screen_fullscreen","true"},{"app.block_screen_opacity","0.95"},{"app.block_screen_color","#0C1A2B"},{"app.block_screen_show_timer","true"},{"app.block_screen_show_quote","true"},{"app.block_screen_custom_text",""},{"app.default_cooldown_seconds","30"},{"app.kill_child_processes","true"},{"app.override_duration","900"},{"app.log_kills","true"},
        {"protection.tamper_check_interval","30"},{"protection.watchdog_interval","3"},{"protection.integrity_check_on_start","true"},{"protection.block_clock_change","false"},{"protection.block_task_manager","false"},{"protection.block_registry_editor","false"},{"protection.block_cmd","false"},{"protection.block_powershell","false"},{"protection.log_tamper_attempts","true"},{"protection.alert_on_tamper","true"},
        {"notif.enabled","true"},{"notif.schedule_start","true"},{"notif.schedule_end","true"},{"notif.schedule_warning_minutes","5"},{"notif.hard_mode_on","true"},{"notif.hard_mode_off","true"},{"notif.app_blocked","false"},{"notif.break_reminder","true"},{"notif.break_end_warning","true"},{"notif.use_windows_toast","true"},{"notif.sound_enabled","true"},{"notif.sound_type","default"},
        {"backup.auto_enabled","false"},{"backup.auto_interval","daily"},{"backup.keep_count","5"},{"backup.include_logs","true"},{"backup.include_stats","true"},
        {"advanced.log_level","info"},{"advanced.log_max_size_mb","10"},{"advanced.log_keep_days","30"},{"advanced.allow_multiple_instances","false"},{"advanced.ipc_timeout_ms","5000"}
    };
}
void validateSetting(const std::string& key,const std::string& value) {
    const auto defaults=defaultSettings();
    require(defaults.contains(key),"This setting is managed by FocusGuard and cannot be changed here.");
    require(value.size()<=4096 && value.find('\0')==std::string::npos,"Setting value is too long or contains invalid characters.");
    const auto def=defaults[key].get<std::string>();
    if(def=="true" || def=="false") require(value=="true" || value=="false","Boolean settings must be true or false.");
    const std::map<std::string,std::set<std::string>> choices{
        {"ui.theme",{"system","light","dark"}},{"web.block_page_theme",{"system","light","dark"}},
        {"ui.tray_icon_style",{"color","monochrome","white","black"}},{"app.detection_method",{"wmi_primary","polling_primary","both"}},
        {"notif.sound_type",{"default","subtle","none"}},{"backup.auto_interval",{"daily","weekly"}},{"advanced.log_level",{"debug","info","warning","error"}},
        {"general.language",{"en-US"}}
    };
    if(auto it=choices.find(key);it!=choices.end()) require(it->second.contains(value),"Unsupported value for "+key+".");
    const std::map<std::string,std::pair<double,double>> ranges{
        {"ui.font_size_scale",{.8,1.4}},{"ui.sidebar_width",{160,400}},{"ui.window_opacity",{.7,1}},
        {"web.dns_refresh_interval",{10,3600}},{"web.override_duration",{1,86400}},
        {"app.polling_interval_ms",{100,5000}},{"app.block_screen_opacity",{.5,1}},{"app.default_cooldown_seconds",{1,600}},{"app.override_duration",{1,86400}},
        {"protection.tamper_check_interval",{5,300}},{"protection.watchdog_interval",{1,60}},{"notif.schedule_warning_minutes",{0,60}},
        {"backup.keep_count",{1,50}},{"advanced.log_max_size_mb",{1,100}},{"advanced.log_keep_days",{1,3650}},{"advanced.ipc_timeout_ms",{1000,30000}}
    };
    if(auto it=ranges.find(key);it!=ranges.end()) {
        require(!value.empty() && value.find_first_not_of("0123456789.")==std::string::npos,"Use a number for "+key+".");
        size_t used=0; double n=std::stod(value,&used);
        require(used==value.size() && n>=it->second.first && n<=it->second.second,"Value is outside the supported range for "+key+".");
        if(key!="ui.font_size_scale" && key!="ui.window_opacity" && key!="app.block_screen_opacity") require(value.find('.')==std::string::npos,"Use a whole number for "+key+".");
    }
    if(key=="ui.accent_color" || key=="app.block_screen_color") require((key=="ui.accent_color" && value=="system") || (value.size()==7 && value[0]=='#' && value.substr(1).find_first_not_of("0123456789abcdefABCDEF")==std::string::npos),"Enter a color in #RRGGBB format.");
}
}

struct Engine::Impl {
    sqlite3* db=nullptr;
    Json profiles=Json::array(),schedules=Json::array(),settings=Json::object(),overrides=Json::array();
    Json recentAppBlocks=Json::array();
    std::uint64_t nextAppBlockId=1;
    std::map<int,ScheduleState> states;
    bool hard=false,locked=false,anySchedule=false,scheduledHard=false,hardIndefinite=false;
    std::int64_t manualHardUntil=0,hardUntil=0,lastTick=0,lastHousekeeping=0;
    TimerClock timerClock;
    std::int64_t evaluationTime=0,lastWallTime=0;
    std::uint64_t lastUptime=0,lastClockCheckpoint=0;
    bool clockProtected=false,clockCheckpointPresent=false;
    // Schedules follow the recorded Windows time zone. A zone change is adopted
    // only when settings are editable; during protection it would otherwise move
    // the active window (users may change the zone without administrator rights).
    std::string scheduleZone,runtimeZone,recordedRulesZone;
    std::unique_ptr<TimeZoneRules> recordedRules;
    bool zoneChangeLogged=false;
    explicit Impl(const std::filesystem::path& path) {
        if(!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path());
        auto u8=path.u8string();
        if(sqlite3_open_v2(reinterpret_cast<const char*>(u8.c_str()),&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE|SQLITE_OPEN_FULLMUTEX,nullptr)!=SQLITE_OK) {
            std::string error=db?sqlite3_errmsg(db):"unavailable"; if(db) sqlite3_close(db); db=nullptr;
            throw std::runtime_error("Cannot open FocusGuard database: "+error);
        }
        try {
            sqlite3_busy_timeout(db,5000);
            run("PRAGMA foreign_keys=ON"); run("PRAGMA journal_mode=WAL"); run("PRAGMA synchronous=FULL"); run("PRAGMA trusted_schema=OFF");
            require(query("PRAGMA user_version")[0]["user_version"].get<int>()<=2,"Database was created by a newer version of FocusGuard.");
            const char* schema=R"SQL(
                CREATE TABLE IF NOT EXISTS profiles(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,description TEXT NOT NULL DEFAULT '',color TEXT NOT NULL DEFAULT '#0284C7',priority INTEGER NOT NULL DEFAULT 0,is_active INTEGER NOT NULL DEFAULT 0,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS website_rules(id INTEGER PRIMARY KEY AUTOINCREMENT,profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,list TEXT NOT NULL CHECK(list IN ('blocklist','allowlist')),match TEXT NOT NULL,value TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,note TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
                CREATE INDEX IF NOT EXISTS idx_web_profile ON website_rules(profile_id,list,enabled);
                CREATE TABLE IF NOT EXISTS app_rules(id INTEGER PRIMARY KEY AUTOINCREMENT,profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,list TEXT NOT NULL CHECK(list IN ('blocklist','allowlist')),match TEXT NOT NULL,value TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,note TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
                CREATE INDEX IF NOT EXISTS idx_app_profile ON app_rules(profile_id,list,enabled);
                CREATE TABLE IF NOT EXISTS schedules(id INTEGER PRIMARY KEY AUTOINCREMENT,profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,name TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,recurrence TEXT NOT NULL,days INTEGER NOT NULL DEFAULT 127,start_date TEXT NOT NULL DEFAULT '',end_date TEXT NOT NULL DEFAULT '',hard_mode INTEGER NOT NULL DEFAULT 0,pre_minutes INTEGER NOT NULL DEFAULT 0,post_minutes INTEGER NOT NULL DEFAULT 0,breaks INTEGER NOT NULL DEFAULT 0,work_minutes INTEGER NOT NULL DEFAULT 25,break_minutes INTEGER NOT NULL DEFAULT 5,grace_seconds INTEGER NOT NULL DEFAULT 0,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS schedule_time_windows(id INTEGER PRIMARY KEY AUTOINCREMENT,schedule_id INTEGER NOT NULL REFERENCES schedules(id) ON DELETE CASCADE,start TEXT NOT NULL,end TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS schedule_profiles(schedule_id INTEGER NOT NULL REFERENCES schedules(id) ON DELETE CASCADE,profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,position INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(schedule_id,profile_id));
                CREATE INDEX IF NOT EXISTS idx_schedule_profiles_profile ON schedule_profiles(profile_id,schedule_id);
                CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL,updated_at INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS security(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS hard_mode_triggers(id INTEGER PRIMARY KEY AUTOINCREMENT,trigger_type TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 0,expires_at INTEGER NOT NULL DEFAULT 0,created_at INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS block_events(id INTEGER PRIMARY KEY AUTOINCREMENT,profile_id INTEGER REFERENCES profiles(id) ON DELETE SET NULL,event_type TEXT NOT NULL CHECK(event_type IN ('website','app')),target TEXT NOT NULL,blocked_at INTEGER NOT NULL,unblocked_at INTEGER,override_used INTEGER NOT NULL DEFAULT 0);
                CREATE INDEX IF NOT EXISTS idx_block_time ON block_events(blocked_at);
                CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp INTEGER NOT NULL,event_type TEXT NOT NULL,details TEXT NOT NULL,severity TEXT NOT NULL DEFAULT 'info');
                CREATE INDEX IF NOT EXISTS idx_log_time ON audit_log(timestamp);
                CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL UNIQUE,description TEXT NOT NULL DEFAULT '',is_builtin INTEGER NOT NULL DEFAULT 1);
                CREATE TABLE IF NOT EXISTS category_domains(id INTEGER PRIMARY KEY AUTOINCREMENT,category_id INTEGER NOT NULL REFERENCES categories(id) ON DELETE CASCADE,domain TEXT NOT NULL,UNIQUE(category_id,domain));
                CREATE TABLE IF NOT EXISTS overrides(id INTEGER PRIMARY KEY AUTOINCREMENT,profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,target_type TEXT NOT NULL CHECK(target_type IN ('website','app','profile')),target TEXT NOT NULL,granted_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,duration_seconds INTEGER NOT NULL);
            )SQL";
            char* error=nullptr; if(sqlite3_exec(db,schema,nullptr,nullptr,&error)!=SQLITE_OK) { std::string message=error?error:"schema failed"; sqlite3_free(error); throw std::runtime_error(message); }
            run("BEGIN IMMEDIATE");
            try {
                // Version 1 stored exactly one profile on each schedule. Retain that primary
                // column for compatibility and migrate existing associations atomically.
                run("INSERT OR IGNORE INTO schedule_profiles(schedule_id,profile_id,position) SELECT id,profile_id,0 FROM schedules");
                run("PRAGMA user_version=2");
                run("INSERT OR IGNORE INTO profiles(id,name,created_at,updated_at) VALUES(1,'Default',?,?)",{nowSeconds(),nowSeconds()});
                // items() is a non-owning proxy. A temporary Json would be destroyed before
                // the C++20 range-for body runs, leaving dangling iterators (MSVC Release crash).
                const Json defaults=defaultSettings();
                for(const auto& [key,value]:defaults.items()) run("INSERT OR IGNORE INTO settings(key,value,updated_at) VALUES(?,?,?)",{key,value,nowSeconds()});
                // Adopt the new built-in palette once. Preserve custom colors and any
                // subsequent explicit choice to follow the Windows accent.
                if(secret("sky_theme_defaults_v1")!="1") {
                    run("UPDATE settings SET value='#0284C7',updated_at=? WHERE key='ui.accent_color' AND value='system'",{nowSeconds()});
                    run("UPDATE settings SET value='#0C1A2B',updated_at=? WHERE key='app.block_screen_color' AND value='#1a1a2e'",{nowSeconds()});
                    setSecret("sky_theme_defaults_v1","1");
                }
                for(const auto& [name,domains]:builtinCategories()) {
                    run("INSERT OR IGNORE INTO categories(name,description) VALUES(?,?)",{name,"Bundled starter list; includes subdomains."});
                    int id=query("SELECT id FROM categories WHERE name=?",{name})[0]["id"];
                    for(const auto& domain:domains) run("INSERT OR IGNORE INTO category_domains(category_id,domain) VALUES(?,?)",{id,domain});
                }
#ifdef FG_TEST_BUILD
                if(secret("password_hash").empty()) setSecret("password_hash",crypto::hashPassword("test"));
#endif
                run("COMMIT");
            } catch(...) { run("ROLLBACK"); throw; }
            refresh();
            // The C runtime reads the zone once per process. Pin it to what Windows
            // reports now so a null zone always means the current system zone.
            _tzset(); runtimeZone=currentWindowsTimeZone(); scheduleZone=secret("schedule_time_zone");
            if(settings.value("protection.block_clock_change","false")=="true" && !secret("timer_clock_checkpoint").empty()) {
                const auto checkpoint=Json::parse(secret("timer_clock_checkpoint"));
                timerClock.restore(integerField(checkpoint,"epoch",0),checkpoint.at("uptime").get<std::uint64_t>());
                clockCheckpointPresent=true;
            }
            tick();
        } catch(...) { sqlite3_close(db); db=nullptr; throw; }
    }
    ~Impl() { if(db) sqlite3_close(db); }
    Json query(const std::string& sql,const std::vector<Json>& values={}) {
        sqlite3_stmt* raw=nullptr;
        if(sqlite3_prepare_v2(db,sql.c_str(),-1,&raw,nullptr)!=SQLITE_OK) throw std::runtime_error(std::string("Database query failed: ")+sqlite3_errmsg(db));
        std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)> stmt(raw,sqlite3_finalize);
        for(size_t i=0;i<values.size();++i) {
            int index=static_cast<int>(i+1),result=SQLITE_OK; const auto& v=values[i];
            if(v.is_null()) result=sqlite3_bind_null(raw,index);
            else if(v.is_boolean()) result=sqlite3_bind_int(raw,index,v.get<bool>()?1:0);
            else if(v.is_number_integer()) result=sqlite3_bind_int64(raw,index,v.get<sqlite3_int64>());
            else if(v.is_string()) { const auto& s=v.get_ref<const std::string&>(); result=sqlite3_bind_text(raw,index,s.c_str(),static_cast<int>(s.size()),SQLITE_TRANSIENT); }
            else throw std::runtime_error("Unsupported database parameter type.");
            if(result!=SQLITE_OK) throw std::runtime_error("Cannot bind database value.");
        }
        Json rows=Json::array(); int result=SQLITE_OK;
        while((result=sqlite3_step(raw))==SQLITE_ROW) {
            Json row=Json::object();
            for(int i=0;i<sqlite3_column_count(raw);++i) {
                const char* key=sqlite3_column_name(raw,i);
                if(sqlite3_column_type(raw,i)==SQLITE_NULL) row[key]=nullptr;
                else if(sqlite3_column_type(raw,i)==SQLITE_INTEGER) row[key]=sqlite3_column_int64(raw,i);
                else row[key]=std::string(reinterpret_cast<const char*>(sqlite3_column_text(raw,i)),static_cast<size_t>(sqlite3_column_bytes(raw,i)));
            }
            rows.push_back(std::move(row));
        }
        if(result!=SQLITE_DONE) throw std::runtime_error(std::string("Database update failed: ")+sqlite3_errmsg(db));
        return rows;
    }
    void run(const std::string& sql,const std::vector<Json>& values={}) { query(sql,values); }
    std::string secret(const std::string& key,const std::string& fallback="") {
        auto rows=query("SELECT value FROM security WHERE key=?",{key}); return rows.empty()?fallback:rows[0]["value"].get<std::string>();
    }
    void setSecret(const std::string& key,const std::string& value) { run("INSERT INTO security(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",{key,value}); }
    void log(const std::string& event,const std::string& details,const std::string& severity="info") {
        run("INSERT INTO audit_log(timestamp,event_type,details,severity) VALUES(?,?,?,?)",{nowSeconds(),event.substr(0,64),truncateUtf8(details,4096),severity});
    }
    void refresh() {
        settings=Json::object(); for(const auto& row:query("SELECT key,value FROM settings")) settings[row["key"].get<std::string>()]=row["value"];
        profiles=query("SELECT * FROM profiles ORDER BY priority DESC,id");
        for(auto& p:profiles) {
            booleans(p,{"is_active"});
            p["website_rules"]=query("SELECT * FROM website_rules WHERE profile_id=? ORDER BY id",{p["id"]});
            p["app_rules"]=query("SELECT * FROM app_rules WHERE profile_id=? ORDER BY id",{p["id"]});
            for(auto* table:{"website_rules","app_rules"}) for(auto& r:p[table]) booleans(r,{"enabled"});
        }
        schedules=query("SELECT * FROM schedules ORDER BY id");
        for(auto& s:schedules) {
            booleans(s,{"enabled","hard_mode","breaks"});
            s["windows"]=query("SELECT start,end FROM schedule_time_windows WHERE schedule_id=? ORDER BY id",{s["id"]});
            s["profile_ids"]=Json::array();
            for(const auto& row:query("SELECT profile_id FROM schedule_profiles WHERE schedule_id=? ORDER BY position,profile_id",{s["id"]})) s["profile_ids"].push_back(row["profile_id"]);
        }
        locked=secret("locked","false")=="true";
        lastTick=0;
    }
    bool overridden(int id,const std::string& type,const std::string& target="") const {
        for(const auto& o:overrides) if(o["profile_id"]==id && (o["target_type"]=="profile" || (o["target_type"]==type && o["target"]==target))) return true;
        return false;
    }
    void tick() {
        const auto wall=nowSeconds(); const auto uptime=GetTickCount64();
        clockProtected=settings.value("protection.block_clock_change","false")=="true";
        const auto now=timerClock.sample(wall,uptime,clockProtected); evaluationTime=now;
        if(lastWallTime && uptime>=lastUptime && std::abs((wall-lastWallTime)-static_cast<std::int64_t>((uptime-lastUptime)/1000))>120 && settings.value("protection.log_tamper_attempts","true")=="true")
            log("CLOCK_CHANGED",clockProtected?"System clock changed; protected timers and schedules continue using elapsed uptime.":"System clock changed by more than two minutes; schedules were re-evaluated.","warning");
        lastWallTime=wall; lastUptime=uptime;
        if(clockProtected && (!clockCheckpointPresent || uptime-lastClockCheckpoint>=60000 || lastTick==0)) {
            setSecret("timer_clock_checkpoint",Json{{"epoch",now},{"uptime",uptime}}.dump());
            lastClockCheckpoint=uptime; clockCheckpointPresent=true;
        } else if(!clockProtected && clockCheckpointPresent) {
            run("DELETE FROM security WHERE key='timer_clock_checkpoint'"); clockCheckpointPresent=false;
        }
        if(now==lastTick) return;
        lastTick=now;
        run("UPDATE hard_mode_triggers SET active=0 WHERE active=1 AND expires_at>0 AND expires_at<=?",{now});
        overrides=query("SELECT * FROM overrides WHERE expires_at>? ORDER BY id",{now});
        bool previousHard=hard;
        hard=false; scheduledHard=false; anySchedule=false; manualHardUntil=0; hardUntil=0; hardIndefinite=false;
        for(const auto& row:query("SELECT * FROM hard_mode_triggers WHERE active=1")) {
            hard=true;
            if(row["expires_at"].get<std::int64_t>()>0) manualHardUntil=std::max(manualHardUntil,row["expires_at"].get<std::int64_t>());
            else hardIndefinite=true;
        }
        hardUntil=manualHardUntil;
        const auto systemZone=currentWindowsTimeZone();
        if(systemZone!=runtimeZone) { _tzset(); runtimeZone=systemZone; }
        if(scheduleZone.empty() && !systemZone.empty()) { scheduleZone=systemZone; setSecret("schedule_time_zone",scheduleZone); }
        const TimeZoneRules* zone=nullptr;
        if(!systemZone.empty() && systemZone!=scheduleZone) {
            if(recordedRulesZone!=scheduleZone) { recordedRules=windowsTimeZone(scheduleZone); recordedRulesZone=scheduleZone; }
            zone=recordedRules.get();
        }
        for(auto& s:schedules) {
            auto state=evaluateSchedule(s,static_cast<std::time_t>(now),zone);
            int id=s["id"];
            auto previous=states.find(id);
            if(previous!=states.end() && previous->second.active!=state.active) log(state.active?"SCHEDULE_STARTED":"SCHEDULE_ENDED",s["name"]);
            if(previous!=states.end() && state.active && previous->second.blocking!=state.blocking) log(state.blocking?"BREAK_ENDED":"BREAK_STARTED",s["name"]);
            states[id]=state;
            s["active"]=state.active; s["blocking"]=state.blocking; s["hard_active"]=state.hard; s["remaining"]=state.remaining; s["next_activation"]=state.nextActivation;
            s["hard_remaining"]=state.hardRemaining; s["in_break"]=state.inBreak; s["break_remaining"]=state.breakRemaining; s["grace_remaining"]=state.graceRemaining;
            if(state.hard) hardUntil=std::max(hardUntil,now+state.hardRemaining);
            anySchedule=anySchedule||state.active; scheduledHard=scheduledHard||state.hard;
        }
        hard=hard||scheduledHard;
        // Entering any schedule revokes overrides granted before the window began.
        // The snapshot drives the WFP controller, so it must never expose stale exemptions.
        if((hard || locked || anySchedule) && !overrides.empty()) { run("DELETE FROM overrides"); overrides=Json::array(); }
        if(!systemZone.empty() && systemZone!=scheduleZone) {
            // Outside protection the schedules themselves are editable, so the new
            // zone grants nothing extra. The next evaluation uses it.
            if(!(hard || locked || anySchedule) || !recordedRules) {
                log("TIME_ZONE_CHANGED",recordedRules?"Schedules now follow the current Windows time zone.":"The recorded time zone is unavailable; schedules follow the current Windows time zone.");
                scheduleZone=systemZone; setSecret("schedule_time_zone",scheduleZone); zoneChangeLogged=false; lastTick=0;
            } else if(!zoneChangeLogged) {
                log("TIME_ZONE_CHANGE_DEFERRED","Windows time zone changed while protection was active. Schedules keep the previous time zone until protection ends.","warning");
                zoneChangeLogged=true;
            }
        }
        if(previousHard!=hard) log(hard?"HARD_MODE_ON":"HARD_MODE_OFF",hard?"Hard mode is active.":"All hard-mode triggers ended.");
        for(auto& p:profiles) {
            bool active=p["is_active"],scheduled=false,profileHard=false;
            std::int64_t remaining=0;
            for(const auto& s:schedules) if(targetsProfile(s,p["id"])) {
                const auto& state=states.at(s["id"]);
                active=active||state.blocking; scheduled=scheduled||state.active; profileHard=profileHard||state.hard;
                if(state.blocking) remaining=std::max(remaining,state.remaining);
            }
            if(p["is_active"].get<bool>()) remaining=0;
            if(!hard && !locked && overridden(p["id"],"profile")) active=false;
            p["effective_active"]=active; p["scheduled"]=scheduled; p["hard_mode"]=hard||profileHard; p["remaining"]=remaining;
        }
        if(now-lastHousekeeping>60 || now<lastHousekeeping) {
            lastHousekeeping=now;
            run("DELETE FROM overrides WHERE expires_at<=?",{now});
            int keep=std::stoi(settings.value("advanced.log_keep_days","30"));
            run("DELETE FROM audit_log WHERE timestamp<?",{now-static_cast<std::int64_t>(keep)*86400});
            run("DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT 20000)");
            // Statistics queries aggregate every recorded event. A row-count cap could
            // silently discard part of a busy day so event retention is not capped here.
        }
    }
    Json& profile(int id) { for(auto& p:profiles) if(p["id"]==id) return p; throw std::runtime_error("This profile no longer exists."); }
    bool frozen() const { return hard || locked || anySchedule; }
    void requireEditable() const { require(!frozen(),"Settings and existing rules cannot be changed while Hard Mode, Locked Mode, or a schedule is active."); }
    void password(const std::string& input) {
        auto now=nowSeconds(); auto until=std::stoll(secret("auth_retry_at","0"));
        require(now>=until,"Too many incorrect passwords. Wait one minute and try again.");
        if(!crypto::verifyPassword(input,secret("password_hash"))) {
            int failures=std::stoi(secret("auth_failures","0"))+1;
            setSecret("auth_failures",std::to_string(failures));
            if(failures>=5) { setSecret("auth_retry_at",std::to_string(now+60)); setSecret("auth_failures","0"); }
            log("PASSWORD_REJECTED","Password verification failed.","warning");
            throw std::runtime_error("The password is incorrect.");
        }
        setSecret("auth_failures","0"); setSecret("auth_retry_at","0");
    }
    void newPassword(const Json& a) {
        auto p=textField(a,"password","",1024,false);
#ifdef FG_TEST_BUILD
        require(p.size()>=1,"Enter a password.");
#else
        require(p.size()>=8,"Your password must contain at least 8 characters.");
#endif
        require(p==a.value("confirm",""),"The password confirmation does not match.");
        auto hint=textField(a,"hint","",256);
        setSecret("password_hash",crypto::hashPassword(p)); setSecret("password_hint",hint); setSecret("first_run_complete","true");
    }
    Json saveProfile(const Json& a,bool internal=false) {
        int id=a.value("id",0); require(id>=0,"Invalid profile ID.");
        if(!internal) { if(id) requireEditable(); else require(!locked,"Unlock settings before creating a profile."); }
        auto name=textField(a,"name","",64,false),description=textField(a,"description","",256),color=textField(a,"color","#0284C7",7);
        require(color.size()==7 && color[0]=='#' && color.substr(1).find_first_not_of("0123456789abcdefABCDEF")==std::string::npos,"Profile color must be #RRGGBB.");
        int priority=a.value("priority",0); require(priority>=-100000 && priority<=100000,"Profile priority is outside the supported range.");
        if(id) { profile(id); run("UPDATE profiles SET name=?,description=?,color=?,priority=?,updated_at=? WHERE id=?",{name,description,color,priority,nowSeconds(),id}); }
        else { require(query("SELECT COUNT(*) AS n FROM profiles")[0]["n"].get<int>()<256,"You can create up to 256 profiles."); run("INSERT INTO profiles(name,description,color,priority,created_at,updated_at) VALUES(?,?,?,?,?,?)",{name,description,color,priority,nowSeconds(),nowSeconds()}); id=static_cast<int>(sqlite3_last_insert_rowid(db)); }
        return {{"ok",true},{"id",id}};
    }
    Json saveRule(const Json& a,bool internal=false) {
        int id=a.value("id",0),pid=a.at("profile_id"); require(id>=0,"Invalid rule ID.");
        auto target=a.value("target","website"),table=ruleTable(target),list=a.value("list","blocklist");
        require(list=="blocklist" || list=="allowlist","Choose a blocklist or allowlist.");
        if(!internal) { profile(pid); if(id || list=="allowlist") requireEditable(); else require(!locked,"Unlock settings before adding rules."); }
        auto match=a.value("match",target=="website"?"exact":"exe_name"),value=textField(a,"value","",2048,false),note=textField(a,"note","",1024);
        validateRule(target,match,value);
        if(target=="website" && (match=="exact"||match=="domain")) value=normalizeHost(value);
        bool enabled=a.value("enabled",true);
        if(id) { require(!query("SELECT id FROM "+table+" WHERE id=?",{id}).empty(),"This rule no longer exists."); run("UPDATE "+table+" SET profile_id=?,list=?,match=?,value=?,enabled=?,note=? WHERE id=?",{pid,list,match,value,enabled,note,id}); }
        else {
            require(query("SELECT COUNT(*) AS n FROM "+table)[0]["n"].get<int>()<10000,"Rule limit reached (10000 per target type).");
            run("INSERT INTO "+table+"(profile_id,list,match,value,enabled,note,created_at) VALUES(?,?,?,?,?,?,?)",{pid,list,match,value,enabled,note,nowSeconds()}); id=static_cast<int>(sqlite3_last_insert_rowid(db));
        }
        return {{"ok",true},{"id",id}};
    }
    Json saveSchedule(const Json& a,bool internal=false) {
        validateSchedule(a);
        int id=a.value("id",0); require(id>=0,"Invalid schedule ID.");
        if(!internal) {if(id)requireEditable();else require(!locked||hard,"Unlock settings before adding a schedule.");}
        const auto targets=scheduleProfileIds(a); int pid=targets.front();
        for(int target:targets) require(!query("SELECT id FROM profiles WHERE id=?",{target}).empty(),"A selected profile no longer exists.");
        auto name=textField(a,"name","",64,false);
        std::vector<Json> values{pid,name,a.value("enabled",true),a.value("recurrence","weekly"),a.value("days",127),a.value("start_date",""),a.value("end_date",""),a.value("hard_mode",false),a.value("pre_minutes",0),a.value("post_minutes",0),a.value("breaks",false),a.value("work_minutes",25),a.value("break_minutes",5),a.value("grace_seconds",0),nowSeconds()};
        if(id) {
            require(!query("SELECT id FROM schedules WHERE id=?",{id}).empty(),"This schedule no longer exists."); values.push_back(id);
            run("UPDATE schedules SET profile_id=?,name=?,enabled=?,recurrence=?,days=?,start_date=?,end_date=?,hard_mode=?,pre_minutes=?,post_minutes=?,breaks=?,work_minutes=?,break_minutes=?,grace_seconds=?,updated_at=? WHERE id=?",values);
            run("DELETE FROM schedule_time_windows WHERE schedule_id=?",{id});
            run("DELETE FROM schedule_profiles WHERE schedule_id=?",{id});
        } else {
            require(query("SELECT COUNT(*) AS n FROM schedules")[0]["n"].get<int>()<512,"You can create up to 512 schedules."); values.push_back(nowSeconds());
            run("INSERT INTO schedules(profile_id,name,enabled,recurrence,days,start_date,end_date,hard_mode,pre_minutes,post_minutes,breaks,work_minutes,break_minutes,grace_seconds,updated_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",values);
            id=static_cast<int>(sqlite3_last_insert_rowid(db));
        }
        for(const auto& w:a.at("windows")) run("INSERT INTO schedule_time_windows(schedule_id,start,end) VALUES(?,?,?)",{id,w.at("start"),w.at("end")});
        for(std::size_t index=0;index<targets.size();++index) run("INSERT INTO schedule_profiles(schedule_id,profile_id,position) VALUES(?,?,?)",{id,targets[index],static_cast<int>(index)});
        return {{"ok",true},{"id",id}};
    }
    Json exportProfile(int id) {
        Json p=profile(id); p.erase("id"); p.erase("is_active"); p.erase("effective_active"); p.erase("scheduled"); p.erase("hard_mode"); p.erase("remaining");
        p.erase("created_at"); p.erase("updated_at");
        for(auto* table:{"website_rules","app_rules"}) for(auto& r:p[table]) { r.erase("id"); r.erase("profile_id"); r.erase("created_at"); }
        Json ss=Json::array(); for(auto s:schedules) if(targetsProfile(s,id)) {
            removeScheduleRuntime(s); s.erase("profile_id"); s.erase("profile_ids");
            ss.push_back(std::move(s));
        }
        return {{"format","FocusGuard Profile"},{"version",1},{"profile",p},{"schedules",ss}};
    }
    int importProfile(const Json& data) {
        require(data.is_object() && data.value("format","")=="FocusGuard Profile" && data.value("version",0)==1 && data.contains("profile"),"This is not a supported FocusGuard profile file.");
        auto p=data.at("profile"); p["id"]=0; int id=saveProfile(p,true)["id"];
        for(auto* target:{"website","app"}) {
            std::string table=std::string(target)+"_rules";
            auto rules=p.value(table,Json::array()); require(rules.is_array() && rules.size()<=10000,"Profile contains too many rules.");
            for(auto rule:rules) { rule["id"]=0; rule["profile_id"]=id; rule["target"]=target; saveRule(rule,true); }
        }
        auto list=data.value("schedules",Json::array()); require(list.is_array() && list.size()<=512,"Profile contains too many schedules.");
        for(auto s:list) { s["id"]=0; s["profile_id"]=id; s["profile_ids"]=Json::array({id}); s["enabled"]=false; saveSchedule(s,true); }
        return id;
    }
    Json exportBackup(const std::string& archivePassword) {
        tick();
        Json data{{"format","FocusGuard Backup"},{"version",3},{"exported_at",nowSeconds()},{"profiles",Json::array()},{"schedules",Json::array()},{"settings",settings}};
        for(const auto& p:profiles) {
            auto exported=exportProfile(p["id"]); exported["source_id"]=p["id"];
            // Full backups store each shared schedule once with all of its associations.
            exported["schedules"]=Json::array(); data["profiles"].push_back(std::move(exported));
        }
        for(auto schedule:schedules) { removeScheduleRuntime(schedule); data["schedules"].push_back(std::move(schedule)); }
        if(settings.value("backup.include_logs","true")=="true") data["logs"]=query("SELECT * FROM audit_log ORDER BY id");
        if(settings.value("backup.include_stats","true")=="true") data["events"]=query("SELECT * FROM block_events ORDER BY id");
        auto archive=crypto::encryptBackup(data.dump(),archivePassword);
        require(archive.size()<7*1024*1024,"Backup is too large for the local transfer limit. Disable including logs or statistics and try again.");
        return {{"ok",true},{"data",crypto::hex(archive)}};
    }
    Json statistics(const Json& args) {
        const Json range=args.contains("range")?args.at("range"):args;
        require(range.is_object(),"Statistics range must be an object.");
        const auto now=nowSeconds();
        const auto to=integerField(range,"to",now+1);
        require(to>0 && to<=253402300799LL,"Statistics need a valid increasing time range.");
        const auto hours=integerField(range,"hours",24);
        require(hours>0 && hours<=87600,"Statistics hours must be between 1 and 87600.");
        const auto from=integerField(range,"from",integerField(range,"since",std::max<std::int64_t>(0,to-hours*3600)));
        const auto profileId=integerField(range,"profile_id",integerField(args,"profile_id",0));
        require(from>=0 && to>from && to<=253402300799LL,"Statistics need a valid increasing time range.");
        require(profileId>=0 && profileId<=std::numeric_limits<int>::max(),"Invalid statistics profile.");
        const std::string where=" WHERE b.blocked_at>=? AND b.blocked_at<? AND (?=0 OR b.profile_id=?)";
        const std::vector<Json> parameters{from,to,profileId,profileId};
        auto aggregate=query("SELECT COUNT(*) AS total,COALESCE(SUM(event_type='website'),0) AS website_blocks,COALESCE(SUM(event_type='app'),0) AS app_blocks,COALESCE(SUM(override_used<>0),0) AS overrides FROM block_events b"+where,parameters)[0];
        aggregate["ok"]=true; aggregate["from"]=from; aggregate["to"]=to; aggregate["profile_id"]=profileId;
        aggregate["total_blocks"]=aggregate["total"];
        auto current=static_cast<std::time_t>(now); std::tm day{}; localtime_s(&day,&current); day.tm_hour=0; day.tm_min=0; day.tm_sec=0; day.tm_isdst=-1;
        const auto midnight=static_cast<std::int64_t>(std::mktime(&day));
        auto today=query("SELECT COALESCE(SUM(event_type='app'),0) AS kills_today,COALESCE(SUM(event_type='website'),0) AS website_blocks_today FROM block_events WHERE blocked_at>=? AND blocked_at<? AND (?=0 OR profile_id=?)",{midnight,now+1,profileId,profileId})[0];
        aggregate["kills_today"]=today["kills_today"]; aggregate["website_blocks_today"]=today["website_blocks_today"];
        if(args.value("summary_only",false)) return aggregate;
        auto targets=query("SELECT b.target,b.event_type,COALESCE(b.profile_id,0) AS profile_id,COALESCE(p.name,'Deleted profile') AS profile_name,COUNT(*) AS count FROM block_events b LEFT JOIN profiles p ON p.id=b.profile_id"+where+" GROUP BY b.target,b.event_type,b.profile_id ORDER BY count DESC,b.target,b.event_type,b.profile_id LIMIT 1001",parameters);
        aggregate["targets_truncated"]=targets.size()>1000; aggregate["targets_limit"]=1000;
        if(targets.size()>1000)targets.erase(targets.begin()+1000,targets.end());
        std::int64_t listedBlocks=0;for(const auto& target:targets)listedBlocks+=target.at("count").get<std::int64_t>();
        aggregate["other_target_blocks"]=aggregate.at("total").get<std::int64_t>()-listedBlocks;
        aggregate["targets"]=std::move(targets);
        aggregate["daily"]=query("SELECT date(b.blocked_at,'unixepoch','localtime') AS date,COUNT(*) AS count,COALESCE(SUM(event_type='website'),0) AS website_blocks,COALESCE(SUM(event_type='app'),0) AS app_blocks FROM block_events b"+where+" GROUP BY date ORDER BY date",parameters);
        aggregate["hourly_available"]=to-from<=31LL*86400;
        if(to-from<=31LL*86400) {
            auto buckets=query("SELECT b.blocked_at-(b.blocked_at%3600) AS hour,COUNT(*) AS count,COALESCE(SUM(event_type='website'),0) AS website_blocks,COALESCE(SUM(event_type='app'),0) AS app_blocks FROM block_events b"+where+" GROUP BY hour ORDER BY hour",parameters);
            std::map<std::int64_t,Json> recorded; for(const auto& bucket:buckets) recorded.emplace(bucket["hour"].get<std::int64_t>(),bucket);
            aggregate["hourly"]=Json::array();
            for(auto hour=from-from%3600;hour<to;hour+=3600) {
                if(auto existing=recorded.find(hour);existing!=recorded.end()) aggregate["hourly"].push_back(existing->second);
                else aggregate["hourly"].push_back(Json{{"hour",hour},{"count",0},{"website_blocks",0},{"app_blocks",0}});
            }
        } else aggregate["hourly"]=Json::array();
        aggregate["hourly_bucket_seconds"]=3600;
        return aggregate;
    }
    Json snapshot() {
        tick(); auto visibleSettings=settings;
        visibleSettings["general.password_hint"]=secret("password_hint");
        visibleSettings["general.first_run_complete"]=secret("first_run_complete","false");
#ifdef FG_TEST_BUILD
        visibleSettings["web.proxy_http_port"]="8977"; visibleSettings["web.proxy_https_port"]="8978";
#else
        visibleSettings["web.proxy_http_port"]="8877"; visibleSettings["web.proxy_https_port"]="8878";
#endif
        Json categories=query("SELECT * FROM categories ORDER BY name");
        for(auto& c:categories) { booleans(c,{"is_builtin"}); c["domains"]=Json::array(); for(const auto& d:query("SELECT domain FROM category_domains WHERE category_id=? ORDER BY domain",{c["id"]})) c["domains"].push_back(d["domain"]); }
        return {{"ok",true},{"profiles",profiles},{"schedules",schedules},{"settings",visibleSettings},{"logs",query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1000")},
            {"events",query("SELECT * FROM block_events ORDER BY id DESC LIMIT 500")},{"recent_app_blocks",recentAppBlocks},{"categories",categories},{"overrides",overrides},{"hard_mode",hard},{"locked",locked},
            {"hard_until",hardIndefinite?0:hardUntil},{"hard_remaining",hardIndefinite?0:std::max<std::int64_t>(0,hardUntil-evaluationTime)},{"hard_indefinite",hardIndefinite},
            {"evaluation_time",evaluationTime},{"clock_protected",clockProtected},
            {"time_zone_deferred",!scheduleZone.empty()&&!runtimeZone.empty()&&runtimeZone!=scheduleZone},
            {"scheduled_hard_mode",scheduledHard},{"first_run",secret("first_run_complete","false")!="true"}};
    }
    Json dispatch(const std::string& command,const Json& a) {
        require(a.is_object(),"Command arguments must be an object."); tick();
        if(command=="snapshot") return snapshot();
        if(command=="stats.summary") return statistics(a);
        if(command=="rule.test") { auto match=a.value("match","exact"),value=a.value("value",""); validateRule("website",match,value); return {{"ok",true},{"matches",websiteMatches(match,value,a.value("host",""))}}; }
        if(command=="export.profile") return {{"ok",true},{"data",exportProfile(a.at("id"))}};
        if(command=="password.verify") { password(a.value("password","")); return success(); }
        if(command=="uninstall.authorize") {
            require(!hard,"Wait for Hard Mode to end before uninstalling.");
            log("UNINSTALL_AUTHORIZED","Uninstall requested outside Hard Mode. No password is required."); return success();
        }
        if(command=="export.backup") {
            password(a.value("password",""));
            auto result=exportBackup(a.value("password",""));
            log("BACKUP_EXPORTED","Encrypted backup created."); return result;
        }
        // Password checks happen outside transactions so throttling survives failed mutations.
        if(command=="setup") { requireEditable(); require(secret("first_run_complete","false")!="true","Setup is already complete. Use Change Password."); }
        if(command=="password.change") { requireEditable(); password(a.value("current","")); }
        if(command=="lock.set" && a.value("enabled",true)) require(!secret("password_hash").empty(),"Complete password setup before locking settings.");
        if(command=="lock.set" && !a.value("enabled",true)) { require(!hard,"Hard Mode is active."); password(a.value("password","")); }
        if(command=="hard.set") {
            bool enable=a.value("enabled",false);
            if(enable) { require(!locked,"Unlock settings before enabling Hard Mode."); require(!hard,"Hard Mode is already active."); }
            else { require(!scheduledHard,"A schedule is keeping Hard Mode active."); require(manualHardUntil==0,"A countdown lock cannot end early. Wait until the timer expires."); }
            password(a.value("password",""));
        }
        if(command=="override") {
            log("OVERRIDE_REQUESTED","Temporary override requested.");
            if(hard || locked || anySchedule) { log("OVERRIDE_DENIED","Hard Mode, Locked Mode, or a schedule is active.","warning"); throw std::runtime_error("Overrides are unavailable in Hard Mode, Locked Mode, or while a schedule is active."); }
            password(a.value("password",""));
        }
        Json restored;
        if(command=="import.backup") {
            requireEditable();
            auto encoded=textField(a,"data","",14*1024*1024,false);
            restored=Json::parse(crypto::decryptBackup(crypto::unhex(encoded),a.value("password","")));
            require(restored.value("format","")=="FocusGuard Backup" && (restored.value("version",0)==2 || restored.value("version",0)==3),"Unsupported backup format.");
        }
        run("BEGIN IMMEDIATE"); Json result=success();
        try {
            if(command=="setup" || command=="password.change") { newPassword(a); log("PASSWORD_CHANGED","Password credentials updated."); }
            else if(command=="profile.save") result=saveProfile(a);
            else if(command=="profile.delete") {
                requireEditable(); int id=a.at("id"); require(id!=1,"The Default profile cannot be deleted."); profile(id);
                // A shared schedule survives deletion of its primary profile. Reassign the
                // compatibility FK before its ON DELETE CASCADE can remove the schedule.
                run("UPDATE schedules SET profile_id=(SELECT profile_id FROM schedule_profiles WHERE schedule_id=schedules.id AND profile_id<>? ORDER BY position,profile_id LIMIT 1) WHERE profile_id=? AND EXISTS(SELECT 1 FROM schedule_profiles WHERE schedule_id=schedules.id AND profile_id<>?)",{id,id,id});
                run("DELETE FROM profiles WHERE id=?",{id});
            }
            else if(command=="profile.duplicate") {
                require(!locked,"Unlock settings before duplicating a profile.");
                auto data=exportProfile(a.at("id")); auto name=data["profile"]["name"].get<std::string>(); data["profile"]["name"]=truncateUtf8(name,57)+" (copy)";
                result["id"]=importProfile(data);
            }
            else if(command=="profile.activate") {
                int id=a.at("id"); auto& p=profile(id); bool active=a.value("active",true);
                require(!locked,"Unlock settings before changing profile activation.");
                if(!active) require(!hard && !p.value("scheduled",false),"This profile cannot be paused while Hard Mode or its schedule is active.");
                run("UPDATE profiles SET is_active=?,updated_at=? WHERE id=?",{active,nowSeconds(),id});
                log(active?"PROFILE_ACTIVATED":"PROFILE_DEACTIVATED",p["name"]);
            }
            else if(command=="rule.save") result=saveRule(a);
            else if(command=="rule.delete") { requireEditable(); auto table=ruleTable(a.value("target","website")); run("DELETE FROM "+table+" WHERE id=?",{a.at("id")}); require(sqlite3_changes(db)>0,"This rule no longer exists."); }
            else if(command=="schedule.save") result=saveSchedule(a);
            else if(command=="schedule.delete") { requireEditable(); run("DELETE FROM schedules WHERE id=?",{a.at("id")}); require(sqlite3_changes(db)>0,"This schedule no longer exists."); }
            else if(command=="hard.set") {
                bool active=a.value("enabled",false); auto seconds=integerField(a,"seconds",0);
                require(seconds>=0 && seconds<=365LL*86400,"Countdown must be between 0 and 365 days.");
                if(active) {
                    run("DELETE FROM overrides");
                    run("INSERT INTO hard_mode_triggers(trigger_type,active,expires_at,created_at) VALUES(?,1,?,?)",{seconds?"countdown":"manual",seconds?evaluationTime+seconds:0,nowSeconds()});
                } else run("UPDATE hard_mode_triggers SET active=0 WHERE trigger_type='manual'");
            }
            else if(command=="lock.set") { bool active=a.value("enabled",true); if(active) run("DELETE FROM overrides"); setSecret("locked",active?"true":"false"); log(active?"SETTINGS_LOCKED":"SETTINGS_UNLOCKED","Settings lock changed."); }
            else if(command=="settings.save") {
                requireEditable(); const auto& values=a.at("values"); require(values.is_object(),"Settings must be an object.");
                for(const auto& [key,value]:values.items()) {
                    require(settingSupport(key)==SettingSupport::Editable,"This setting is unavailable or managed by FocusGuard and cannot be edited.");
                    require(value.is_string(),"Settings values must be strings."); validateSetting(key,value);
                    run("UPDATE settings SET value=?,updated_at=? WHERE key=?",{value,nowSeconds(),key});
                }
            }
            else if(command=="web.presentation.save") {
                requireEditable();
                const auto message=textField(a,"message","",4000);
                const int units=message.empty()?0:MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,message.data(),static_cast<int>(message.size()),nullptr,0);
                require(message.empty()||(units>0&&units<=1000),"The block-page message must contain at most 1000 characters.");
                validateSetting("web.block_page_custom_message",message);
                run("UPDATE settings SET value=?,updated_at=? WHERE key='web.block_page_custom_message'",{message,nowSeconds()});
            }
            else if(command=="override") {
                int id=a.at("profile_id"); profile(id); auto type=a.value("target_type","profile"),target=textField(a,"target","",2048); auto seconds=a.value("seconds",900);
                require(type=="profile" || type=="website" || type=="app","Invalid override type.");
                require(seconds>=1 && seconds<=86400,"An override must last between 1 second and 24 hours.");
                if(type=="website") target=normalizeHost(target);
                require(type=="profile" || !target.empty(),"Enter the target to override.");
                if(type=="app") std::transform(target.begin(),target.end(),target.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
                run("INSERT INTO overrides(profile_id,target_type,target,granted_at,expires_at,duration_seconds) VALUES(?,?,?,?,?,?)",{id,type,target,nowSeconds(),evaluationTime+seconds,seconds});
                log("OVERRIDE_APPROVED","Temporary "+type+" override for profile "+std::to_string(id));
            }
            else if(command=="import.profile") { requireEditable(); result["id"]=importProfile(a.at("data")); }
            else if(command=="import.backup") {
                require(restored.at("profiles").is_array() && restored["profiles"].size()<=256,"Backup contains too many profiles.");
                run("DELETE FROM profiles"); run("DELETE FROM hard_mode_triggers"); run("DELETE FROM overrides"); run("DELETE FROM block_events"); run("DELETE FROM audit_log");
                run("DELETE FROM sqlite_sequence WHERE name='profiles'");
                std::map<int,int> ids;
                auto copies=restored["profiles"];
                std::stable_sort(copies.begin(),copies.end(),[](const Json& x,const Json& y){return x.value("source_id",0)==1 && y.value("source_id",0)!=1;});
                for(auto item:copies) {
                    int source=item.value("source_id",0); require(source>0 && !ids.contains(source),"Backup profile identifiers are invalid or duplicated.");
                    if(restored.value("version",0)==3) item["schedules"]=Json::array();
                    int id=importProfile(item); ids[source]=id;
                }
                if(copies.empty()) run("INSERT INTO profiles(id,name,created_at,updated_at) VALUES(1,'Default',?,?)",{nowSeconds(),nowSeconds()});
                if(restored.value("version",0)==3) {
                    auto importedSchedules=restored.value("schedules",Json::array()); require(importedSchedules.is_array() && importedSchedules.size()<=512,"Backup contains too many schedules.");
                    for(auto schedule:importedSchedules) {
                        auto targets=scheduleProfileIds(schedule); Json mapped=Json::array();
                        for(int source:targets) { require(ids.contains(source),"Backup schedule references a missing profile."); mapped.push_back(ids.at(source)); }
                        schedule["profile_ids"]=mapped; schedule["profile_id"]=mapped[0]; schedule["id"]=0; schedule["enabled"]=false;
                        saveSchedule(schedule,true);
                    }
                }
                if(restored.contains("settings")) for(const auto& [key,value]:restored["settings"].items()) { validateSetting(key,value); run("UPDATE settings SET value=?,updated_at=? WHERE key=?",{value,nowSeconds(),key}); }
                auto logs=restored.value("logs",Json::array()); require(logs.is_array() && logs.size()<=20000,"Backup contains too many log entries.");
                for(const auto& row:logs) run("INSERT INTO audit_log(timestamp,event_type,details,severity) VALUES(?,?,?,?)",{row.at("timestamp"),textField(row,"event_type","",64),textField(row,"details","",4096),textField(row,"severity","info",16)});
                auto events=restored.value("events",Json::array()); require(events.is_array() && events.size()<=250000,"Backup contains too many events.");
                for(const auto& row:events) { int source=row.value("profile_id",Json()).is_number_integer()?row["profile_id"].get<int>():0;
                    run("INSERT INTO block_events(profile_id,event_type,target,blocked_at,override_used) VALUES(?,?,?,?,?)",{ids.contains(source)?Json(ids[source]):Json(),row.at("event_type"),textField(row,"target","",2048),row.at("blocked_at"),row.value("override_used",0)}); }
                setSecret("locked","false"); log("BACKUP_RESTORED","Backup restored. Profiles and schedules are inactive; the current password is retained.");
            }
#ifdef FG_TEST_BUILD
            else if(command=="test.reset_locks") { require(!hard && !locked,"Test controls cannot bypass Hard Mode or Locked Mode."); run("DELETE FROM hard_mode_triggers WHERE active=0"); }
            else if(command=="test.stop_schedules") { require(!hard && !locked,"Test controls cannot pause schedules during Hard Mode or Locked Mode."); run("UPDATE schedules SET enabled=0"); }
            else if(command=="test.clear") {
                require(!hard && !locked,"Test controls cannot clear data during Hard Mode or Locked Mode.");
                run("DELETE FROM schedules"); run("DELETE FROM hard_mode_triggers"); run("DELETE FROM profiles WHERE id<>1"); run("DELETE FROM website_rules"); run("DELETE FROM app_rules"); run("DELETE FROM overrides"); run("DELETE FROM block_events"); run("DELETE FROM audit_log"); run("UPDATE profiles SET is_active=0"); setSecret("locked","false");
            }
#endif
            else throw std::runtime_error("Unknown or unavailable command: "+command);
            run("COMMIT");
        } catch(...) { run("ROLLBACK"); throw; }
        refresh(); tick(); return result;
    }
    Json decide(const std::string& type,const std::string& target,const std::string& path="",const std::string& pfn="",const std::string& title="") {
        tick(); Json decision{{"blocked",false},{"profile_id",0},{"profile_name",""},{"remaining",0},{"hard_mode",hard}};
        if(settings.value(type=="website"?"web.blocking_enabled":"app.blocking_enabled","true")!="true") return decision;
        std::string normalized=type=="website"?normalizeHost(target):target;
        if(type=="app") std::transform(normalized.begin(),normalized.end(),normalized.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
        for(const auto& p:profiles) {
            if(!p["effective_active"].get<bool>()) continue;
            // An override granted before a scheduled hard lock stops applying during that lock.
            if(!hard && !locked && overridden(p["id"],type,normalized)) continue;
            auto matches=[&](const Json& rule) { return rule["enabled"].get<bool>() && (type=="website"?websiteMatches(rule["match"],rule["value"],normalized):appMatches(rule["match"],rule["value"],target,path,pfn,title)); };
            const auto& rules=p[type=="website"?"website_rules":"app_rules"];
            // An enabled allowlist defines the complete permitted set for this
            // target in this profile. Other active profiles remain independent.
            bool allowOnly=false,allowed=false;
            for(const auto& r:rules) if(r["list"]=="allowlist" && r["enabled"].get<bool>()) {
                allowOnly=true; if(matches(r)) { allowed=true; break; }
            }
            if(allowed) continue;
            if(allowOnly) return {{"blocked",true},{"profile_id",p["id"]},{"profile_name",p["name"]},{"remaining",p["remaining"]},{"hard_mode",hard}};
            for(const auto& r:rules) if(r["list"]=="blocklist" && matches(r)) {
                return {{"blocked",true},{"profile_id",p["id"]},{"profile_name",p["name"]},{"remaining",p["remaining"]},{"hard_mode",hard}};
            }
        }
        if(type=="app" && hard) {
            const std::map<std::string,std::string> protectedApps{{"taskmgr.exe","protection.block_task_manager"},{"regedit.exe","protection.block_registry_editor"},{"cmd.exe","protection.block_cmd"},{"powershell.exe","protection.block_powershell"},{"pwsh.exe","protection.block_powershell"}};
            if(auto it=protectedApps.find(normalized);it!=protectedApps.end() && settings.value(it->second,"false")=="true") return {{"blocked",true},{"profile_id",1},{"profile_name","Hard Mode"},{"remaining",0},{"hard_mode",true}};
        }
        return decision;
    }
};

Engine::Engine(const std::filesystem::path& database):impl_(std::make_unique<Impl>(database)){}
Engine::~Engine()=default;
Json Engine::dispatch(const std::string& command,const Json& args) {
    try { return impl_->dispatch(command,args); }
    catch(const Json::exception&) { return {{"ok",false},{"error","The request contains missing or invalid fields."}}; }
    catch(const std::exception& e) { return {{"ok",false},{"error",e.what()}}; }
}
Json Engine::snapshot() { return impl_->snapshot(); }
void Engine::tick() { impl_->tick(); }
Json Engine::decideWebsite(const std::string& host) { return impl_->decide("website",host); }
Json Engine::decideApp(const std::string& name,const std::string& path,const std::string& pfn,const std::string& title) { return impl_->decide("app",name,path,pfn,title); }
void Engine::recordBlock(int profileId,const std::string& type,const std::string& target) {
    require(type=="website" || type=="app","Unknown block event type.");
    if(type=="app") {
        impl_->recentAppBlocks.push_back({{"id",impl_->nextAppBlockId++},{"profile_id",profileId},{"event_type",type},{"target",truncateUtf8(target,2048)},{"blocked_at",nowSeconds()}});
        if(impl_->recentAppBlocks.size()>128) impl_->recentAppBlocks.erase(impl_->recentAppBlocks.begin());
    }
    if(impl_->settings.value(type=="website"?"web.log_blocked_requests":"app.log_kills","true")!="true") return;
    impl_->run("INSERT INTO block_events(profile_id,event_type,target,blocked_at) VALUES(?,?,?,?)",{profileId?Json(profileId):Json(),type,truncateUtf8(target,2048),nowSeconds()});
    impl_->log(type=="website"?"DOMAIN_BLOCKED":"APP_KILLED",target);
}
void Engine::audit(const std::string& event,const std::string& details) { impl_->log(event,details); }
Json Engine::exportAutomaticBackup(const std::string& archivePassword) {
    try { return impl_->exportBackup(archivePassword); }
    catch(const std::exception& error) { return {{"ok",false},{"error",error.what()}}; }
}
Json Engine::importAutomaticBackup(const std::string& archiveHex,const std::string& archivePassword,const std::string& userPassword) {
    try {
        impl_->tick(); impl_->requireEditable(); impl_->password(userPassword);
        return dispatch("import.backup",{{"data",archiveHex},{"password",archivePassword}});
    } catch(const std::exception& error) { return {{"ok",false},{"error",error.what()}}; }
}
}
