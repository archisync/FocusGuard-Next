#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <windns.h>
#include "wfp.h"
#include "constants.h"
#include "client.h"
#include "policy.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <vector>

#ifdef __MINGW32__
// mingw-w64 omits these public Windows SDK WFP constants.
// Values are stable ABI identifiers from Microsoft's fwpmu.h.
inline constexpr UINT32 FWPM_SESSION_FLAG_DYNAMIC = 1;
inline constexpr GUID FWPM_LAYER_ALE_AUTH_CONNECT_V4 = {0xc38d57d1,0x05a7,0x4c33,{0x90,0x4f,0x7f,0xbc,0xee,0xe6,0x0e,0x82}};
inline constexpr GUID FWPM_LAYER_ALE_AUTH_CONNECT_V6 = {0x4a72393b,0x319f,0x44bc,{0x84,0xc3,0xba,0x54,0xdc,0xb3,0xb6,0xb4}};
inline constexpr GUID FWPM_CONDITION_IP_REMOTE_ADDRESS = {0xb235ae9a,0x1d64,0x49b8,{0xa4,0x4c,0x5f,0xf3,0xd9,0x09,0x50,0x45}};
#endif

namespace fg {
namespace {
struct Network {
    int family = AF_INET;
    unsigned prefix = 32;
    std::array<unsigned char,16> address{};
    auto operator<=>(const Network&) const = default;
};
void canonicalize(Network& network) {
    const unsigned length = network.family == AF_INET ? 4 : 16;
    for (unsigned byte = 0; byte < length; ++byte) {
        const unsigned bits = network.prefix > byte * 8 ? std::min(8u, network.prefix - byte * 8) : 0;
        network.address[byte] &= static_cast<unsigned char>(bits ? (0xffu << (8 - bits)) : 0);
    }
}
bool parseNetwork(std::string text, Network& network) {
    const auto slash = text.find('/');
    std::string prefix;
    if (slash != std::string::npos) { prefix = text.substr(slash + 1); text.resize(slash); }
    network = {};
    if (InetPtonA(AF_INET, text.c_str(), network.address.data()) == 1) { network.family = AF_INET; network.prefix = 32; }
    else if (InetPtonA(AF_INET6, text.c_str(), network.address.data()) == 1) { network.family = AF_INET6; network.prefix = 128; }
    else return false;
    if (slash != std::string::npos) {
        unsigned bits = 0;
        const auto converted = std::from_chars(prefix.data(), prefix.data() + prefix.size(), bits);
        if (converted.ec != std::errc{} || converted.ptr != prefix.data() + prefix.size() || bits > network.prefix) return false;
        network.prefix = bits;
    }
    canonicalize(network);
    return true;
}
bool contains(const Network& parent, const Network& child) {
    if (parent.family != child.family || parent.prefix > child.prefix) return false;
    Network adjusted = child; adjusted.prefix = parent.prefix; canonicalize(adjusted);
    return parent.address == adjusted.address;
}
void subtract(const Network& blocked, const Network& allowed, std::vector<Network>& result) {
    if (contains(allowed, blocked)) return;
    if (!contains(blocked, allowed)) { result.push_back(blocked); return; }
    Network left = blocked, right = blocked;
    ++left.prefix; ++right.prefix;
    right.address[blocked.prefix / 8] |= static_cast<unsigned char>(0x80u >> (blocked.prefix % 8));
    subtract(left, allowed, result); subtract(right, allowed, result);
}
std::vector<Network> subtractAll(std::vector<Network> blocked, const std::vector<Network>& allowed) {
    for (const auto& exception : allowed) {
        std::vector<Network> next;
        for (const auto& network : blocked) subtract(network, exception, next);
        blocked = std::move(next);
        if (blocked.size() > 20000) throw std::runtime_error("Rule expansion exceeds the 20,000 network safety limit.");
    }
    return blocked;
}
using Categories = std::map<std::string,std::vector<std::string>>;
bool matches(const Json& rule, const std::string& host, const Categories& categories) {
    const auto kind = rule.value("match", "exact"), value = rule.value("value", "");
    if (kind != "category") return websiteMatches(kind, value, host);
    const auto found = categories.find(value);
    if (found == categories.end()) return false;
    for (const auto& domain : found->second)
        if (websiteMatches("exact", domain, host) || websiteMatches("wildcard", "*." + domain, host)) return true;
    return false;
}
}

struct WfpEngine::Impl {
    HANDLE engine = nullptr;
    bool winsock = false;
    std::vector<UINT64> filters;
    mutable std::mutex mutex;
    std::string lastPlan, error;
    ULONGLONG lastRefresh = 0;
    unsigned unresolved = 0, hostnamePatterns = 0, allowOnlyProfiles = 0;
    ULONGLONG refreshInterval = 60000;
    HANDLE telemetryEngine = nullptr, subscription = nullptr;
    mutable std::mutex eventMutex;
    std::map<Network,int> plannedProfiles;
    std::map<UINT64,int> eventProfiles;
    Json events = Json::array();
    std::map<std::string,ULONGLONG> recentEvents;
    std::string telemetryError;
    bool logEvents = true;
    static void CALLBACK netEvent(void* context,const FWPM_NET_EVENT1* event) {
        try {
        if(!event || event->type!=FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || !event->classifyDrop)return;
        auto& self=*static_cast<Impl*>(context);
        std::scoped_lock guard(self.eventMutex);
        auto found=self.eventProfiles.find(event->classifyDrop->filterId);
        if(!self.logEvents || found==self.eventProfiles.end())return;
        char address[INET6_ADDRSTRLEN]{};
        if(event->header.ipVersion==FWP_IP_VERSION_V4){auto value=htonl(event->header.remoteAddrV4);InetNtopA(AF_INET,&value,address,sizeof(address));}
        else if(event->header.ipVersion==FWP_IP_VERSION_V6)InetNtopA(AF_INET6,const_cast<UINT8*>(event->header.remoteAddrV6.byteArray16),address,sizeof(address));
        if(!*address)return;
        const std::string key=std::to_string(found->second)+":"+address+":"+std::to_string(event->header.remotePort);
        const auto now=GetTickCount64();
        if(auto prior=self.recentEvents.find(key);prior!=self.recentEvents.end()&&now-prior->second<1000)return;
        if(self.recentEvents.size()>4096)self.recentEvents.clear();self.recentEvents[key]=now;
        if(self.events.size()<2048)self.events.push_back({{"profile_id",found->second},{"target",std::string(address)},{"source","wfp"}});
        }catch(...){ /* Never unwind through a Windows callback boundary. */ }
    }
    void telemetry() {
        if(subscription)return;
        if(!telemetryEngine && FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&telemetryEngine)!=ERROR_SUCCESS){telemetryError="Cannot open WFP event session.";return;}
        FWP_VALUE0* option=nullptr;
        const auto queried=FwpmEngineGetOption0(telemetryEngine,FWPM_ENGINE_COLLECT_NET_EVENTS,&option);
        const bool collecting=queried==ERROR_SUCCESS&&option&&option->type==FWP_UINT32&&option->uint32!=0;
        if(option)FwpmFreeMemory0(reinterpret_cast<void**>(&option));
        if(!collecting){telemetryError="Windows WFP network-event collection is disabled or unavailable. IP statistics cannot be collected.";return;}
        FWPM_NET_EVENT_SUBSCRIPTION0 request{};
        DWORD result=FwpmNetEventSubscribe0(telemetryEngine,&request,&Impl::netEvent,this,&subscription);
        telemetryError=result==ERROR_SUCCESS?"":"WFP event subscription failed: "+std::to_string(result);
    }
    void stopTelemetry() {
        if(subscription)FwpmNetEventUnsubscribe0(telemetryEngine,subscription);
        subscription=nullptr;if(telemetryEngine)FwpmEngineClose0(telemetryEngine);telemetryEngine=nullptr;
    }
    struct Cached { std::vector<Network> addresses; ULONGLONG refreshed = 0; };
    std::map<std::string,Cached> dnsCache;

    bool open() {
        if (engine) return true;
        if (!winsock) { WSADATA data{}; winsock = WSAStartup(MAKEWORD(2,2), &data) == 0; }
        if (!winsock) { error = "Winsock initialization failed."; return false; }
        FWPM_SESSION0 session{};
        session.displayData.name = const_cast<wchar_t*>(AppTitle);
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        DWORD result = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
        if (result != ERROR_SUCCESS) { engine = nullptr; error = "Cannot open Windows Filtering Platform: " + std::to_string(result); return false; }
        FWPM_PROVIDER0 provider{}; provider.providerKey = WfpProviderGuid;
        provider.displayData.name = const_cast<wchar_t*>(AppTitle);
        result = FwpmProviderAdd0(engine, &provider, nullptr);
        if (result == ERROR_SUCCESS) {
            FWPM_SUBLAYER0 sublayer{}; sublayer.subLayerKey = WfpSublayerGuid;
            sublayer.displayData.name = const_cast<wchar_t*>(AppTitle);
            sublayer.providerKey = const_cast<GUID*>(&WfpProviderGuid); sublayer.weight = 0xff00;
            result = FwpmSubLayerAdd0(engine, &sublayer, nullptr);
        }
        if (result != ERROR_SUCCESS) {
            error = "Cannot register WFP provider/sublayer: " + std::to_string(result);
            FwpmEngineClose0(engine); engine = nullptr; return false;
        }
        return true;
    }

    std::vector<Network> resolve(const std::string& host) {
        const auto now = GetTickCount64();
        auto& cached = dnsCache[host];
        if (cached.refreshed && now - cached.refreshed < refreshInterval) return cached.addresses;
        std::vector<Network> addresses;
        bool success = false;
        for (WORD type : {DNS_TYPE_A,DNS_TYPE_AAAA}) {
            PDNS_RECORDW records = nullptr;
            const DNS_STATUS result = DnsQuery_W(widen(host).c_str(), type, DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_HOSTS_FILE, nullptr, &records, nullptr);
            if (result == ERROR_SUCCESS || result == DNS_INFO_NO_RECORDS || result == DNS_ERROR_RCODE_NAME_ERROR) success = true;
            if (result == ERROR_SUCCESS) {
                for (auto* record = records; record; record = record->pNext) {
                    Network address{};
                    if (record->wType == DNS_TYPE_A) {
                        address.family = AF_INET; address.prefix = 32;
                        std::memcpy(address.address.data(), &record->Data.A.IpAddress, 4);
                        addresses.push_back(address);
                    } else if (record->wType == DNS_TYPE_AAAA) {
                        address.family = AF_INET6; address.prefix = 128;
                        std::memcpy(address.address.data(), &record->Data.AAAA.Ip6Address, 16);
                        addresses.push_back(address);
                    }
                }
            }
            if (records) DnsRecordListFree(records, DnsFreeRecordList);
        }
        if (!addresses.empty() || success) { cached.addresses = addresses; cached.refreshed = now; }
        else if (now - cached.refreshed > 15 * 60 * 1000) cached.addresses.clear();
        if (cached.addresses.empty()) ++unresolved;
        return cached.addresses;
    }

    std::set<Network> plan(const Json& snapshot) {
        plannedProfiles.clear();
        if (snapshot.value("settings",Json::object()).value("web.blocking_enabled",std::string("true")) == "false") return {};
        Categories categories = builtinCategories();
        for (const auto& category : snapshot.value("categories", Json::array()))
            if (category.contains("domains")) categories[category.value("name", "")] = category["domains"].get<std::vector<std::string>>();
        std::set<std::string> known;
        for (const auto& [name,domains] : categories) for (const auto& domain : domains) known.insert(normalizeHost(domain));
        const Json overrides = snapshot.value("locked",false) || snapshot.value("hard_mode",false) ? Json::array() : snapshot.value("overrides", Json::array());
        std::set<Network> result;
        for (const auto& profile : snapshot.value("profiles", Json::array())) {
            if (!profile.value("effective_active", false)) continue;
            const int profileId = profile.value("id", 0);
            bool profileOverride = false;
            std::set<std::string> overriddenHosts;
            for (const auto& item : overrides) {
                if (item.value("profile_id", 0) != profileId) continue;
                if (item.value("target_type", "") == "profile") profileOverride = true;
                if (item.value("target_type", "") == "website") overriddenHosts.insert(normalizeHost(item.value("target", "")));
            }
            if (profileOverride) continue;
            const auto rules = profile.value("website_rules", Json::array());
            // Hostname allow-only is enforced before navigation by the browser
            // companion. Do not turn it into a machine-wide IP default deny:
            // allowed sites still need DNS and may share addresses with other
            // hosts. Explicit block networks below remain enforced by WFP.
            if(std::any_of(rules.begin(),rules.end(),[](const Json& rule){return rule.value("enabled",true)&&rule.value("list","")=="allowlist";}))
                ++allowOnlyProfiles;
            std::set<std::string> hosts;
            std::vector<Network> blocked, allowed;
            Network loopback{};
            parseNetwork("127.0.0.0/8", loopback); allowed.push_back(loopback);
            parseNetwork("::1", loopback); allowed.push_back(loopback);
            for (const auto& rule : rules) {
                if (!rule.value("enabled", true)) continue;
                const auto kind = rule.value("match", "exact"), value = rule.value("value", "");
                const bool allow = rule.value("list", "blocklist") == "allowlist";
                Network network;
                if (kind == "ip" || kind == "cidr") {
                    // An "ip" rule is one address everywhere else (engine, companion,
                    // browser policy); a stray /prefix must not widen it to a network here.
                    if (parseNetwork(kind == "ip" ? value.substr(0, value.find('/')) : value, network)) (allow ? allowed : blocked).push_back(network);
                } else if (!allow) {
                    if (kind == "exact" || kind == "domain") hosts.insert(normalizeHost(value));
                    else if (kind == "category") {
                        const auto category = categories.find(value);
                        if (category != categories.end()) hosts.insert(category->second.begin(),category->second.end());
                    } else {
                        ++hostnamePatterns;
                        if (kind == "wildcard" && value.starts_with("*.")) hosts.insert(normalizeHost(value.substr(2)));
                        for (const auto& host : known) if (matches(rule,host,categories)) hosts.insert(host);
                    }
                }
            }
            for (const auto& host : overriddenHosts) {
                Network network;
                if (parseNetwork(host,network)) allowed.push_back(network);
            }
            for (const auto& host : hosts) {
                if (host.empty() || overriddenHosts.contains(host)) continue;
                bool allow = false, block = false;
                for (const auto& rule : rules) {
                    if (!rule.value("enabled",true) || !matches(rule,host,categories)) continue;
                    if (rule.value("list","blocklist") == "allowlist") allow = true; else block = true;
                }
                if (block && !allow) {
                    const auto addresses = resolve(host);
                    blocked.insert(blocked.end(),addresses.begin(),addresses.end());
                }
            }
            for (const auto& network : subtractAll(std::move(blocked), allowed)) {
                result.insert(network); plannedProfiles.try_emplace(network,profileId);
            }
            if (result.size() > 20000) throw std::runtime_error("At most 20,000 WFP filters can be installed.");
        }
        return result;
    }

    DWORD add(const Network& network, UINT64& id) {
        FWP_V4_ADDR_AND_MASK v4{};
        FWP_V6_ADDR_AND_MASK v6{};
        FWPM_FILTER_CONDITION0 condition{};
        condition.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS; condition.matchType = FWP_MATCH_EQUAL;
        if (network.family == AF_INET) {
            UINT32 address = 0; std::memcpy(&address,network.address.data(),4);
            v4.addr = ntohl(address); v4.mask = network.prefix ? 0xffffffffu << (32-network.prefix) : 0;
            condition.conditionValue.type = FWP_V4_ADDR_MASK; condition.conditionValue.v4AddrMask = &v4;
        } else {
            std::memcpy(v6.addr,network.address.data(),16); v6.prefixLength = static_cast<UINT8>(network.prefix);
            condition.conditionValue.type = FWP_V6_ADDR_MASK; condition.conditionValue.v6AddrMask = &v6;
        }
        FWPM_FILTER0 filter{};
        filter.displayData.name = const_cast<wchar_t*>(AppTitle);
        filter.providerKey = const_cast<GUID*>(&WfpProviderGuid);
        filter.layerKey = network.family == AF_INET ? FWPM_LAYER_ALE_AUTH_CONNECT_V4 : FWPM_LAYER_ALE_AUTH_CONNECT_V6;
        filter.subLayerKey = WfpSublayerGuid;
        filter.action.type = FWP_ACTION_BLOCK;
        filter.weight.type = FWP_UINT8; filter.weight.uint8 = 15;
        filter.numFilterConditions = 1; filter.filterCondition = &condition;
        return FwpmFilterAdd0(engine,&filter,nullptr,&id);
    }
};

WfpEngine::WfpEngine() : impl_(std::make_unique<Impl>()) {}
WfpEngine::~WfpEngine() { clear(); if (impl_->winsock) WSACleanup(); }
bool WfpEngine::setRules(const Json& snapshot) {
    std::scoped_lock lock(impl_->mutex);
    try {
        Json compact = {{"profiles",Json::array()},{"categories",snapshot.value("categories",Json::array())},
                        {"overrides",snapshot.value("overrides",Json::array())},
                        {"locked",snapshot.value("locked",false)},{"hard_mode",snapshot.value("hard_mode",false)},
                        {"settings",snapshot.value("settings",Json::object())}};
        for (const auto& profile : snapshot.value("profiles",Json::array()))
            compact["profiles"].push_back({{"id",profile.value("id",0)},
                {"effective_active",profile.value("effective_active",false)},
                {"website_rules",profile.value("website_rules",Json::array())}});
        const auto settings=snapshot.value("settings",Json::object());
        try{impl_->refreshInterval=std::clamp(std::stoull(settings.value("web.dns_refresh_interval",std::string("60"))),10ULL,3600ULL)*1000;}catch(...){impl_->refreshInterval=60000;}
        {std::scoped_lock eventLock(impl_->eventMutex);impl_->logEvents=settings.value("web.log_blocked_requests",std::string("true"))!="false";}
        const auto serialized = compact.dump();
        const auto now = GetTickCount64();
        if (impl_->engine && serialized == impl_->lastPlan && now - impl_->lastRefresh < impl_->refreshInterval) return true;
        if (!impl_->open()) return false;
        impl_->telemetry();
        impl_->unresolved = 0; impl_->hostnamePatterns = 0; impl_->allowOnlyProfiles = 0;
        const auto networks = impl_->plan(compact);
        DWORD result = FwpmTransactionBegin0(impl_->engine,0);
        if (result != ERROR_SUCCESS) throw std::runtime_error("WFP transaction begin failed: " + std::to_string(result));
        std::vector<UINT64> replacement;
        std::map<UINT64,int> replacementProfiles;
        for (const auto id : impl_->filters) {
            result = FwpmFilterDeleteById0(impl_->engine,id);
            if (result != ERROR_SUCCESS) break;
        }
        if (result == ERROR_SUCCESS) for (const auto& network : networks) {
            UINT64 id = 0; result = impl_->add(network,id);
            if (result != ERROR_SUCCESS) break;
            replacement.push_back(id);
            replacementProfiles[id]=impl_->plannedProfiles[network];
        }
        if (result == ERROR_SUCCESS) result = FwpmTransactionCommit0(impl_->engine);
        if (result != ERROR_SUCCESS) {
            FwpmTransactionAbort0(impl_->engine);
            throw std::runtime_error("WFP update failed; previous rules retained: " + std::to_string(result));
        }
        {std::scoped_lock eventLock(impl_->eventMutex);impl_->eventProfiles=std::move(replacementProfiles);}
        impl_->filters = std::move(replacement); impl_->lastPlan = serialized;
        impl_->lastRefresh = now; impl_->error.clear();
        return true;
    } catch (const std::exception& error) { impl_->error = error.what(); return false; }
}
void WfpEngine::clear() {
    std::scoped_lock lock(impl_->mutex);
    impl_->stopTelemetry();
    if (impl_->engine) FwpmEngineClose0(impl_->engine);
    impl_->engine = nullptr; impl_->filters.clear(); impl_->lastPlan.clear();
}
Json WfpEngine::drainBlocks() { std::scoped_lock lock(impl_->eventMutex);Json result=std::move(impl_->events);impl_->events=Json::array();return result; }
Json WfpEngine::status() const {
    std::scoped_lock lock(impl_->mutex);
    return {{"wfp_open",impl_->engine != nullptr},{"filter_count",impl_->filters.size()},
            {"wfp_telemetry",impl_->subscription!=nullptr},{"wfp_telemetry_error",impl_->telemetryError},
            {"wfp_error",impl_->error},{"unresolved_domains",impl_->unresolved},
            {"hostname_patterns_partial",impl_->hostnamePatterns},
            {"website_allow_only_profiles",impl_->allowOnlyProfiles},
            {"web_limitations","Website allow-only lists require the browser companion; they do not block all Windows IP traffic. Explicit IP/CIDR blocks remain enforced. IP-based blocking: shared hosting can block allowed sites. Exact/category domain resolution follows the configured refresh interval. Wildcard/regex rules cover known category hosts only; arbitrary subdomains and encrypted DNS are not intercepted. No transparent HTTP redirect, HTTPS interception or HTTPS page inspection. Website network statistics count connections dropped by FocusGuard filters, grouped by destination IP. Browser navigation statistics are separate. Loopback is always available."}};
}
}
