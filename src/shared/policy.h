#pragma once
#include "engine.h"
#include <ctime>
#include <map>
#include <memory>
#include <vector>

namespace fg {
// Advances protected schedule time from elapsed uptime. Callers may persist a
// checkpoint to preserve the anchor through a service restart on the same boot.
// After an uptime reset, wall time supplies elapsed downtime with a monotonic floor.
class TimerClock {
public:
    void restore(std::int64_t epochSeconds,std::uint64_t uptimeMilliseconds);
    std::int64_t sample(std::int64_t wallSeconds,std::uint64_t uptimeMilliseconds,bool protect);
private:
    bool anchored_=false;
    std::int64_t epoch_=0;
    std::uint64_t uptime_=0;
};
struct ScheduleState {
    bool active = false;     // Entire window, including grace and breaks.
    bool blocking = false;
    bool hard = false;       // Includes pre/post buffers and breaks.
    bool inBreak = false;
    std::int64_t remaining = 0;
    std::int64_t hardRemaining = 0;
    std::int64_t breakRemaining = 0;
    std::int64_t graceRemaining = 0;
    std::int64_t nextActivation = 0;
};
// Shortens UTF-8 text to at most maximum bytes without splitting a character.
std::string truncateUtf8(std::string text, std::size_t maximum);
std::string normalizeHost(std::string value);
bool wildcardMatches(const std::string& pattern, const std::string& text);
bool websiteMatches(const std::string& match, const std::string& value, const std::string& host);
bool appMatches(const std::string& match, const std::string& value, const std::string& name,
                const std::string& path, const std::string& pfn, const std::string& title);
void validateRule(const std::string& target, const std::string& match, const std::string& value);
void validateSchedule(const Json& schedule);
// Civil-time rules for schedule windows. A null zone uses the C runtime's local
// time zone. The engine passes a recorded zone while a Windows time-zone change
// is deferred, so changing the zone cannot move an active schedule window.
class TimeZoneRules {
public:
    virtual ~TimeZoneRules() = default;
    virtual std::tm toLocal(std::time_t time) const = 0;
    // Normalizes out-of-range fields in place like std::mktime; -1 on failure.
    virtual std::time_t fromLocal(std::tm& time) const = 0;
};
ScheduleState evaluateSchedule(const Json& schedule, std::time_t now, const TimeZoneRules* zone = nullptr);
#ifdef _WIN32
// "<registry key name>|<1 if automatic daylight saving is off, else 0>", or
// empty when Windows does not report a zone.
std::string currentWindowsTimeZone();
// Rules for an identity from currentWindowsTimeZone(); null if it is unknown.
std::unique_ptr<TimeZoneRules> windowsTimeZone(const std::string& identity);
#endif
const std::map<std::string, std::vector<std::string>>& builtinCategories();
}
