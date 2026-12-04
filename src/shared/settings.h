#pragma once
#include <set>
#include <string>

namespace fg {
// The database retains specification defaults for export compatibility. A stored
// key is not evidence that its feature exists: only settings with a live consumer
// in this build are editable here. Keep this list in step with those consumers.
enum class SettingSupport { Editable, Managed, Unavailable };
inline bool pauseOrOverrideSetting(const std::string& key) {
    return key.find("override")!=std::string::npos || key.find("pause")!=std::string::npos;
}
inline SettingSupport settingSupport(const std::string& key) {
    static const std::set<std::string> editable{
        "general.minimize_to_tray", "general.start_with_windows", "general.start_minimized", "general.check_for_updates",
        "ui.theme", "ui.accent_color", "ui.font_size_scale", "ui.sidebar_width", "ui.tray_icon_style",
        "ui.show_status_bar", "ui.show_toolbar", "ui.compact_mode", "ui.window_opacity",
        "web.blocking_enabled", "web.block_incognito_extra", "web.log_blocked_requests", "web.dns_refresh_interval", "web.dns_block_enabled", "web.override_duration",
        "web.block_page_theme", "web.block_page_show_timer", "web.block_page_show_quote", "web.block_page_custom_message", "web.block_page_show_profile",
        "app.blocking_enabled", "app.detection_method", "app.polling_interval_ms", "app.kill_child_processes", "app.show_block_screen", "app.block_screen_fullscreen",
        "app.block_screen_opacity", "app.block_screen_color", "app.block_screen_show_timer",
        "app.block_screen_show_quote", "app.block_screen_custom_text", "app.default_cooldown_seconds", "app.log_kills", "app.override_duration",
        "protection.block_task_manager", "protection.block_registry_editor", "protection.block_cmd", "protection.block_powershell", "protection.watchdog_interval", "protection.tamper_check_interval", "protection.log_tamper_attempts", "protection.block_clock_change", "protection.integrity_check_on_start", "protection.alert_on_tamper",
        "notif.enabled", "notif.schedule_start", "notif.schedule_end", "notif.schedule_warning_minutes", "notif.hard_mode_on", "notif.hard_mode_off", "notif.app_blocked", "notif.break_reminder", "notif.break_end_warning", "notif.use_windows_toast", "notif.sound_enabled", "notif.sound_type",
        "backup.auto_enabled", "backup.auto_interval", "backup.keep_count", "backup.include_logs", "backup.include_stats", "advanced.log_keep_days", "advanced.log_level", "advanced.log_max_size_mb", "advanced.ipc_timeout_ms", "advanced.allow_multiple_instances"
    };
    if(editable.contains(key))return SettingSupport::Editable;
    static const std::set<std::string> managed{
        "general.language", "general.password_hint", "general.first_run_complete",
        "general.install_path", "general.data_path", "advanced.ipc_pipe_name",
        "advanced.ca_cert_path", "advanced.db_path", "web.proxy_http_port", "web.proxy_https_port"
    };
    return managed.contains(key)?SettingSupport::Managed:SettingSupport::Unavailable;
}
}
