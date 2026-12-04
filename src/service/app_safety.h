#pragma once
#include <algorithm>
#include <cwctype>
#include <set>
#include <string>

namespace fg {
// Names alone never exempt a user application. Callers pass canonical paths
// for the process image and trusted Windows/FocusGuard installation roots.
inline bool protectedAppImagePath(std::wstring image, std::wstring focusGuard,
                                  std::wstring windows, std::wstring programFiles,
                                  std::wstring programData, std::wstring packageFamily = {}) {
    auto normalize=[](std::wstring path) {
        std::replace(path.begin(),path.end(),L'/',L'\\');
        std::transform(path.begin(),path.end(),path.begin(),[](wchar_t c){return std::towlower(c);});
        while(!path.empty()&&path.back()==L'\\')path.pop_back();
        return path;
    };
    image=normalize(std::move(image));packageFamily=normalize(std::move(packageFamily));focusGuard=normalize(std::move(focusGuard));
    windows=normalize(std::move(windows));programFiles=normalize(std::move(programFiles));programData=normalize(std::move(programData));
    if(image.empty()||image.find(L"\\..\\")!=std::wstring::npos||image.find(L"\\.\\")!=std::wstring::npos)return false;
    const auto at=image.find_last_of(L'\\');
    if(at==std::wstring::npos)return false;
    const auto folder=image.substr(0,at),name=image.substr(at+1);
    static const std::set<std::wstring> companions{
        L"focusguard.exe",L"focusguardsvc.exe",L"focusguardwatchdog.exe",L"focusguardhelper.exe",
        L"focusguardproxy.exe",L"focusguardbrowserhost.exe"};
    if(!focusGuard.empty()&&folder==focusGuard&&companions.contains(name))return true;
    static const std::set<std::wstring> systemNames{
        L"smss.exe",L"csrss.exe",L"wininit.exe",L"winlogon.exe",L"services.exe",
        L"lsass.exe",L"lsm.exe",L"svchost.exe",L"dwm.exe",L"fontdrvhost.exe",
        L"audiodg.exe",L"sihost.exe",L"explorer.exe",L"userinit.exe",
        L"searchhost.exe",L"searchindexer.exe",L"shellexperiencehost.exe",
        L"startmenuexperiencehost.exe",L"runtimebroker.exe",L"securityhealthservice.exe",
        L"securityhealthsystray.exe",L"taskhostw.exe",L"wudfhost.exe",L"dllhost.exe",
        L"conhost.exe",L"ctfmon.exe",L"logonui.exe",L"consent.exe",L"msiexec.exe",
        // Frames for Store apps, the text-input/emoji/IME panel, Windows 10 search,
        // the lock screen and Windows 11 quick settings run in the user session.
        L"applicationframehost.exe",L"textinputhost.exe",L"searchapp.exe",L"lockapp.exe",L"shellhost.exe",
        // Security prompts, reputation checks, printing from 32-bit apps, Store
        // file pickers and search-index helpers.
        L"smartscreen.exe",L"credentialuibroker.exe",L"securityhealthhost.exe",L"splwow64.exe",
        L"pickerhost.exe",L"searchprotocolhost.exe",L"searchfilterhost.exe",L"comppkgsrv.exe",L"useroobebroker.exe",
        // Accessibility tools must keep working in every focus session.
        L"narrator.exe",L"magnify.exe",L"osk.exe",L"atbroker.exe",L"voiceaccess.exe",L"sethc.exe",L"utilman.exe"};
    const bool systemFolder=!windows.empty()&&(folder==windows||folder==windows+L"\\system32"||
        folder==windows+L"\\syswow64"||folder==windows+L"\\system32\\oobe"||folder.starts_with(windows+L"\\systemapps\\"));
    if(systemFolder&&systemNames.contains(name))return true;
    // Windows' own inbox packages (publisher ID cw5n1h2txyewy) running from these
    // administrator-only folders, such as shell background tasks. User-facing
    // Settings lives in ImmersiveControlPanel and stays subject to the allowlist.
    if(systemFolder&&packageFamily.ends_with(L"_cw5n1h2txyewy"))return true;
    // Input method editors live in administrator-only Windows subfolders.
    if(!windows.empty()&&(folder.starts_with(windows+L"\\system32\\inputmethod\\")||folder.starts_with(windows+L"\\syswow64\\inputmethod\\")||
       folder==windows+L"\\ime"||folder.starts_with(windows+L"\\ime\\"))&&name.ends_with(L".exe"))return true;
    // Windows 10 touch keyboard.
    if(!programFiles.empty()&&folder==programFiles+L"\\common files\\microsoft shared\\ink"&&name==L"tabtip.exe")return true;
    const bool defenderFolder=(!programFiles.empty()&&(folder==programFiles+L"\\windows defender"||folder.starts_with(programFiles+L"\\windows defender\\")))||
        (!programData.empty()&&folder.starts_with(programData+L"\\microsoft\\windows defender\\platform\\"));
    return defenderFolder&&(name==L"msmpeng.exe"||name==L"nissrv.exe"||name==L"defendersessionhelper.exe");
}
}
