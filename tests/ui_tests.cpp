// Include the actual UI implementation so the regression exercises its COMCTL
// notification handlers and refresh code, not a second copy of their logic.
#include "../src/main/main.cpp"
#include <iostream>
#include <stdexcept>

namespace {
int checks=0,comboNotifications=0,createdControls=0;
std::string phase;
void verify(bool condition,const char* expression,int line){++checks;if(!condition)throw std::runtime_error("Line "+std::to_string(line)+": "+expression);}
#define CHECK(...) verify((__VA_ARGS__),#__VA_ARGS__,__LINE__)
LRESULT CALLBACK testWindowProc(HWND hwnd,UINT message,WPARAM wparam,LPARAM lparam){
    // Never create the RPC worker, tray icon, timers or startup-preference writes.
    if(message==WM_CREATE||message==WM_DESTROY)return 0;
    if(message==WM_COMMAND&&HIWORD(wparam)==CBN_SELCHANGE)++comboNotifications;
    if(message==WM_PARENTNOTIFY&&LOWORD(wparam)==WM_CREATE)++createdControls;
    return windowProc(hwnd,message,wparam,lparam);
}
void pump(){MSG message{};int count=0;while(PeekMessageW(&message,nullptr,0,0,PM_REMOVE)){if(++count>10000)throw std::runtime_error("UI message loop did not settle.");TranslateMessage(&message);DispatchMessageW(&message);}}
Json fixture(){
    Json settings={{"ui.theme","light"},{"ui.accent_color","#0284C7"},{"ui.font_size_scale","1.0"},{"notif.enabled","false"},{"protection.alert_on_tamper","false"}};
    for(int i=0;i<70;++i)for(const auto* prefix:{"web.","advanced."})settings[std::string(prefix)+"fixture_"+std::to_string(100+i)]="value";
    Json rules=Json::array();for(int i=0;i<120;++i)for(bool allow:{false,true})rules.push_back({{"id",i+1+(allow?1000:0)},{"value",std::string(allow?"allow":"block")+std::to_string(i)+".example"},{"match","domain"},{"enabled",true},{"list",allow?"allowlist":"blocklist"}});
    return {{"ok",true},{"first_run",false},{"hard_mode",false},{"locked",false},{"settings",settings},{"profiles",Json::array({{{"id",1},{"name","Fixture"},{"is_active",true},{"scheduled",true},{"effective_active",true},{"remaining",3600},{"website_rules",rules},{"app_rules",Json::array()}}})},{"schedules",Json::array()},{"logs",Json::array()},{"health",Json::object()}};
}
struct HiddenWindow {
    App state;
    HiddenWindow(){
        state.snapshot=fixture();state.connected=true;state.firstSnapshot=false;state.primaryInstance=false;state.profileId=1;state.page=Page::Settings;state.settingsTab=2;
        HWND hwnd=CreateWindowExW(0,L"FocusGuard.UI.Regression",L"FocusGuard hidden control regression",WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,0,0,1100,700,nullptr,nullptr,instance,&state);
        CHECK(hwnd!=nullptr);state.build();pump();CHECK(state.list!=nullptr);CHECK(state.filter!=nullptr);CHECK(!IsWindowVisible(hwnd));CHECK(!state.rpc);
    }
    ~HiddenWindow(){state.rebuilding=true;if(IsWindow(state.hwnd))DestroyWindow(state.hwnd);pump();}
};
void categorySwitches(App& state){
    for(int iteration=0;iteration<100;++iteration){
        const int target=iteration%2?2:7;HWND combo=state.filter;const int before=comboNotifications;
        SendMessageW(combo,CB_SETCURSEL,target-1,0);
        // WM_KEYDOWN goes through the real combo implementation, which sends a
        // synchronous CBN_SELCHANGE back into the actual application handler.
        SendMessageW(combo,WM_KEYDOWN,VK_DOWN,1);
        CHECK(comboNotifications>before);CHECK(state.settingsTab==target);CHECK(state.buildPending);CHECK(IsWindow(combo));CHECK(state.filter==combo);
        state.build();state.build();CHECK(state.buildPending);pump();CHECK(!state.buildPending);CHECK(state.filter!=nullptr);CHECK(IsWindow(state.filter));
        CHECK(SendMessageW(state.filter,CB_GETCURSEL,0,0)==target);CHECK(!IsWindowVisible(state.hwnd));
    }
    const auto tab=state.settingsTab;SendMessageW(state.filter,CB_SETCURSEL,static_cast<WPARAM>(-1),0);
    SendMessageW(state.hwnd,WM_COMMAND,MAKEWPARAM(Filter,CBN_SELCHANGE),reinterpret_cast<LPARAM>(state.filter));
    CHECK(state.settingsTab==tab);CHECK(!state.buildPending);SendMessageW(state.filter,CB_SETCURSEL,tab,0);
}
ListViewport position(HWND list,int top,int selectedIndex,int horizontal){
    CHECK(ListView_GetItemCount(list)>selectedIndex);ListView_SetColumnWidth(list,0,px(1400));
    RECT bounds{};CHECK(ListView_GetItemRect(list,0,&bounds,LVIR_BOUNDS));const int height=bounds.bottom-bounds.top;
    ListView_Scroll(list,horizontal,top*height);ListView_SetItemState(list,selectedIndex,LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);
    auto result=ListViewport::capture(list);CHECK(result.top.index==top);CHECK(result.selection.index==selectedIndex);CHECK(result.horizontal>0);return result;
}
void sameViewport(HWND list,const ListViewport& expected){
    const auto actual=ListViewport::capture(list);
    if(actual.top.index!=expected.top.index)throw std::runtime_error(phase+": top index "+std::to_string(actual.top.index)+" expected "+std::to_string(expected.top.index)+", top Y "+std::to_string(actual.topY)+" expected "+std::to_string(expected.topY));
    CHECK(actual.top.index==expected.top.index);CHECK(actual.top.id==expected.top.id);CHECK(actual.topY==expected.topY);CHECK(actual.selection.id==expected.selection.id);CHECK(actual.selection.index==expected.selection.index);CHECK(actual.horizontal==expected.horizontal);
}
void settingsRefresh(App& state){
    state.settingsTab=2;state.build();pump();const auto expected=position(state.list,25,31,260);
    for(int refresh=0;refresh<50;++refresh){phase="settings row refresh "+std::to_string(refresh);state.updateLists();sameViewport(state.list,expected);}
    phase="settings rebuild";state.build();state.build();pump();sameViewport(state.list,expected);
    const auto beforeControls=createdControls;const auto list=state.list,combo=state.filter;
    for(int refresh=0;refresh<50;++refresh){phase="countdown snapshot "+std::to_string(refresh);auto snapshot=state.snapshot;snapshot["profiles"][0]["remaining"]=3500-refresh;snapshot["profiles"][0]["break_remaining"]=100-refresh;state.applySnapshot(std::move(snapshot),2);pump();CHECK(state.list==list);CHECK(state.filter==combo);sameViewport(state.list,expected);}
    CHECK(createdControls==beforeControls);CHECK(!state.rpc);CHECK(!IsWindowVisible(state.hwnd));
}
void dualRuleListRefresh(App& state){
    state.page=Page::Profile;state.profileTab=1;state.build();pump();CHECK(state.otherList!=nullptr);
    const auto main=position(state.list,40,43,170),other=position(state.otherList,60,64,230);
    for(int refresh=0;refresh<50;++refresh){phase="dual row refresh "+std::to_string(refresh);state.updateLists();sameViewport(state.list,main);sameViewport(state.otherList,other);}
    phase="dual list rebuild";state.build();pump();sameViewport(state.list,main);sameViewport(state.otherList,other);
    // When an earlier row disappears, keep the same anchored rule visible and
    // selected instead of blindly retaining indices that now identify new rows.
    auto& rules=state.snapshot["profiles"][0]["website_rules"];rules.erase(rules.begin());state.updateLists();
    const auto after=ListViewport::capture(state.list);CHECK(after.top.id==main.top.id);CHECK(after.selection.id==main.selection.id);CHECK(after.top.index==main.top.index-1);
}
bool rendered(App& state,int id){const auto button=GetDlgItem(state.hwnd,id);return button&&(GetWindowLongPtrW(button,GWL_STYLE)&WS_VISIBLE)!=0;}
void buttonEnabled(App& state,int id,bool expected){CHECK(rendered(state,id));CHECK((IsWindowEnabled(GetDlgItem(state.hwnd,id))!=FALSE)==expected);}
void protectedModeButtons(App& state){
    for(bool hard:{true,false})for(bool locked:{false,true}){
        state.snapshot["hard_mode"]=hard;state.snapshot["locked"]=locked;
        const bool additions=!locked||hard;
        state.page=Page::Schedules;state.build();pump();buttonEnabled(state,NewSchedule,additions);
        for(int action:{ScheduleEdit,ScheduleDelete,ScheduleToggle})buttonEnabled(state,action,!hard&&!locked);
        state.page=Page::Profile;state.profileTab=3;state.build();pump();buttonEnabled(state,NewSchedule,additions);
        for(int action:{ScheduleEdit,ScheduleDelete,ScheduleToggle})buttonEnabled(state,action,!hard&&!locked);
        state.profileTab=0;state.build();pump();buttonEnabled(state,NewSchedule,additions);
        CHECK(rendered(state,Override)==(!hard&&!locked));CHECK(!rendered(state,Pause));
        state.page=Page::Settings;state.settingsTab=8;state.build();pump();
        if(hard)CHECK(!rendered(state,TestUninstall));else buttonEnabled(state,TestUninstall,true);
#ifdef FG_TEST_BUILD
        state.page=Page::Test;state.build();pump();
        if(hard)CHECK(!rendered(state,TestUninstall));else buttonEnabled(state,TestUninstall,true);
#endif
        CHECK(!state.rpc);CHECK(!IsWindowVisible(state.hwnd));
    }
}
void modalRebuildDeferral(App& state){
    state.page=Page::Settings;state.settingsTab=2;state.build();pump();const HWND oldList=state.list;const int count=createdControls;
    state.modal=true;state.build();pump();CHECK(state.list==oldList);CHECK(createdControls==count);CHECK(!state.buildPending);
    state.modal=false;state.build();pump();CHECK(createdControls>count);CHECK(state.list!=nullptr);
}
}
int main(){
    try {
        instance=GetModuleHandleW(nullptr);dpi=96;theme(false);fonts();
        INITCOMMONCONTROLSEX controls{sizeof(controls),ICC_LISTVIEW_CLASSES|ICC_STANDARD_CLASSES|ICC_WIN95_CLASSES};CHECK(InitCommonControlsEx(&controls)!=FALSE);
        struct Version {DWORD size,major,minor,build,platform;};Version version{sizeof(Version)};
        using GetVersion=HRESULT(CALLBACK*)(Version*);const auto getVersion=reinterpret_cast<GetVersion>(GetProcAddress(GetModuleHandleW(L"comctl32.dll"),"DllGetVersion"));CHECK(getVersion!=nullptr);CHECK(SUCCEEDED(getVersion(&version)));CHECK(version.major>=6);
        WNDCLASSEXW window{sizeof(window)};window.hInstance=instance;window.lpfnWndProc=testWindowProc;window.lpszClassName=L"FocusGuard.UI.Regression";CHECK(RegisterClassExW(&window)!=0);
        {HiddenWindow hidden;categorySwitches(hidden.state);settingsRefresh(hidden.state);dualRuleListRefresh(hidden.state);protectedModeButtons(hidden.state);modalRebuildDeferral(hidden.state);}
        UnregisterClassW(window.lpszClassName,instance);
        std::cout<<checks<<" UI checks passed with COMCTL "<<version.major<<'.'<<version.minor<<" using hidden windows. No RPC, tray or installed app interaction.\n";return 0;
    }catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
