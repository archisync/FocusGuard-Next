#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <uxtheme.h>
#include <dwmapi.h>
#include <mmsystem.h>
#include <tlhelp32.h>
#include <appmodel.h>
#include <objidl.h>
#include <gdiplus.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <regex>
#include <set>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include "client.h"
#include "constants.h"
#include "settings.h"
#include "notifications.h"
#include "updates.h"

// This process is deliberately unprivileged. All state and policy decisions are
// made by the service; even destructive-looking UI actions use the same RPC API.
namespace {
using fg::Json;
using fg::SettingSupport;
using fg::settingSupport;
using fg::pauseOrOverrideSetting;
using Clock = std::chrono::steady_clock;
constexpr UINT WM_RPC = WM_APP + 1, WM_TRAY = WM_APP + 2;
constexpr UINT WM_TIME_WINDOWS_CHANGED = WM_APP + 3;
constexpr UINT WM_ALLOW_MULTIPLE_INSTANCES = WM_APP + 4;
constexpr UINT WM_REBUILD_CONTROLS = WM_APP + 5;
constexpr UINT WM_UPDATE_RESULT = WM_APP + 6;   // lParam: fg::UpdateInfo* owned by the receiver
constexpr wchar_t kWindowClass[] = L"FocusGuard.Main.Window";
constexpr wchar_t kFormClass[] = L"FocusGuard.Modal.Form";
#ifdef FG_TEST_BUILD
constexpr wchar_t kTitle[] = L"FocusGuard (Test Build)";
#else
constexpr wchar_t kTitle[] = L"FocusGuard";
#endif
HINSTANCE instance{};
HANDLE singletonMutex=nullptr;   // single-instance mutex, released before an upgrade restart
int dpi = 96;
int px(int n) { return MulDiv(n, dpi, 96); }
HFONT bodyFont{}, smallFont{}, titleFont{}, headingFont{}, monoFont{}, labelFont{}, iconFont{}, iconSmallFont{};
constexpr COLORREF kBrandBlue=RGB(2,132,199);
struct Palette {
    COLORREF background, surface, sidebar, text, muted, border, accent, accentSoft, accentText, positive, amber, red;
};
Palette colors{};
HBRUSH surfaceBrush{}, backgroundBrush{};
bool darkTheme = false;
double fontScale=1.0;
std::wstring wide(const std::string& s) { return fg::widen(s); }
std::string utf8(const std::wstring& s) { return fg::narrow(s); }
std::wstring str(const Json& j, const char* key, const std::wstring& fallback = L"") {
    if (!j.is_object() || !j.contains(key) || j[key].is_null()) return fallback;
    if (j[key].is_string()) return wide(j[key].get<std::string>());
    return wide(j[key].dump());
}
bool flag(const Json& j, const char* key, bool fallback = false) {
    if (!j.is_object() || !j.contains(key)) return fallback;
    if (j[key].is_boolean()) return j[key].get<bool>();
    if (j[key].is_number()) return j[key].get<int>() != 0;
    if (j[key].is_string()) return j[key].get<std::string>() == "true";
    return fallback;
}
int number(const Json& j, const char* key, int fallback = 0) {
    try { return j.at(key).get<int>(); } catch (...) { return fallback; }
}
std::int64_t integer64(const Json& j,const char* key,std::int64_t fallback=0){try{return j.at(key).get<std::int64_t>();}catch(...){return fallback;}}
Json appBlockEvents(const Json& snapshot){return snapshot.value(snapshot.contains("recent_app_blocks")?"recent_app_blocks":"events",Json::array());}
bool sameAppEventStream(const Json& before,const Json& after){
    if(before.contains("recent_app_blocks")!=after.contains("recent_app_blocks"))return false;
    auto previousPid=integer64(before.value("health",Json::object()),"service_pid"),currentPid=integer64(after.value("health",Json::object()),"service_pid");
    return !previousPid||!currentPid||previousPid==currentPid;
}
std::wstring durationText(std::int64_t seconds){seconds=std::max<std::int64_t>(0,seconds);auto days=seconds/86400;seconds%=86400;wchar_t value[64]{};swprintf_s(value,L"%02lld:%02lld:%02lld",static_cast<long long>(seconds/3600),static_cast<long long>((seconds%3600)/60),static_cast<long long>(seconds%60));return (days?std::to_wstring(days)+L"d ":L"")+value;}
std::wstring textOf(HWND h) {
    int len = GetWindowTextLengthW(h);
    std::wstring result(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(h, result.data(), len + 1); result.resize(len); return result;
}
void setText(HWND h, const std::wstring& text) { SetWindowTextW(h, text.c_str()); }
void fill(HDC dc, RECT r, COLORREF c) { HBRUSH b = CreateSolidBrush(c); FillRect(dc, &r, b); DeleteObject(b); }
void line(HDC dc, int x1, int y1, int x2, int y2, COLORREF c, int width = 1) {
    HPEN p = CreatePen(PS_SOLID, px(width), c); auto old = SelectObject(dc, p);
    MoveToEx(dc, px(x1), px(y1), nullptr); LineTo(dc, px(x2), px(y2)); SelectObject(dc, old); DeleteObject(p);
}
void label(HDC dc, const std::wstring& text, RECT r, HFONT font, COLORREF c, UINT format = DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS) {
    auto old = SelectObject(dc, font); SetTextColor(dc, c); SetBkMode(dc, TRANSPARENT); DrawTextW(dc, text.c_str(), -1, &r, format); SelectObject(dc, old);
}
RECT box(int x, int y, int w, int h) { return RECT{px(x), px(y), px(x + w), px(y + h)}; }
// Mixes `amount` percent of `to` into `from`; used for hover, pressed and disabled shades.
COLORREF blend(COLORREF from, COLORREF to, int amount) {
    auto mix=[amount](int a,int b){return static_cast<BYTE>(a+(b-a)*amount/100);};
    return RGB(mix(GetRValue(from),GetRValue(to)),mix(GetGValue(from),GetGValue(to)),mix(GetBValue(from),GetBValue(to)));
}
// GDI+ is part of Windows; it only supplies antialiased shapes. Started lazily so
// hidden-window tests and early paints need no explicit startup sequence.
bool gdiplusReady() {
    static ULONG_PTR token=0;
    static const bool ready=[]{Gdiplus::GdiplusStartupInput input;return Gdiplus::GdiplusStartup(&token,&input,nullptr)==Gdiplus::Ok;}();
    return ready;
}
Gdiplus::Color plusColor(COLORREF c){return Gdiplus::Color(255,GetRValue(c),GetGValue(c),GetBValue(c));}
void roundedPath(Gdiplus::GraphicsPath& path,float x,float y,float w,float h,float radius){
    float d=std::min({radius*2,w,h});if(d<=0.5f){path.AddRectangle(Gdiplus::RectF(x,y,w,h));return;}
    path.AddArc(x,y,d,d,180,90);path.AddArc(x+w-d,y,d,d,270,90);path.AddArc(x+w-d,y+h-d,d,d,0,90);path.AddArc(x,y+h-d,d,d,90,90);path.CloseFigure();
}
// Antialiased rounded rectangle in device pixels. A 1-pixel border is drawn on the
// outermost pixel ring; `thickness` > 1 draws an inner outline (focus rings).
void roundRectPx(HDC dc,RECT r,int radius,COLORREF fillColor,COLORREF border,bool filled=true,float thickness=1.0f){
    if(r.right<=r.left||r.bottom<=r.top)return;
    if(!gdiplusReady()){auto b=filled?CreateSolidBrush(fillColor):static_cast<HBRUSH>(GetStockObject(NULL_BRUSH));auto p=CreatePen(PS_SOLID,1,border);auto ob=SelectObject(dc,b),op=SelectObject(dc,p);RoundRect(dc,r.left,r.top,r.right,r.bottom,radius*2,radius*2);SelectObject(dc,ob);SelectObject(dc,op);if(filled)DeleteObject(b);DeleteObject(p);return;}
    Gdiplus::Graphics g(dc);g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    const float inset=thickness/2.0f-0.5f;
    Gdiplus::GraphicsPath path;roundedPath(path,r.left+inset,r.top+inset,r.right-r.left-1-2*inset,r.bottom-r.top-1-2*inset,static_cast<float>(radius)-inset);
    if(filled){Gdiplus::SolidBrush brush(plusColor(fillColor));g.FillPath(&brush,&path);}
    if(border!=fillColor||!filled){Gdiplus::Pen pen(plusColor(border),thickness);g.DrawPath(&pen,&path);}
}
void roundBox(HDC dc, int x, int y, int w, int h, COLORREF c, COLORREF border, int radius = 10) {
    roundRectPx(dc,box(x,y,w,h),std::max(1,px(radius)/2),c,border);
}
// Icons come from the Segoe MDL2 Assets font that ships with Windows 10 and 11.
namespace Icon {
constexpr wchar_t Add=0xE710,Edit=0xE70F,Delete=0xE74D,Lock=0xE72E,Unlock=0xE785,Settings=0xE713,Profiles=0xE81E,Calendar=0xE787,Chart=0xE9D2,
    History=0xE81C,Bug=0xEBE8,Shield=0xEA18,Import=0xE896,Export=0xE898,Refresh=0xE72C,Search=0xE721,ChevronDown=0xE70D,Check=0xE73E,
    Warning=0xE7BA,Info=0xE946,Copy=0xE8C8,Save=0xE74E,Pause=0xE769,Play=0xE768,Power=0xE7E8,Globe=0xE774,Apps=0xE71D,
    Swap=0xE8AB,MultiSelect=0xE762,Tag=0xE8EC,Diagnostic=0xE9D9,Key=0xE8D7,Bell=0xEA8F,Stopwatch=0xE916,Open=0xE8A7,Home=0xE80F;
}
// Checkbox state images for checklists (state 1 = unchecked, 2 = checked): a rounded
// box, filled with the accent and a white tick when checked. Drawn with alpha so the
// row's hover and selection colours show around it in both themes.
HIMAGELIST checkImages(){
    const int size=px(18),width=size+px(4);HIMAGELIST images=ImageList_Create(width,size,ILC_COLOR32,2,0);
    for(int checked=0;checked<2;++checked){
        BITMAPINFO info{};info.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);info.bmiHeader.biWidth=width;info.bmiHeader.biHeight=-size;info.bmiHeader.biPlanes=1;info.bmiHeader.biBitCount=32;info.bmiHeader.biCompression=BI_RGB;
        void* bits=nullptr;HBITMAP dib=CreateDIBSection(nullptr,&info,DIB_RGB_COLORS,&bits,nullptr,0);if(!dib)continue;
        if(gdiplusReady()){
            Gdiplus::Bitmap canvas(width,size,width*4,PixelFormat32bppPARGB,static_cast<BYTE*>(bits));Gdiplus::Graphics g(&canvas);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);g.Clear(Gdiplus::Color(0,0,0,0));
            const float x=static_cast<float>(px(2))+0.5f,y=1.5f,side=static_cast<float>(size)-3.0f;
            Gdiplus::GraphicsPath path;roundedPath(path,x,y,side,side,static_cast<float>(px(4)));
            Gdiplus::SolidBrush back(plusColor(checked?colors.accent:colors.surface));g.FillPath(&back,&path);
            Gdiplus::Pen edge(plusColor(checked?colors.accent:blend(colors.border,colors.text,30)),1.0f);g.DrawPath(&edge,&path);
            if(checked){Gdiplus::Pen tick(Gdiplus::Color(255,255,255,255),static_cast<float>(std::max(2,px(2))));tick.SetLineJoin(Gdiplus::LineJoinRound);tick.SetStartCap(Gdiplus::LineCapRound);tick.SetEndCap(Gdiplus::LineCapRound);
                const Gdiplus::PointF points[]={{x+side*0.26f,y+side*0.52f},{x+side*0.43f,y+side*0.69f},{x+side*0.75f,y+side*0.33f}};g.DrawLines(&tick,points,3);}
        }
        ImageList_Add(images,dib,nullptr);DeleteObject(dib);
    }
    return images;
}
void glyph(HDC dc, wchar_t code, RECT r, COLORREF c, HFONT font = nullptr) {
    wchar_t text[2]{code,0};label(dc,text,r,font?font:iconFont,c,DT_CENTER|DT_VCENTER|DT_SINGLELINE|DT_NOPREFIX);
}
void shield(HDC dc, int x, int y, int size, COLORREF c) {
    POINT points[] = {{px(x+size/2),px(y)}, {px(x+size),px(y+size/5)}, {px(x+size-2),px(y+size*3/5)}, {px(x+size/2),px(y+size)}, {px(x+2),px(y+size*3/5)}, {px(x),px(y+size/5)}};
    auto brush = CreateSolidBrush(c); auto pen = CreatePen(PS_SOLID, 1, c); auto ob=SelectObject(dc,brush);auto op=SelectObject(dc,pen);
    Polygon(dc, points, 6); SelectObject(dc,ob);SelectObject(dc,op);DeleteObject(brush);DeleteObject(pen);
    line(dc, x+size/4, y+size/2, x+size*2/5,y+size*2/3,RGB(255,255,255),2);
    line(dc, x+size*2/5,y+size*2/3,x+size*3/4,y+size/3,RGB(255,255,255),2);
#ifdef FG_TEST_BUILD
    int badge=std::max(8,size/3),bx=x+size-badge,by=y+size-badge;
    roundBox(dc,bx,by,badge,badge,RGB(251,191,36),RGB(180,116,13),3);
    HFONT badgeFont=CreateFontW(-px(std::max(7,size/4)),0,0,0,FW_BOLD,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Segoe UI");
    label(dc,L"T",box(bx,by,badge,badge),badgeFont,RGB(89,53,5),DT_CENTER|DT_VCENTER|DT_SINGLELINE);DeleteObject(badgeFont);
#endif
}
void watermark(HDC dc, RECT r) {
#ifdef FG_TEST_BUILD
    r.left = r.right-px(118);r.top=r.bottom-px(23);
    label(dc,L"TEST BUILD",r,smallFont,colors.amber,DT_RIGHT|DT_SINGLELINE|DT_VCENTER);
#else
    (void)dc; (void)r;
#endif
}
void fonts() {
    for (auto f : {bodyFont, smallFont, titleFont, headingFont, monoFont, labelFont, iconFont, iconSmallFont}) if(f)DeleteObject(f);
    auto make=[](double points, int weight, const wchar_t* name){return CreateFontW(-static_cast<int>(points*dpi*fontScale/72.0),0,0,0,weight,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,name);};
    bodyFont=make(10,FW_NORMAL,L"Segoe UI"); smallFont=make(9,FW_NORMAL,L"Segoe UI");
    titleFont=make(22,FW_SEMIBOLD,L"Segoe UI");headingFont=make(12,FW_SEMIBOLD,L"Segoe UI");monoFont=make(9,FW_NORMAL,L"Consolas");
    labelFont=make(9,FW_SEMIBOLD,L"Segoe UI");iconFont=make(12,FW_NORMAL,L"Segoe MDL2 Assets");iconSmallFont=make(9.5,FW_NORMAL,L"Segoe MDL2 Assets");
}
void theme(bool dark) {
    darkTheme=dark;
    colors=dark?Palette{RGB(14,21,31),RGB(22,31,44),RGB(17,25,36),RGB(232,240,247),RGB(140,160,180),RGB(44,58,76),kBrandBlue,RGB(14,48,70),RGB(125,211,252),RGB(52,211,153),RGB(236,177,78),RGB(242,125,134)}:
        Palette{RGB(244,247,250),RGB(255,255,255),RGB(238,243,248),RGB(17,34,51),RGB(91,109,128),RGB(218,226,235),kBrandBlue,RGB(224,242,254),RGB(3,105,161),RGB(5,150,105),RGB(180,113,10),RGB(191,63,79)};
    if(surfaceBrush)DeleteObject(surfaceBrush);if(backgroundBrush)DeleteObject(backgroundBrush);
    surfaceBrush=CreateSolidBrush(colors.surface);backgroundBrush=CreateSolidBrush(colors.background);
}
bool systemDark() { DWORD light=1,cb=sizeof(light);RegGetValueW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",L"AppsUseLightTheme",RRF_RT_REG_DWORD,nullptr,&light,&cb);return light==0; }
std::wstring localTime(std::int64_t epoch, bool date = true) {
    if (epoch<=0) return L"-";
    std::time_t t=static_cast<std::time_t>(epoch);std::tm tm{};localtime_s(&tm,&t);wchar_t buf[80]{};
    wcsftime(buf,80,date?L"%d %b %Y  %H:%M":L"%H:%M",&tm);return buf;
}
std::wstring timeValue(const Json& j, const char* key) { try { if(j.at(key).is_number())return localTime(j.at(key).get<std::int64_t>()); }catch(...){}return str(j,key); }
std::wstring preferenceKey(){return std::wstring(fg::RegistryRoot)+L"\\UI";}
bool cachedPreference(const wchar_t* name,bool fallback){DWORD value=fallback?1:0,bytes=sizeof(value);RegGetValueW(HKEY_CURRENT_USER,preferenceKey().c_str(),name,RRF_RT_REG_DWORD,nullptr,&value,&bytes);return value!=0;}
void cachePreference(const wchar_t* name,bool enabled){HKEY key{};if(RegCreateKeyExW(HKEY_CURRENT_USER,preferenceKey().c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr)==ERROR_SUCCESS){DWORD value=enabled?1:0;RegSetValueExW(key,name,0,REG_DWORD,reinterpret_cast<const BYTE*>(&value),sizeof(value));RegCloseKey(key);}}
HICON trayIconForStyle(const std::wstring& style){
    HICON source=static_cast<HICON>(LoadImageW(instance,MAKEINTRESOURCEW(101),IMAGE_ICON,px(32),px(32),LR_DEFAULTCOLOR));if(!source)return CopyIcon(LoadIconW(nullptr,IDI_SHIELD));if(style==L"color")return source;
    ICONINFO info{};if(!GetIconInfo(source,&info))return source;BITMAP bitmap{};GetObjectW(info.hbmColor,sizeof(bitmap),&bitmap);BITMAPINFO dib{};dib.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);dib.bmiHeader.biWidth=bitmap.bmWidth;dib.bmiHeader.biHeight=-bitmap.bmHeight;dib.bmiHeader.biPlanes=1;dib.bmiHeader.biBitCount=32;dib.bmiHeader.biCompression=BI_RGB;
    std::vector<BYTE> pixels(static_cast<size_t>(bitmap.bmWidth)*bitmap.bmHeight*4);HDC dc=GetDC(nullptr);bool read=GetDIBits(dc,info.hbmColor,0,bitmap.bmHeight,pixels.data(),&dib,DIB_RGB_COLORS)!=0;
    HICON result{};if(read){bool white=style==L"white"||(style==L"monochrome"&&darkTheme);for(int y=0;y<bitmap.bmHeight;++y)for(int x=0;x<bitmap.bmWidth;++x){auto i=(static_cast<size_t>(y)*bitmap.bmWidth+x)*4;if(!pixels[i+3])continue;if(fg::TestBuild&&x>=bitmap.bmWidth*60/100&&y>=bitmap.bmHeight*65/100)continue;bool check=pixels[i+2]>190&&pixels[i+1]>210;BYTE value=white?(check?24:245):(check?255:30);pixels[i]=pixels[i+1]=pixels[i+2]=value;}
        void* target{};HBITMAP colored=CreateDIBSection(dc,&dib,DIB_RGB_COLORS,&target,nullptr,0);if(colored){memcpy(target,pixels.data(),pixels.size());ICONINFO replacement=info;replacement.hbmColor=colored;result=CreateIconIndirect(&replacement);DeleteObject(colored);}}
    ReleaseDC(nullptr,dc);if(info.hbmColor)DeleteObject(info.hbmColor);if(info.hbmMask)DeleteObject(info.hbmMask);if(result){DestroyIcon(source);return result;}return source;
}
std::wstring fileDialog(HWND owner, bool save, const wchar_t* filter, const wchar_t* ext, const wchar_t* name=L"") {
    wchar_t path[32768]{};wcsncpy_s(path,name,_TRUNCATE);
    OPENFILENAMEW o{sizeof(o)};o.hwndOwner=owner;o.lpstrFile=path;o.nMaxFile=32768;o.lpstrFilter=filter;o.lpstrDefExt=ext;
    o.Flags=OFN_EXPLORER|OFN_NOCHANGEDIR|OFN_PATHMUSTEXIST|(save?OFN_OVERWRITEPROMPT:OFN_FILEMUSTEXIST);
    return (save?GetSaveFileNameW(&o):GetOpenFileNameW(&o))?path:L"";
}
bool confirm(HWND owner, const std::wstring& text) { return MessageBoxW(owner,text.c_str(),kTitle,MB_ICONQUESTION|MB_YESNO|MB_DEFBUTTON2)==IDYES; }
void message(HWND owner, const std::wstring& text, bool error = false) {MessageBoxW(owner,text.c_str(),kTitle,MB_OK|(error?MB_ICONWARNING:MB_ICONINFORMATION));}

struct Field {
    std::string key;
    std::wstring label, value;
    enum Kind {Text, Password, Combo, Check, Multiline, Suggest, Checklist, TimeWindows} kind=Text;
    std::vector<std::wstring> choices;
    HWND control{};
    std::vector<int> choiceIds;
    int column=-1;
};
constexpr wchar_t kTimeWindowsClass[]=L"FocusGuard.Schedule.TimeWindows";
Json timeWindowValues(HWND h);
int fieldHeight(const Field& field){return field.kind==Field::Multiline?131:field.kind==Field::Checklist?164:field.kind==Field::TimeWindows?223:field.kind==Field::Check?46:67;}
struct Form {
    HWND hwnd{},owner{};
    std::wstring title,description,submit=L"Save";
    std::vector<Field> fields;
    std::function<bool(const Json&)> accept;
    std::function<void(const Json&,HWND)> extra;
    std::function<void(int,const Json&)> change;
    std::wstring extraLabel;
    bool done=false, accepted=false;
    int scroll=0,viewport=0;
    int width=600,height=400;
    Json values() {
        Json j=Json::object();for(auto&f:fields){if(f.kind==Field::Check)j[f.key]=GetPropW(f.control,L"Checked")!=nullptr;else if(f.kind==Field::Checklist){j[f.key]=Json::array();for(int i=0;i<ListView_GetItemCount(f.control);++i)if(ListView_GetCheckState(f.control,i))j[f.key].push_back(i<static_cast<int>(f.choiceIds.size())?f.choiceIds[i]:i);}else if(f.kind==Field::TimeWindows)j[f.key]=timeWindowValues(f.control);else j[f.key]=utf8(textOf(f.control));}return j;
    }
};
// ---- Native control styling -------------------------------------------------
// Every control is a standard Win32/COMCTL control. Subclasses only replace the
// dated chrome (3D edges, XP-era combo frames, square buttons) with flat,
// antialiased painting that follows the light/dark palette.
void setBackdrop(HWND h,COLORREF c){SetPropW(h,L"Backdrop",reinterpret_cast<HANDLE>(static_cast<INT_PTR>(c|0x01000000)));}
COLORREF backdrop(HWND h){
    if(auto value=reinterpret_cast<INT_PTR>(GetPropW(h,L"Backdrop")))return static_cast<COLORREF>(value&0xFFFFFF);
    wchar_t parent[64]{};GetClassNameW(GetParent(h),parent,64);
    return !wcscmp(parent,kFormClass)||!wcscmp(parent,kTimeWindowsClass)?colors.surface:colors.background;
}
void clearStyleProps(HWND h){for(auto name:{L"Primary",L"Selected",L"Tab",L"Flat",L"Toggle",L"Checked",L"Hot",L"Icon",L"Backdrop",L"SearchIcon"})RemovePropW(h,name);}
void trackHover(HWND h){if(GetPropW(h,L"Hot"))return;SetPropW(h,L"Hot",reinterpret_cast<HANDLE>(1));TRACKMOUSEEVENT track{sizeof(track),TME_LEAVE,h,0};TrackMouseEvent(&track);InvalidateRect(h,nullptr,FALSE);}
// List headers are painted flat: muted semibold captions, short dividers and one
// baseline, instead of the themed gradient bar with full-height separators.
LRESULT CALLBACK headerProc(HWND h,UINT m,WPARAM w,LPARAM l,UINT_PTR id,DWORD_PTR){
    switch(m){
    case WM_ERASEBKGND:return 1;
    case WM_PAINT:{
        PAINTSTRUCT ps{};HDC target=BeginPaint(h,&ps);RECT rc{};GetClientRect(h,&rc);
        HDC dc=CreateCompatibleDC(target);HBITMAP bitmap=CreateCompatibleBitmap(target,std::max(1L,rc.right),std::max(1L,rc.bottom));auto oldBitmap=SelectObject(dc,bitmap);
        fill(dc,rc,colors.surface);
        const int count=Header_GetItemCount(h);
        for(int i=0;i<count;++i){
            RECT item{};Header_GetItemRect(h,i,&item);wchar_t text[160]{};HDITEMW info{};info.mask=HDI_TEXT|HDI_FORMAT;info.pszText=text;info.cchTextMax=160;Header_GetItem(h,i,&info);
            RECT caption{item.left+px(6),item.top,item.right-px(8),item.bottom};
            label(dc,text,caption,labelFont,colors.muted,DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX|((info.fmt&HDF_JUSTIFYMASK)==HDF_RIGHT?DT_RIGHT:DT_LEFT));
            if(i+1<count){const int inset=(item.bottom-item.top)/3;RECT divider{item.right-1,item.top+inset,item.right,item.bottom-inset};fill(dc,divider,colors.border);}
        }
        fill(dc,RECT{0,rc.bottom-1,rc.right,rc.bottom},colors.border);
        BitBlt(target,0,0,rc.right,rc.bottom,dc,0,0,SRCCOPY);SelectObject(dc,oldBitmap);DeleteObject(bitmap);DeleteDC(dc);EndPaint(h,&ps);return 0;}
    case WM_NCDESTROY:RemoveWindowSubclass(h,headerProc,id);break;
    }
    return DefSubclassProc(h,m,w,l);
}
// Every themed list view draws a faint vertical line at each column edge (the theme's
// "column detail" part) and no style turns it off. After each paint the pixels just
// left of the edge, which are always row background, are copied over the line.
bool isListView(HWND h){wchar_t name[32]{};GetClassNameW(h,name,32);return !wcscmp(name,WC_LISTVIEWW);}
LRESULT listCustomDraw(LPARAM l){
    auto draw=reinterpret_cast<NMCUSTOMDRAW*>(l);
    if(draw->dwDrawStage==CDDS_PREPAINT)return CDRF_NOTIFYPOSTPAINT;
    if(draw->dwDrawStage!=CDDS_POSTPAINT)return CDRF_DODEFAULT;
    HWND list=draw->hdr.hwndFrom,header=ListView_GetHeader(list);if(!header)return CDRF_DODEFAULT;
    RECT client{};GetClientRect(list,&client);RECT bar{};GetWindowRect(header,&bar);MapWindowPoints(nullptr,list,reinterpret_cast<POINT*>(&bar),2);
    const int top=IsWindowVisible(header)?std::max(0L,bar.bottom):0,count=Header_GetItemCount(header),strip=px(2),offset=px(3);
    for(int i=0;i<count;++i){RECT item{};Header_GetItemRect(header,i,&item);MapWindowPoints(header,list,reinterpret_cast<POINT*>(&item),2);
        const int x=item.right-strip;if(x-offset<0||x>=client.right)continue;
        BitBlt(draw->hdc,x,top,strip,client.bottom-top,draw->hdc,x-offset,top,SRCCOPY);}
    return CDRF_DODEFAULT;
}
void themeList(HWND list){
    // "Explorer" gives the modern selection highlight and thin scrollbars.
    SetWindowTheme(list,darkTheme?L"DarkMode_Explorer":L"Explorer",nullptr);
    if(HWND header=ListView_GetHeader(list)){SendMessageW(header,WM_SETFONT,reinterpret_cast<WPARAM>(labelFont),FALSE);SetWindowSubclass(header,headerProc,1,0);}
}
void windowChrome(HWND h){
    BOOL dark=darkTheme;DwmSetWindowAttribute(h,20,&dark,sizeof(dark));
    // Windows 11 caption/border colours; ignored on Windows 10.
    COLORREF caption=colors.surface,border=colors.border,captionText=colors.text;
    DwmSetWindowAttribute(h,35,&caption,sizeof(caption));DwmSetWindowAttribute(h,34,&border,sizeof(border));DwmSetWindowAttribute(h,36,&captionText,sizeof(captionText));
}
LRESULT CALLBACK buttonProc(HWND h,UINT m,WPARAM w,LPARAM l,UINT_PTR id,DWORD_PTR){
    switch(m){
    case WM_MOUSEMOVE:trackHover(h);break;
    case WM_MOUSELEAVE:RemovePropW(h,L"Hot");InvalidateRect(h,nullptr,FALSE);break;
    // Owner-drawn buttons turn a quick second click into BN_DOUBLECLICKED. Treat it as a click.
    case WM_LBUTTONDBLCLK:return DefSubclassProc(h,WM_LBUTTONDOWN,w,l);
    case WM_ERASEBKGND:return 1;
    case WM_NCDESTROY:clearStyleProps(h);RemoveWindowSubclass(h,buttonProc,id);break;
    }
    return DefSubclassProc(h,m,w,l);
}
// Single-line edits get vertically centred text and a flat rounded frame drawn in
// the non-client area; the text itself is still drawn by the native EDIT control.
LRESULT CALLBACK editProc(HWND h,UINT m,WPARAM w,LPARAM l,UINT_PTR id,DWORD_PTR){
    switch(m){
    case WM_NCCALCSIZE:{
        LRESULT result=DefSubclassProc(h,m,w,l);RECT& r=w?reinterpret_cast<NCCALCSIZE_PARAMS*>(l)->rgrc[0]:*reinterpret_cast<RECT*>(l);
        const bool multiline=(GetWindowLongPtrW(h,GWL_STYLE)&ES_MULTILINE)!=0;int padY=px(6);
        if(!multiline){HDC dc=GetDC(h);auto old=SelectObject(dc,reinterpret_cast<HFONT>(SendMessageW(h,WM_GETFONT,0,0)));TEXTMETRICW tm{};GetTextMetricsW(dc,&tm);SelectObject(dc,old);ReleaseDC(h,dc);padY=std::max(1,static_cast<int>(r.bottom-r.top-tm.tmHeight)/2);}
        r.left+=px(9)+(GetPropW(h,L"SearchIcon")?px(20):0);r.right-=multiline?px(2):px(9);r.top+=padY;r.bottom-=padY;
        r.right=std::max(r.right,r.left);r.bottom=std::max(r.bottom,r.top);return result;}
    case WM_NCPAINT:{
        const auto style=GetWindowLongPtrW(h,GWL_STYLE);if(style&(WS_VSCROLL|WS_HSCROLL))DefSubclassProc(h,m,w,l);
        HDC dc=GetWindowDC(h);RECT window{};GetWindowRect(h,&window);const POINT origin{window.left,window.top};OffsetRect(&window,-origin.x,-origin.y);
        RECT client{};GetClientRect(h,&client);MapWindowPoints(h,nullptr,reinterpret_cast<POINT*>(&client),2);OffsetRect(&client,-origin.x,-origin.y);ExcludeClipRect(dc,client.left,client.top,client.right,client.bottom);
        SCROLLBARINFO bar{sizeof(bar)};if((style&WS_VSCROLL)&&GetScrollBarInfo(h,OBJID_VSCROLL,&bar)&&!(bar.rgstate[0]&STATE_SYSTEM_INVISIBLE)){OffsetRect(&bar.rcScrollBar,-origin.x,-origin.y);ExcludeClipRect(dc,bar.rcScrollBar.left,bar.rcScrollBar.top,bar.rcScrollBar.right,bar.rcScrollBar.bottom);}
        const bool focused=GetFocus()==h,enabled=IsWindowEnabled(h),hot=GetPropW(h,L"Hot")!=nullptr;const COLORREF back=backdrop(h);
        fill(dc,window,back);roundRectPx(dc,window,px(4),enabled?colors.surface:back,focused?colors.accent:hot?blend(colors.border,colors.text,22):colors.border);
        if(focused){RECT accent{window.left+px(3),window.bottom-px(2),window.right-px(3),window.bottom};fill(dc,accent,colors.accent);}
        if(GetPropW(h,L"SearchIcon"))glyph(dc,Icon::Search,RECT{window.left+px(9),window.top,window.left+px(27),window.bottom},colors.muted,iconSmallFont);
        ReleaseDC(h,dc);return 0;}
    case WM_NCHITTEST:{LRESULT hit=DefSubclassProc(h,m,w,l);return hit==HTNOWHERE||hit==HTBORDER?HTCLIENT:hit;}
    case WM_SETFOCUS:case WM_KILLFOCUS:case WM_ENABLE:{LRESULT result=DefSubclassProc(h,m,w,l);SendMessageW(h,WM_NCPAINT,1,0);return result;}
    case WM_MOUSEMOVE:if(!GetPropW(h,L"Hot")){SetPropW(h,L"Hot",reinterpret_cast<HANDLE>(1));TRACKMOUSEEVENT track{sizeof(track),TME_LEAVE,h,0};TrackMouseEvent(&track);SendMessageW(h,WM_NCPAINT,1,0);}break;
    case WM_MOUSELEAVE:RemovePropW(h,L"Hot");SendMessageW(h,WM_NCPAINT,1,0);break;
    case WM_NCDESTROY:clearStyleProps(h);RemoveWindowSubclass(h,editProc,id);break;
    }
    return DefSubclassProc(h,m,w,l);
}
std::wstring comboText(HWND h,LRESULT index){
    std::wstring text;if(index<0)return text;auto length=SendMessageW(h,CB_GETLBTEXTLEN,index,0);
    if(length>0){text.resize(static_cast<size_t>(length)+1);SendMessageW(h,CB_GETLBTEXT,index,reinterpret_cast<LPARAM>(text.data()));text.resize(static_cast<size_t>(length));}
    return text;
}
// Drop-down lists keep the native COMCTL combo behaviour (keyboard, wheel, list,
// accessibility) but paint their closed state as a flat field with a chevron.
LRESULT CALLBACK comboProc(HWND h,UINT m,WPARAM w,LPARAM l,UINT_PTR id,DWORD_PTR){
    switch(m){
    case WM_PAINT:{
        PAINTSTRUCT ps{};HDC target=BeginPaint(h,&ps);RECT r{};GetClientRect(h,&r);
        HDC dc=CreateCompatibleDC(target);HBITMAP bitmap=CreateCompatibleBitmap(target,std::max(1L,r.right),std::max(1L,r.bottom));auto oldBitmap=SelectObject(dc,bitmap);
        const bool enabled=IsWindowEnabled(h),dropped=SendMessageW(h,CB_GETDROPPEDSTATE,0,0)!=0,focused=GetFocus()==h,hot=GetPropW(h,L"Hot")!=nullptr;const COLORREF back=backdrop(h);
        fill(dc,r,back);roundRectPx(dc,r,px(4),!enabled?back:hot&&!dropped?blend(colors.surface,colors.text,4):colors.surface,dropped||focused?colors.accent:hot?blend(colors.border,colors.text,22):colors.border);
        if(focused&&!dropped){RECT accent{px(3),r.bottom-px(2),r.right-px(3),r.bottom};fill(dc,accent,colors.accent);}
        label(dc,comboText(h,SendMessageW(h,CB_GETCURSEL,0,0)),RECT{px(10),0,r.right-px(30),r.bottom},bodyFont,enabled?colors.text:colors.muted,DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX);
        glyph(dc,Icon::ChevronDown,RECT{r.right-px(30),0,r.right-px(8),r.bottom},enabled?colors.muted:blend(colors.muted,back,50),iconSmallFont);
        BitBlt(target,0,0,r.right,r.bottom,dc,0,0,SRCCOPY);SelectObject(dc,oldBitmap);DeleteObject(bitmap);DeleteDC(dc);EndPaint(h,&ps);return 0;}
    case WM_ERASEBKGND:return 1;
    case WM_MOUSEMOVE:trackHover(h);break;
    case WM_MOUSELEAVE:RemovePropW(h,L"Hot");InvalidateRect(h,nullptr,FALSE);break;
    case WM_NCDESTROY:clearStyleProps(h);RemoveWindowSubclass(h,comboProc,id);break;
    // The control may paint its selection directly; repaint the flat field afterwards.
    case WM_KEYDOWN:case WM_KEYUP:case WM_CHAR:case WM_LBUTTONDOWN:case WM_LBUTTONUP:case WM_MOUSEWHEEL:case WM_SETFOCUS:case WM_KILLFOCUS:
    case WM_ENABLE:case WM_SETTEXT:case WM_CAPTURECHANGED:case CB_SETCURSEL:case CB_SHOWDROPDOWN:{
        LRESULT result=DefSubclassProc(h,m,w,l);if(IsWindow(h))InvalidateRect(h,nullptr,FALSE);return result;}
    }
    return DefSubclassProc(h,m,w,l);
}
void comboNotification(WPARAM w,LPARAM l){if(l&&(HIWORD(w)==CBN_DROPDOWN||HIWORD(w)==CBN_CLOSEUP))InvalidateRect(reinterpret_cast<HWND>(l),nullptr,FALSE);}
HWND control(HWND owner, const wchar_t* klass, const std::wstring& title, DWORD style, int id, int x, int y, int w, int h, DWORD ex=0) {
    const bool edit=!_wcsicmp(klass,L"EDIT"),combo=!_wcsicmp(klass,WC_COMBOBOXW),button=!_wcsicmp(klass,L"BUTTON"),listView=!_wcsicmp(klass,WC_LISTVIEWW);
    const bool dropList=combo&&(style&3)==CBS_DROPDOWNLIST;
    if(edit)ex&=~WS_EX_CLIENTEDGE;
    if(listView&&(ex&WS_EX_CLIENTEDGE)){ex&=~WS_EX_CLIENTEDGE;style|=WS_BORDER;}  // flat 1px theme border, not a 3D well
    if(dropList)style|=CBS_OWNERDRAWFIXED|CBS_HASSTRINGS;
    auto result=CreateWindowExW(ex,klass,title.c_str(),WS_CHILD|WS_VISIBLE|style,px(x),px(y),px(w),px(h),owner,reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),instance,nullptr);
    if(!result)return result;
    SendMessageW(result,WM_SETFONT,reinterpret_cast<WPARAM>(bodyFont),TRUE);
    if(button&&(style&BS_TYPEMASK)==BS_OWNERDRAW)SetWindowSubclass(result,buttonProc,1,0);
    else if(edit){SetWindowSubclass(result,editProc,1,0);SetWindowTheme(result,darkTheme?L"DarkMode_Explorer":L"Explorer",nullptr);SetWindowPos(result,nullptr,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_NOZORDER|SWP_NOACTIVATE|SWP_FRAMECHANGED);}
    else if(dropList){SetWindowSubclass(result,comboProc,1,0);COMBOBOXINFO info{sizeof(info)};if(GetComboBoxInfo(result,&info)&&info.hwndList)SetWindowTheme(info.hwndList,darkTheme?L"DarkMode_Explorer":L"Explorer",nullptr);}
    else if(combo&&darkTheme)SetWindowTheme(result,L"DarkMode_CFD",nullptr);
    else if(listView)themeList(result);
    return result;
}
void searchStyle(HWND edit){if(!edit)return;SetPropW(edit,L"SearchIcon",reinterpret_cast<HANDLE>(1));SetWindowPos(edit,nullptr,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_NOZORDER|SWP_NOACTIVATE|SWP_FRAMECHANGED);}
void drawMenuItem(const DRAWITEMSTRUCT* d);
void measureMenuItem(MEASUREITEMSTRUCT* m);
bool measureItem(MEASUREITEMSTRUCT* m){
    if(m->CtlType==ODT_COMBOBOX){m->itemHeight=m->itemID==static_cast<UINT>(-1)?px(24):px(30);return true;}
    if(m->CtlType==ODT_MENU){measureMenuItem(m);return true;}
    return false;
}
void drawComboItem(const DRAWITEMSTRUCT* d){
    RECT r=d->rcItem;const bool field=(d->itemState&ODS_COMBOBOXEDIT)!=0,selected=(d->itemState&ODS_SELECTED)!=0&&!field;
    fill(d->hDC,r,colors.surface);if(d->itemID==static_cast<UINT>(-1))return;
    COLORREF text=colors.text;
    if(selected){RECT pill=r;InflateRect(&pill,-px(4),-px(1));roundRectPx(d->hDC,pill,px(4),colors.accentSoft,colors.accentSoft);text=colors.accentText;}
    RECT area=r;area.left+=px(field?6:12);area.right-=px(8);label(d->hDC,comboText(d->hwndItem,d->itemID),area,bodyFont,text,DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX);
}
void drawButton(const DRAWITEMSTRUCT* d) {
    if(d->CtlType==ODT_MENU){drawMenuItem(d);return;}
    if(d->CtlType==ODT_COMBOBOX){drawComboItem(d);return;}
    if(d->CtlType!=ODT_BUTTON)return;
    HWND b=d->hwndItem;const int w=d->rcItem.right-d->rcItem.left,h=d->rcItem.bottom-d->rcItem.top;if(w<=0||h<=0)return;
    HDC dc=CreateCompatibleDC(d->hDC);HBITMAP bitmap=CreateCompatibleBitmap(d->hDC,w,h);auto oldBitmap=SelectObject(dc,bitmap);const RECT r{0,0,w,h};
    const bool primary=GetPropW(b,L"Primary")!=nullptr,selected=GetPropW(b,L"Selected")!=nullptr,tab=GetPropW(b,L"Tab")!=nullptr,flat=GetPropW(b,L"Flat")!=nullptr,toggle=GetPropW(b,L"Toggle")!=nullptr,hot=GetPropW(b,L"Hot")!=nullptr;
    const bool pressed=(d->itemState&ODS_SELECTED)!=0,disabled=(d->itemState&ODS_DISABLED)!=0,focus=(d->itemState&ODS_FOCUS)!=0&&!(d->itemState&ODS_NOFOCUSRECT);
    const COLORREF back=backdrop(b);fill(dc,r,back);
    const std::wstring text=textOf(b);auto icon=static_cast<wchar_t>(reinterpret_cast<INT_PTR>(GetPropW(b,L"Icon")));
    constexpr UINT single=DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX;
    if(toggle){
        // A switch replaces the classic checkbox; it reads the same in light and dark themes.
        const bool on=GetPropW(b,L"Checked")!=nullptr;const int tw=px(40),th=px(20),ty=(h-th)/2;const RECT track{px(4),ty,px(4)+tw,ty+th};
        const COLORREF onFill=hot?blend(colors.accent,RGB(0,0,0),10):colors.accent,offLine=disabled?blend(colors.muted,back,40):hot?colors.text:colors.muted;
        roundRectPx(dc,track,th/2,disabled?back:on?onFill:back,on&&!disabled?onFill:offLine);
        const int knob=on?px(12):px(10),kx=on?track.right-px(4)-knob:track.left+px(5),ky=ty+(th-knob)/2;const COLORREF knobColor=on&&!disabled?RGB(255,255,255):offLine;
        roundRectPx(dc,RECT{kx,ky,kx+knob,ky+knob},knob/2,knobColor,knobColor);
        label(dc,text,RECT{track.right+px(10),0,w,h},bodyFont,disabled?colors.muted:colors.text,single);
        if(focus){RECT ring=track;InflateRect(&ring,px(3),px(3));roundRectPx(dc,ring,th/2+px(3),colors.accent,colors.accent,false,static_cast<float>(px(2)));}
    }else if(tab){
        const bool current=selected&&!flat,shaded=!disabled&&(hot||pressed||(flat&&selected));
        if(shaded){RECT pill=r;if(!flat)InflateRect(&pill,0,-px(3));const COLORREF shade=blend(back,colors.text,pressed?11:6);roundRectPx(dc,pill,px(5),shade,shade);}
        label(dc,text,r,bodyFont,disabled?colors.muted:current?colors.accentText:colors.text,DT_CENTER|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX);
        if(!flat)fill(dc,RECT{0,h-1,w,h},colors.border);
        if(current){const int half=std::min(w/2-px(6),px(26));roundRectPx(dc,RECT{w/2-half,h-px(3),w/2+half,h},px(1),colors.accent,colors.accent);}
        if(focus)roundRectPx(dc,r,px(5),colors.accent,colors.accent,false,static_cast<float>(px(2)));
    }else{
        COLORREF fillColor,border,textColor,iconColor;
        if(disabled){fillColor=blend(back,colors.surface,40);border=blend(colors.border,back,30);textColor=iconColor=blend(colors.muted,back,25);}
        else if(primary){fillColor=pressed?blend(colors.accent,RGB(0,0,0),20):hot?blend(colors.accent,RGB(0,0,0),10):colors.accent;border=fillColor;textColor=iconColor=RGB(255,255,255);}
        else if(selected){fillColor=colors.accentSoft;border=blend(colors.accentSoft,colors.accent,35);textColor=iconColor=colors.accentText;}
        else{fillColor=pressed?blend(colors.surface,colors.text,10):hot?blend(colors.surface,colors.text,5):colors.surface;border=hot?blend(colors.border,colors.text,18):colors.border;textColor=colors.text;iconColor=colors.accent;}
        roundRectPx(dc,r,px(5),fillColor,border);
        // Icon and caption are centred as a group; the icon is dropped when space is short.
        auto old=SelectObject(dc,bodyFont);SIZE size{};GetTextExtentPoint32W(dc,text.c_str(),static_cast<int>(text.size()),&size);SelectObject(dc,old);
        const int iconWidth=px(16),gap=px(7),padding=px(12);if(icon&&size.cx+iconWidth+gap+2*padding>w)icon=0;
        int left=std::max(padding,(w-static_cast<int>(size.cx)-(icon?iconWidth+gap:0))/2);if(!icon&&size.cx+2*padding>w)left=px(6);
        if(icon){glyph(dc,icon,RECT{left,0,left+iconWidth,h},iconColor,iconSmallFont);left+=iconWidth+gap;}
        label(dc,text,RECT{left,0,w-px(6),h},bodyFont,textColor,single);
        if(focus){if(primary){RECT ring=r;InflateRect(&ring,-px(2),-px(2));roundRectPx(dc,ring,px(4),RGB(255,255,255),RGB(255,255,255),false);}else roundRectPx(dc,r,px(5),colors.accent,colors.accent,false,static_cast<float>(px(2)));}
    }
    BitBlt(d->hDC,d->rcItem.left,d->rcItem.top,w,h,dc,0,0,SRCCOPY);SelectObject(dc,oldBitmap);DeleteObject(bitmap);DeleteDC(dc);
}
LRESULT CALLBACK formProc(HWND h,UINT m,WPARAM w,LPARAM l) {
    auto*f=reinterpret_cast<Form*>(GetWindowLongPtrW(h,GWLP_USERDATA));
    if(m==WM_NCCREATE){f=static_cast<Form*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);f->hwnd=h;SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(f));}
    if(!f)return DefWindowProcW(h,m,w,l);
    switch(m){
    case WM_VSCROLL:case WM_MOUSEWHEEL:{int old=f->scroll;int target=old;
        if(m==WM_MOUSEWHEEL)target-=GET_WHEEL_DELTA_WPARAM(w)/WHEEL_DELTA*px(45);
        else{SCROLLINFO si{sizeof(si),SIF_TRACKPOS};GetScrollInfo(h,SB_VERT,&si);switch(LOWORD(w)){case SB_LINEUP:target-=px(30);break;case SB_LINEDOWN:target+=px(30);break;case SB_PAGEUP:target-=f->viewport;break;case SB_PAGEDOWN:target+=f->viewport;break;case SB_THUMBTRACK:target=si.nTrackPos;break;}}
        f->scroll=std::clamp(target,0,std::max(0,px(f->height)-f->viewport));if(old!=f->scroll){for(HWND child=GetWindow(h,GW_CHILD);child;child=GetWindow(child,GW_HWNDNEXT)){RECT r{};GetWindowRect(child,&r);MapWindowPoints(nullptr,h,reinterpret_cast<POINT*>(&r),2);SetWindowPos(child,nullptr,r.left,r.top+old-f->scroll,0,0,SWP_NOSIZE|SWP_NOZORDER);}SetScrollPos(h,SB_VERT,f->scroll,TRUE);InvalidateRect(h,nullptr,TRUE);}return 0;}
    case WM_NOTIFY:if(auto n=reinterpret_cast<NMHDR*>(l);n&&n->code==NM_CUSTOMDRAW&&isListView(n->hwndFrom))return listCustomDraw(l);break;
    case WM_SIZE:{f->viewport=HIWORD(l);SCROLLINFO si{sizeof(si),SIF_RANGE|SIF_PAGE|SIF_POS};si.nMin=0;si.nMax=px(f->height)-1;si.nPage=f->viewport;si.nPos=f->scroll;SetScrollInfo(h,SB_VERT,&si,TRUE);return 0;}
    case WM_CREATE:{
        int columns=f->fields.size()>8?2:1;int colWidth=(f->width-64-(columns-1)*24)/columns;
        int rows=static_cast<int>((f->fields.size()+columns-1)/columns);
        int positions[2]={140,140};
        for(size_t i=0;i<f->fields.size();++i){auto&field=f->fields[i];int col=field.column>=0?std::min(field.column,columns-1):static_cast<int>(i)/rows;int x=32+col*(colWidth+24);int fy=positions[col];positions[col]+=fieldHeight(field);
            if(field.kind!=Field::Check)SendMessageW(control(h,L"STATIC",field.label,SS_NOPREFIX,0,x,fy,colWidth,20),WM_SETFONT,reinterpret_cast<WPARAM>(labelFont),TRUE);
            if(field.kind==Field::Check){field.control=control(h,L"BUTTON",field.label,WS_TABSTOP|BS_OWNERDRAW,100+static_cast<int>(i),x,fy+4,colWidth,34);SetPropW(field.control,L"Toggle",reinterpret_cast<HANDLE>(1));if(field.value==L"true")SetPropW(field.control,L"Checked",reinterpret_cast<HANDLE>(1));}
            else if(field.kind==Field::Checklist){field.control=control(h,WC_LISTVIEWW,L"",WS_TABSTOP|WS_BORDER|LVS_REPORT|LVS_NOCOLUMNHEADER|LVS_SHOWSELALWAYS,100+static_cast<int>(i),x,fy+24,colWidth,128);ListView_SetExtendedListViewStyle(field.control,LVS_EX_CHECKBOXES|LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER);ListView_SetImageList(field.control,checkImages(),LVSIL_STATE);ListView_SetImageList(field.control,ImageList_Create(1,px(28),ILC_COLOR32,1,1),LVSIL_SMALL);ListView_SetBkColor(field.control,colors.surface);ListView_SetTextBkColor(field.control,colors.surface);ListView_SetTextColor(field.control,colors.text);LVCOLUMNW column{};column.mask=LVCF_WIDTH;column.cx=px(colWidth-24);ListView_InsertColumn(field.control,0,&column);Json selected=Json::array();try{selected=Json::parse(utf8(field.value));}catch(...){}for(size_t ci=0;ci<field.choices.size();++ci){LVITEMW item{};item.mask=LVIF_TEXT;item.iItem=static_cast<int>(ci);item.pszText=field.choices[ci].data();ListView_InsertItem(field.control,&item);int id=ci<field.choiceIds.size()?field.choiceIds[ci]:static_cast<int>(ci);ListView_SetCheckState(field.control,ci,std::find(selected.begin(),selected.end(),Json(id))!=selected.end());}}
            else if(field.kind==Field::TimeWindows)field.control=control(h,kTimeWindowsClass,field.value,WS_TABSTOP,100+static_cast<int>(i),x,fy+24,colWidth,187,WS_EX_CONTROLPARENT);
            else if(field.kind==Field::Combo||field.kind==Field::Suggest){field.control=control(h,WC_COMBOBOXW,L"",WS_TABSTOP|(field.kind==Field::Combo?CBS_DROPDOWNLIST:CBS_DROPDOWN)|WS_VSCROLL,100+static_cast<int>(i),x,fy+24,colWidth,250);int selected=0;for(size_t ci=0;ci<field.choices.size();++ci){SendMessageW(field.control,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(field.choices[ci].c_str()));if(field.choices[ci]==field.value)selected=static_cast<int>(ci);}if(field.kind==Field::Combo)SendMessageW(field.control,CB_SETCURSEL,selected,0);else setText(field.control,field.value);}
            else{DWORD style=WS_TABSTOP|ES_AUTOHSCROLL;int fh=31;if(field.kind==Field::Password)style|=ES_PASSWORD;if(field.kind==Field::Multiline){style=WS_TABSTOP|ES_MULTILINE|ES_AUTOVSCROLL|WS_VSCROLL|ES_WANTRETURN;fh=95;}
                field.control=control(h,L"EDIT",field.value,style,100+static_cast<int>(i),x,fy+24,colWidth,fh,WS_EX_CLIENTEDGE);SendMessageW(field.control,EM_SETLIMITTEXT,field.kind==Field::Multiline?131072:2048,0);}
        }
        auto b=control(h,L"BUTTON",f->submit,BS_OWNERDRAW|WS_TABSTOP,IDOK,f->width-152,f->height-60,120,34);SetPropW(b,L"Primary",reinterpret_cast<HANDLE>(1));setBackdrop(b,colors.background);
        setBackdrop(control(h,L"BUTTON",L"Cancel",BS_OWNERDRAW|WS_TABSTOP,IDCANCEL,f->width-270,f->height-60,106,34),colors.background);
        if(f->extra)setBackdrop(control(h,L"BUTTON",f->extraLabel,BS_OWNERDRAW|WS_TABSTOP,500,32,f->height-60,160,34),colors.background);
        if(!f->fields.empty())SetFocus(f->fields.front().control);return 0;
    }
    case WM_COMMAND:
        comboNotification(w,l);
        if(HIWORD(w)==BN_CLICKED&&l&&GetPropW(reinterpret_cast<HWND>(l),L"Toggle")){HWND t=reinterpret_cast<HWND>(l);if(GetPropW(t,L"Checked"))RemovePropW(t,L"Checked");else SetPropW(t,L"Checked",reinterpret_cast<HANDLE>(1));InvalidateRect(t,nullptr,FALSE);return 0;}
        if(LOWORD(w)==IDOK){try{if(!f->accept||f->accept(f->values())){f->accepted=true;f->done=true;DestroyWindow(h);}}catch(const std::exception&e){message(h,wide(e.what()),true);}return 0;}
        if(LOWORD(w)==IDCANCEL){f->done=true;DestroyWindow(h);return 0;}
        if(LOWORD(w)==500&&f->extra){f->extra(f->values(),h);return 0;}
        if(HIWORD(w)==CBN_SELCHANGE&&LOWORD(w)>=100&&LOWORD(w)<100+f->fields.size()&&f->change){f->change(LOWORD(w)-100,f->values());return 0;}break;
    case WM_CLOSE:f->done=true;DestroyWindow(h);return 0;
    case WM_DRAWITEM:drawButton(reinterpret_cast<DRAWITEMSTRUCT*>(l));return TRUE;
    case WM_MEASUREITEM:if(measureItem(reinterpret_cast<MEASUREITEMSTRUCT*>(l)))return TRUE;break;
    case WM_CTLCOLORSTATIC:case WM_CTLCOLORBTN:case WM_CTLCOLOREDIT:case WM_CTLCOLORLISTBOX:SetTextColor(reinterpret_cast<HDC>(w),colors.text);SetBkColor(reinterpret_cast<HDC>(w),colors.surface);return reinterpret_cast<LRESULT>(surfaceBrush);
    case WM_ERASEBKGND:return 1;
    case WM_PAINT:{PAINTSTRUCT ps{};HDC dc=BeginPaint(h,&ps);RECT r{};GetClientRect(h,&r);fill(dc,r,colors.surface);SetViewportOrgEx(dc,0,-f->scroll,nullptr);
        roundBox(dc,30,24,40,40,colors.accentSoft,colors.accentSoft,16);shield(dc,37,30,26,kBrandBlue);label(dc,f->title,box(84,24,f->width-116,40),headingFont,colors.text);
        label(dc,f->description,box(32,76,f->width-64,58),smallFont,colors.muted,DT_LEFT|DT_WORDBREAK);
        // Command area: a tinted footer band like native Windows task dialogs.
        fill(dc,box(0,f->height-76,f->width,76),colors.background);line(dc,0,f->height-76,f->width,f->height-76,colors.border);SetViewportOrgEx(dc,0,0,nullptr);watermark(dc,r);EndPaint(h,&ps);return 0;}
    }
    return DefWindowProcW(h,m,w,l);
}
bool showForm(HWND owner, Form& form) {
    form.owner=owner;int columns=form.fields.size()>8?2:1;int rows=static_cast<int>((form.fields.size()+columns-1)/columns);
    form.width=columns==2?800:600;int heights[2]={0,0};for(size_t i=0;i<form.fields.size();++i){auto&field=form.fields[i];int column=field.column>=0?std::min(field.column,columns-1):static_cast<int>(i)/rows;heights[column]+=fieldHeight(field);}form.height=140+std::max(heights[0],heights[1])+99;
    MONITORINFO mi{sizeof(mi)};GetMonitorInfoW(MonitorFromWindow(owner,MONITOR_DEFAULTTONEAREST),&mi);int available=mi.rcWork.bottom-mi.rcWork.top-px(70);
    DWORD style=WS_POPUP|WS_CAPTION|WS_SYSMENU;if(px(form.height)>available)style|=WS_VSCROLL;
    RECT wr{0,0,px(form.width),std::min(px(form.height),available)};AdjustWindowRectExForDpi(&wr,style,FALSE,WS_EX_DLGMODALFRAME,dpi);
    RECT parent{};GetWindowRect(owner,&parent);int x=parent.left+(parent.right-parent.left-(wr.right-wr.left))/2,y=parent.top+(parent.bottom-parent.top-(wr.bottom-wr.top))/2;
    auto h=CreateWindowExW(WS_EX_DLGMODALFRAME,kFormClass,form.title.c_str(),style,x,std::max(y,static_cast<int>(mi.rcWork.top)),wr.right-wr.left,wr.bottom-wr.top,owner,nullptr,instance,&form);
    if(!h)return false;windowChrome(h);EnableWindow(owner,FALSE);ShowWindow(h,SW_SHOW);
    MSG msg{};while(!form.done&&GetMessageW(&msg,nullptr,0,0)>0){if(!IsDialogMessageW(h,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}
    EnableWindow(owner,TRUE);SetForegroundWindow(owner);return form.accepted;
}

struct TimeWindowEditor{HWND list{};Json windows=Json::array();};
Json timeWindowValues(HWND h){auto editor=reinterpret_cast<TimeWindowEditor*>(GetWindowLongPtrW(h,GWLP_USERDATA));return editor?editor->windows:Json::array();}
void populateTimeWindows(TimeWindowEditor&editor){ListView_DeleteAllItems(editor.list);for(size_t i=0;i<editor.windows.size();++i){auto start=str(editor.windows[i],"start"),end=str(editor.windows[i],"end");LVITEMW item{};item.mask=LVIF_TEXT;item.iItem=static_cast<int>(i);item.pszText=start.data();ListView_InsertItem(editor.list,&item);auto display=end+(end<=start?L" (next day)":L"");ListView_SetItemText(editor.list,i,1,display.data());}}
LRESULT CALLBACK timeWindowsProc(HWND h,UINT m,WPARAM w,LPARAM l){
    auto editor=reinterpret_cast<TimeWindowEditor*>(GetWindowLongPtrW(h,GWLP_USERDATA));
    if(m==WM_NCCREATE){editor=new TimeWindowEditor;auto create=reinterpret_cast<CREATESTRUCTW*>(l);try{editor->windows=Json::parse(utf8(create->lpszName));}catch(...){}if(!editor->windows.is_array())editor->windows=Json::array();SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(editor));}
    if(!editor)return DefWindowProcW(h,m,w,l);
    switch(m){
    case WM_CREATE:{RECT r{};GetClientRect(h,&r);int width=MulDiv(r.right,96,dpi);editor->list=control(h,WC_LISTVIEWW,L"",WS_TABSTOP|LVS_REPORT|LVS_SINGLESEL|LVS_SHOWSELALWAYS,10,0,0,width,137,WS_EX_CLIENTEDGE);ListView_SetExtendedListViewStyle(editor->list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER);ListView_SetBkColor(editor->list,colors.surface);ListView_SetTextBkColor(editor->list,colors.surface);ListView_SetTextColor(editor->list,colors.text);int i=0;for(auto text:{L"Start (24-hour)",L"End (24-hour)"}){LVCOLUMNW c{};c.mask=LVCF_TEXT|LVCF_WIDTH;c.pszText=const_cast<wchar_t*>(text);c.cx=px((width-4)/2);ListView_InsertColumn(editor->list,i++,&c);}SetPropW(control(h,L"BUTTON",L"Add window",BS_OWNERDRAW|WS_TABSTOP,11,0,147,126,34),L"Icon",reinterpret_cast<HANDLE>(static_cast<INT_PTR>(Icon::Add)));SetPropW(control(h,L"BUTTON",L"Edit",BS_OWNERDRAW|WS_TABSTOP,12,134,147,78,34),L"Icon",reinterpret_cast<HANDLE>(static_cast<INT_PTR>(Icon::Edit)));SetPropW(control(h,L"BUTTON",L"Remove",BS_OWNERDRAW|WS_TABSTOP,13,220,147,std::max(74,width-220),34),L"Icon",reinterpret_cast<HANDLE>(static_cast<INT_PTR>(Icon::Delete)));populateTimeWindows(*editor);return 0;}
    case WM_COMMAND:{int id=LOWORD(w);if(id<11||id>13)break;int selected=ListView_GetNextItem(editor->list,-1,LVNI_SELECTED);if(id!=11&&selected<0)return 0;if(id==13){editor->windows.erase(selected);populateTimeWindows(*editor);return 0;}if(id==11&&editor->windows.size()>=64){message(GetParent(h),L"A schedule can contain up to 64 time windows.");return 0;}Json initial=id==12?editor->windows[selected]:Json{{"start",editor->windows.empty()?"09:00":"19:00"},{"end",editor->windows.empty()?"17:00":"22:00"}};
        Form f;f.title=id==11?L"Add a time window":L"Edit time window";f.description=L"Use 24-hour local times: 09:00-17:00 is 9 AM-5 PM. Earlier end times continue overnight. For a full day, use 00:00-24:00. Only an end time may be 24:00.";f.submit=L"Save window";f.fields={{"start",L"Start time (HH:MM)",str(initial,"start")},{"end",L"End time (HH:MM)",str(initial,"end")}};f.accept=[editor,id,selected](const Json&j){auto valid=[](const std::wstring&t,bool end){return (end&&t==L"24:00")||(t.size()==5&&t[2]==L':'&&t[0]>=L'0'&&t[0]<=L'9'&&t[1]>=L'0'&&t[1]<=L'9'&&t[3]>=L'0'&&t[3]<=L'9'&&t[4]>=L'0'&&t[4]<=L'9'&&std::stoi(t.substr(0,2))<24&&std::stoi(t.substr(3,2))<60);};if(!valid(str(j,"start"),false)||!valid(str(j,"end"),true))throw std::runtime_error("Use a valid 24-hour time such as 09:00 or 22:30. Only an end time may be 24:00.");if(j.at("start")==j.at("end"))throw std::runtime_error("Start and end times must differ.");if(id==11)editor->windows.push_back(j);else editor->windows[selected]=j;return true;};if(showForm(GetParent(h),f))populateTimeWindows(*editor);return 0;}
    case WM_NOTIFY:if(reinterpret_cast<NMHDR*>(l)->code==NM_CUSTOMDRAW&&isListView(reinterpret_cast<NMHDR*>(l)->hwndFrom))return listCustomDraw(l);
        if(reinterpret_cast<NMHDR*>(l)->code==NM_DBLCLK){SendMessageW(h,WM_COMMAND,12,0);return 0;}break;
    case WM_DRAWITEM:drawButton(reinterpret_cast<DRAWITEMSTRUCT*>(l));return TRUE;
    case WM_ERASEBKGND:{RECT r{};GetClientRect(h,&r);fill(reinterpret_cast<HDC>(w),r,colors.surface);return 1;}
    case WM_NCDESTROY:delete editor;SetWindowLongPtrW(h,GWLP_USERDATA,0);return 0;
    }return DefWindowProcW(h,m,w,l);
}

struct Job{std::string command;Json args;std::function<void(Json)> callback;};
struct Reply{Json data;std::function<void(Json)> callback;bool snapshot=false;long long latency=0;};
class RpcWorker {
    HWND owner;std::mutex mutex;std::condition_variable cv;std::deque<Job> queue;bool stopping=false;std::thread thread;
public:
    explicit RpcWorker(HWND h):owner(h),thread([this]{run();}){}
    ~RpcWorker(){{std::lock_guard lock(mutex);stopping=true;}cv.notify_all();thread.join();}
    void call(std::string command,Json args,std::function<void(Json)> cb){ {std::lock_guard lock(mutex);queue.push_back({std::move(command),std::move(args),std::move(cb)});}cv.notify_one();}
private:
    void run(){fg::Client client;auto next=Clock::now();for(;;){Job job;bool poll=false;{std::unique_lock lock(mutex);cv.wait_until(lock,next,[this]{return stopping||!queue.empty();});if(stopping)return;if(!queue.empty()){job=std::move(queue.front());queue.pop_front();}else{poll=true;job.command="snapshot";job.args=Json::object();next=Clock::now()+std::chrono::seconds(2);}}
        auto start=Clock::now();Json result;try{result=client.call(job.command,job.args);}catch(const std::exception&e){result={{"ok",false},{"error",e.what()}};}
        auto reply=new Reply{std::move(result),std::move(job.callback),poll,std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-start).count()};
        if(!PostMessageW(owner,WM_RPC,0,reinterpret_cast<LPARAM>(reply)))delete reply;
    }}
};

enum class Page{Profiles,Profile,Schedules,Statistics,Logs,Settings,Test};
struct ListViewport {
    struct Anchor {int index=-1;LPARAM id=0;std::wstring text;};
    Anchor top,selection;
    int topY=0,horizontal=0;
    std::vector<int> columnWidths;
    bool valid=false;
    static Anchor item(HWND list,int index){
        Anchor result;result.index=index;if(!list||index<0)return result;
        LVITEMW value{};value.mask=LVIF_PARAM;value.iItem=index;if(ListView_GetItem(list,&value))result.id=value.lParam;
        wchar_t text[4096]{};ListView_GetItemText(list,index,0,text,static_cast<int>(std::size(text)));result.text=text;return result;
    }
    static ListViewport capture(HWND list){
        ListViewport result;if(!list||!IsWindow(list))return result;result.valid=true;
        result.horizontal=GetScrollPos(list,SB_HORZ);if(ListView_GetItemCount(list)>0)result.top=item(list,ListView_GetTopIndex(list));
        for(int column=0;column<Header_GetItemCount(ListView_GetHeader(list));++column)result.columnWidths.push_back(ListView_GetColumnWidth(list,column));
        RECT bounds{};if(ListView_GetItemRect(list,result.top.index,&bounds,LVIR_BOUNDS))result.topY=bounds.top;
        result.selection=item(list,ListView_GetNextItem(list,-1,LVNI_SELECTED));return result;
    }
    static int find(HWND list,const Anchor& anchor){
        const int count=ListView_GetItemCount(list);if(anchor.index<0||!count)return -1;
        auto matches=[&](int index){const auto candidate=item(list,index);return anchor.id?candidate.id==anchor.id:candidate.text==anchor.text;};
        if(anchor.index<count&&matches(anchor.index))return anchor.index;
        for(int index=0;index<count;++index)if(matches(index))return index;
        return -1;
    }
    void restore(HWND list,bool restoreColumns=false)const{
        if(!valid||!list||!IsWindow(list))return;
        if(restoreColumns&&static_cast<int>(columnWidths.size())==Header_GetItemCount(ListView_GetHeader(list)))for(size_t column=0;column<columnWidths.size();++column)ListView_SetColumnWidth(list,static_cast<int>(column),columnWidths[column]);
        ListView_SetItemState(list,-1,0,LVIS_SELECTED|LVIS_FOCUSED);
        const int chosen=find(list,selection);if(chosen>=0)ListView_SetItemState(list,chosen,LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);
        int index=find(list,top);if(index<0&&top.index>=0&&ListView_GetItemCount(list)>0)index=std::clamp(top.index,0,ListView_GetItemCount(list)-1);
        RECT bounds{};
        // EnsureVisible only moves a row somewhere into the viewport. Scroll
        // its pixel position back to the previous top instead, avoiding drift
        // on each refresh. The control clamps this when the result list shrinks.
        if(index>=0&&ListView_GetItemRect(list,index,&bounds,LVIR_BOUNDS))ListView_Scroll(list,0,bounds.top-topY);
        ListView_Scroll(list,horizontal-GetScrollPos(list,SB_HORZ),0);
    }
};
Json profileControlState(const Json& snapshot){
    Json result=Json::array();for(const auto& profile:snapshot.value("profiles",Json::array()))
        result.push_back({{"id",number(profile,"id")},{"name",utf8(str(profile,"name"))},{"is_active",flag(profile,"is_active")},{"scheduled",flag(profile,"scheduled")}});
    return result;
}
enum Commands {
    NewProfile=1000,Activate,Pause,HardMode,LockMode,SettingsNav,NewSchedule,EditProfile,DuplicateProfile,DeleteProfile,ExportProfile,ImportProfile,
    OverviewTab,WebTab,AppTab,ScheduleTab,BlockAdd,AllowAdd,BlockEdit,AllowEdit,BlockDelete,AllowDelete,BlockToggle,AllowToggle,BulkRules,ImportRules,CategoryRules,TestRule,
    ScheduleEdit,ScheduleDelete,ScheduleToggle,StatsExport,LogsExport,SettingsEdit,ThemeSystem,ThemeLight,ThemeDark,ChangePassword,BackupExport,BackupImport,About,
    TestRefresh,TestPing,TestHTTP,TestHTTPS,TestReset,TestStopSchedules,TestClear,TestServiceStop,TestServiceRestart,TestUninstall,TestNotification,Override,
    Search=1300,SecondarySearch,MainList,OtherList,Filter,ProfileFilter,DateFilter,
    NavBase=2000,ProfileBase=3000,SettingsBase=4000,TrayOpen=5000,TrayExit,TrayQuickSocial,TrayFocus,TrayPause15,TrayPause60,
    FirstRunSetup=6000,MenuBase=6100,CopyRow=6200,CheckUpdates=6300
};
// The installer closes an older running copy with these; they must never change.
static_assert(TrayExit==fg::DesktopExitCommand);
static_assert(std::wstring_view(kWindowClass)==fg::DesktopWindowClass);
// Header command bar: File, Profiles, Tools, View and Help open the same menus a
// classic menu bar would, drawn to match the rest of the window.
constexpr int kMenuWidths[5]={50,72,58,54,54};
constexpr const wchar_t* kMenuNames[5]={L"File",L"Profiles",L"Tools",L"View",L"Help"};
int menuBarRight(int sidebar){int right=sidebar+12;for(int w:kMenuWidths)right+=w+2;return right;}
wchar_t commandIcon(int id){
    switch(id){
    case NewProfile:case BlockAdd:case AllowAdd:case NewSchedule:return Icon::Add;
    case EditProfile:case BlockEdit:case AllowEdit:case ScheduleEdit:case SettingsEdit:return Icon::Edit;
    case DeleteProfile:case BlockDelete:case AllowDelete:case ScheduleDelete:case TestClear:case TestUninstall:return Icon::Delete;
    case DuplicateProfile:case CopyRow:return Icon::Copy;
    case ImportProfile:case ImportRules:case BackupImport:return Icon::Import;
    case ExportProfile:case StatsExport:case LogsExport:return Icon::Export;
    case BackupExport:return Icon::Save;
    case HardMode:return Icon::Shield;case LockMode:return Icon::Lock;case ChangePassword:return Icon::Key;
    case BlockToggle:case AllowToggle:case ScheduleToggle:return Icon::Swap;
    case BulkRules:return Icon::MultiSelect;case CategoryRules:case TrayQuickSocial:return Icon::Tag;
    case TestRule:case TestPing:return Icon::Diagnostic;case TestHTTP:case TestHTTPS:return Icon::Globe;
    case Override:case TrayPause15:case TrayPause60:return Icon::Stopwatch;
    case TestNotification:return Icon::Bell;case TestRefresh:case TestServiceRestart:return Icon::Refresh;
    case TestReset:return Icon::Unlock;case TestStopSchedules:return Icon::Pause;case TestServiceStop:case TrayExit:return Icon::Power;
    case OverviewTab:case TrayOpen:return Icon::Open;case TrayFocus:return Icon::Play;
    case SettingsNav:case NavBase+4:return Icon::Settings;case NavBase:return Icon::Profiles;case NavBase+1:return Icon::Calendar;
    case NavBase+2:return Icon::Chart;case NavBase+3:return Icon::History;case NavBase+5:return Icon::Bug;
    case About:return Icon::Info;case CheckUpdates:return Icon::Import;case FirstRunSetup:return Icon::Home;
    default:return 0;
    }
}
struct MenuEntry{std::wstring text,shortcut;wchar_t icon=0;bool separator=false,header=false;};
// Converts a menu (and its submenus) to owner-drawn items. `store` must outlive the menu.
void ownerDrawMenu(HMENU menu,std::deque<MenuEntry>& store){
    for(int i=0,count=GetMenuItemCount(menu);i<count;++i){
        wchar_t text[256]{};MENUITEMINFOW info{sizeof(info)};info.fMask=MIIM_FTYPE|MIIM_STRING|MIIM_ID|MIIM_SUBMENU|MIIM_STATE;info.dwTypeData=text;info.cch=255;
        if(!GetMenuItemInfoW(menu,i,TRUE,&info))continue;
        MenuEntry entry;entry.separator=(info.fType&MFT_SEPARATOR)!=0;std::wstring value=text;
        if(auto tab=value.find(L'\t');tab!=std::wstring::npos){entry.shortcut=value.substr(tab+1);value.resize(tab);}
        entry.text=value;entry.icon=commandIcon(static_cast<int>(info.wID));entry.header=!entry.separator&&info.wID==0&&!info.hSubMenu;
        store.push_back(std::move(entry));
        MENUITEMINFOW update{sizeof(update)};update.fMask=MIIM_FTYPE|MIIM_DATA;update.fType=info.fType|MFT_OWNERDRAW;update.dwItemData=reinterpret_cast<ULONG_PTR>(&store.back());SetMenuItemInfoW(menu,i,TRUE,&update);
        if(info.hSubMenu)ownerDrawMenu(info.hSubMenu,store);
    }
}
void measureMenuItem(MEASUREITEMSTRUCT* m){
    auto entry=reinterpret_cast<const MenuEntry*>(m->itemData);if(!entry){m->itemHeight=px(32);m->itemWidth=px(160);return;}
    if(entry->separator){m->itemHeight=px(9);m->itemWidth=px(40);return;}
    HDC dc=GetDC(nullptr);auto old=SelectObject(dc,entry->header?labelFont:bodyFont);SIZE text{},shortcut{};
    GetTextExtentPoint32W(dc,entry->text.c_str(),static_cast<int>(entry->text.size()),&text);
    if(!entry->shortcut.empty()){SelectObject(dc,smallFont);GetTextExtentPoint32W(dc,entry->shortcut.c_str(),static_cast<int>(entry->shortcut.size()),&shortcut);}
    SelectObject(dc,old);ReleaseDC(nullptr,dc);
    m->itemHeight=px(entry->header?28:32);m->itemWidth=static_cast<UINT>(px(entry->header?20:46)+text.cx+(shortcut.cx?px(36)+shortcut.cx:0)+px(14));
}
void drawMenuItem(const DRAWITEMSTRUCT* d){
    auto entry=reinterpret_cast<const MenuEntry*>(d->itemData);RECT r=d->rcItem;fill(d->hDC,r,colors.surface);if(!entry)return;
    if(entry->separator){const int y=(r.top+r.bottom)/2;fill(d->hDC,RECT{r.left+px(10),y,r.right-px(10),y+std::max(1,px(1))},colors.border);return;}
    const bool disabled=(d->itemState&(ODS_GRAYED|ODS_DISABLED))!=0,selected=(d->itemState&ODS_SELECTED)!=0&&!disabled&&!entry->header;
    if(selected){RECT pill=r;InflateRect(&pill,-px(4),-px(1));roundRectPx(d->hDC,pill,px(4),colors.accentSoft,colors.accentSoft);}
    const COLORREF text=entry->header?colors.muted:disabled?blend(colors.muted,colors.surface,40):selected?colors.accentText:colors.text;
    if(entry->icon)glyph(d->hDC,entry->icon,RECT{r.left+px(10),r.top,r.left+px(34),r.bottom},disabled?text:selected?colors.accentText:colors.accent,iconSmallFont);
    RECT area=r;area.left+=px(entry->header?14:44);area.right-=px(14);
    label(d->hDC,entry->text,area,entry->header?labelFont:bodyFont,text,DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_NOPREFIX);
    if(!entry->shortcut.empty())label(d->hDC,entry->shortcut,area,smallFont,disabled?text:colors.muted,DT_RIGHT|DT_VCENTER|DT_SINGLELINE|DT_NOPREFIX);
}

struct App {
    HWND hwnd{},list{},otherList{},search{},otherSearch{},filter{},profileFilter{},dateFilter{};
    int width=1100,height=700,sidebar=216,profileId=0,profileTab=0,settingsTab=0;
    Page page=Page::Profiles;
    Json snapshot=Json::object();bool connected=false,firstSnapshot=true,setupOffered=false,modal=false;
    Form* overrideForm=nullptr;
    bool trayMenuOpen=false;
    bool buildPending=false,rebuilding=false,updatingLists=false;
    // Opt-in update check (general.check_for_updates); manual checks run on request.
    fg::ImageIdentity imageAtStart=fg::currentImageIdentity();
    bool updateRunning=false,updateManual=false;ULONGLONG updateStarted=GetTickCount64(),lastAutoUpdateCheck=0;std::wstring updateAvailable;
    std::array<int,4> builtView{-1,-1,-1,-1};
    Json statistics=Json::object();int statsPeriod=0,statsProfileId=0;bool statsPending=false;
    std::wstring statsError;Clock::time_point statisticsRefresh{},hardReceived{};
    long long latency=0;Clock::time_point lastRefresh{};
    std::wstring connectionError=L"Connecting to the local service…",notice;
    std::unique_ptr<RpcWorker> rpc;
    std::vector<HWND> children;std::vector<int> rowIds,otherIds;
    std::vector<std::string> settingKeys;
    std::wstring searchValue,otherSearchValue;
    NOTIFYICONDATAW tray{};
    std::int64_t newestEvent=0;
    bool intentionalExit=false,eventsInitialized=false;
    bool startupLaunch=false,startupPreferenceApplied=false,primaryInstance=true;
    HANDLE notificationMutex{};bool notificationOwner=false;
    std::wstring notificationStatus=L"Windows toast preferred; Shell tray fallback when unavailable";
    std::map<int,std::int64_t> scheduleWarningSent,breakWarningSent;
    std::set<std::wstring> browserWarningsSent;
    std::wstring trayStyle;HICON styledTrayIcon{};
    HMENU menuBar{};std::deque<MenuEntry> menuEntries;int hotItem=-1;
    Json profiles()const{return snapshot.value("profiles",Json::array());}
    Json schedules()const{return snapshot.value("schedules",Json::array());}
    Json currentProfile()const{for(auto&p:profiles())if(number(p,"id")==profileId)return p;return Json::object();}
    std::wstring profileName(int id)const{for(auto&p:profiles())if(number(p,"id")==id)return str(p,"name");return L"Profile "+std::to_wstring(id);}
    bool hard()const{return flag(snapshot,"hard_mode");}
    bool locked()const{return flag(snapshot,"locked");}
    bool readonly()const{return !connected||hard()||locked();}
    bool canAddSchedule()const{return connected&&(!locked()||hard());}
    bool canUninstall()const{return connected&&!hard();}
    bool profileReadonly()const{return readonly()||flag(currentProfile(),"scheduled");}
    bool hardIndefinite()const{return flag(snapshot,"hard_indefinite",hard()&&integer64(snapshot,"hard_until")==0&&!flag(snapshot,"scheduled_hard_mode"));}
    std::int64_t hardRemaining()const{if(!hard()||hardIndefinite())return 0;auto seconds=integer64(snapshot,"hard_remaining",std::max<std::int64_t>(0,integer64(snapshot,"hard_until")-std::time(nullptr)));return std::max<std::int64_t>(0,seconds-std::chrono::duration_cast<std::chrono::seconds>(Clock::now()-hardReceived).count());}
    std::wstring hardCountdown()const{return hardIndefinite()?L"Manual - no end time":hardRemaining()?durationText(hardRemaining()):L"Confirming session end";}
    std::wstring hardRelaxation()const{return hardIndefinite()?L"Password required to end manual lock":flag(snapshot,"clock_protected")?L"Expected end "+localTime(std::time(nullptr)+hardRemaining()):L"Protected until "+localTime(integer64(snapshot,"hard_until"));}
    std::wstring setting(const char* key,const std::wstring& fallback=L"")const {return str(snapshot.value("settings",Json::object()),key,fallback);}
    void build();void rebuildControls();void paint(HDC);void updateLists();void command(int);void navigate(Page);void applySnapshot(Json,long long);void setup();void saveProfile(bool edit=false);void ruleDialog(const std::string&,int=0);void bulkRules(bool=false);void categoryRules();void scheduleDialog(int=0);void passwordAction(const std::string&,Json,std::wstring);void overrideDialog(int seconds=-1);void settingsDialog();void passwordChange();void exportProfile();void importProfile();void backup(bool);void exportRows(bool);void testUninstall();
    std::array<int,4> viewKey()const{return {static_cast<int>(page),page==Page::Profile?profileId:0,page==Page::Profile?profileTab:0,page==Page::Settings?settingsTab:0};}
    void send(const std::string&cmd,Json args=Json::object(),std::function<void(Json)> cb={}) {
        rpc->call(cmd,std::move(args),[this,cb](Json r){if(!flag(r,"ok")){message(hwnd,str(r,"error",L"The service could not complete this action."),true);return;}if(cb)cb(r);if(!IsWindow(hwnd)||!rpc)return;rpc->call("snapshot",Json::object(),[this](Json j){if(flag(j,"ok"))applySnapshot(std::move(j),latency);});});
    }
    HWND add(const wchar_t*cl,const std::wstring&title,DWORD style,int id,int x,int y,int w,int h,DWORD ex=0){auto c=control(hwnd,cl,title,style,id,x,y,w,h,ex);children.push_back(c);return c;}
    HWND button(std::wstring title,int id,int x,int y,int w=116,bool primary=false,bool enabled=true){
        // A leading "+" in older captions becomes the Add icon.
        wchar_t icon=commandIcon(id);if(!title.empty()&&title[0]==L'+'){title.erase(0,title.find_first_not_of(L"+ "));icon=Icon::Add;}
        if(id==LockMode&&locked())icon=Icon::Unlock;if(id==Activate)icon=flag(currentProfile(),"is_active")?Icon::Pause:Icon::Play;
        auto b=add(L"BUTTON",title,BS_OWNERDRAW|WS_TABSTOP,id,x,y,w,34);if(primary)SetPropW(b,L"Primary",reinterpret_cast<HANDLE>(1));if(icon)SetPropW(b,L"Icon",reinterpret_cast<HANDLE>(static_cast<INT_PTR>(icon)));EnableWindow(b,enabled);return b;}
    HWND table(int id,int x,int y,int w,int h,std::initializer_list<std::pair<std::wstring,int>> columns){auto c=add(WC_LISTVIEWW,L"",WS_TABSTOP|LVS_REPORT|LVS_SINGLESEL|LVS_SHOWSELALWAYS,id,x,y,w,h);ListView_SetExtendedListViewStyle(c,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_LABELTIP);auto rows=ImageList_Create(1,px(setting("ui.compact_mode",L"false")==L"true"?23:30),ILC_COLOR32,1,1);ListView_SetImageList(c,rows,LVSIL_SMALL);ListView_SetBkColor(c,colors.surface);ListView_SetTextBkColor(c,colors.surface);ListView_SetTextColor(c,colors.text);int n=0;for(auto&[name,ww]:columns){LVCOLUMNW col{};col.mask=LVCF_TEXT|LVCF_WIDTH;col.pszText=const_cast<wchar_t*>(name.c_str());col.cx=px(ww);ListView_InsertColumn(c,n++,&col);}
        // Fit the columns inside the list next to a vertical scrollbar, so no horizontal
        // scrollbar appears; the widest column gives up the space.
        int total=0,widest=0,widestWidth=0;n=0;for(auto&[name,ww]:columns){total+=px(ww);if(ww>widestWidth){widestWidth=ww;widest=n;}++n;}
        const int room=px(w)-GetSystemMetricsForDpi(SM_CXVSCROLL,static_cast<UINT>(dpi))-px(4);
        if(total>room)ListView_SetColumnWidth(c,widest,std::max(px(80),px(widestWidth)-(total-room)));
        return c;}
    void row(HWND h,const std::vector<std::wstring>&cells,int id=0){int index=ListView_GetItemCount(h);LVITEMW item{};item.mask=LVIF_TEXT|LVIF_PARAM;item.iItem=index;item.pszText=const_cast<wchar_t*>(cells[0].c_str());item.lParam=id;ListView_InsertItem(h,&item);for(size_t i=1;i<cells.size();++i)ListView_SetItemText(h,index,static_cast<int>(i),const_cast<wchar_t*>(cells[i].c_str()));}
    int selected(HWND h)const{if(!h)return 0;int idx=ListView_GetNextItem(h,-1,LVNI_SELECTED);if(idx<0)return 0;LVITEMW item{};item.mask=LVIF_PARAM;item.iItem=idx;ListView_GetItem(h,&item);return static_cast<int>(item.lParam);}
    void refreshTheme(){auto themeSetting=setting("ui.theme",L"system");bool dark=themeSetting==L"dark"||(themeSetting==L"system"&&systemDark());bool changed=dark!=darkTheme;if(changed){theme(dark);windowChrome(hwnd);}
        double scale=1;try{scale=std::clamp(std::stod(setting("ui.font_size_scale",L"1.0")),0.8,1.4);}catch(...){}if(scale!=fontScale){fontScale=scale;fonts();changed=true;}
        // The brand is sky blue even before the local service is available.
        // Following the Windows accent remains an explicit user preference.
        COLORREF accent=kBrandBlue;auto choice=setting("ui.accent_color",L"#0284C7");if(choice==L"system"){DWORD c=0;BOOL opaque=FALSE;if(SUCCEEDED(DwmGetColorizationColor(&c,&opaque)))accent=RGB((c>>16)&255,(c>>8)&255,c&255);}else if(choice.size()==7){try{auto c=std::stoul(choice.substr(1),nullptr,16);accent=RGB((c>>16)&255,(c>>8)&255,c&255);}catch(...){}}
        if(accent!=colors.accent){colors.accent=accent;colors.accentSoft=RGB((GetRValue(accent)+(dark?12:245)*5)/6,(GetGValue(accent)+(dark?25:250)*5)/6,(GetBValue(accent)+(dark?42:255)*5)/6);colors.accentText=dark?RGB((GetRValue(accent)+255)/2,(GetGValue(accent)+255)/2,(GetBValue(accent)+255)/2):RGB(GetRValue(accent)*85/100,GetGValue(accent)*85/100,GetBValue(accent)*85/100);changed=true;}
        try{int opacity=std::clamp(static_cast<int>(std::stod(setting("ui.window_opacity",L"1.0"))*255),179,255);LONG_PTR style=GetWindowLongPtrW(hwnd,GWL_EXSTYLE);if(opacity<255){SetWindowLongPtrW(hwnd,GWL_EXSTYLE,style|WS_EX_LAYERED);SetLayeredWindowAttributes(hwnd,0,static_cast<BYTE>(opacity),LWA_ALPHA);}else if(style&WS_EX_LAYERED)SetWindowLongPtrW(hwnd,GWL_EXSTYLE,style&~WS_EX_LAYERED);}catch(...){}
        if(changed&&!modal)build();InvalidateRect(hwnd,nullptr,TRUE);}
    bool ownsNotifications(){if(notificationOwner)return true;if(!notificationMutex)return primaryInstance;DWORD result=WaitForSingleObject(notificationMutex,0);notificationOwner=result==WAIT_OBJECT_0||result==WAIT_ABANDONED;return notificationOwner;}
    void balloon(const std::wstring&title,const std::wstring&body);
    void restartIfReplaced();void checkForUpdates(bool manual);void updateResult(fg::UpdateInfo info);void autoUpdateCheck();
    void openMenu(int index);int trackMenu(HMENU menu,int x,int y,UINT align=0);void listMenu(HWND source);void copyRow(HWND source)const;int hitItem(int x,int y)const;
    void trayMenu();
    void requestStatistics(bool force=false);void updateTray();void notifyChanges(const Json& previous);void applyPreferences();
    void updateSettingAction(){
        if(page!=Page::Settings||settingsTab==8)return;
        int index=selected(list);bool editable=index>0&&index<=static_cast<int>(settingKeys.size())&&!readonly();
        if(editable){const auto& key=settingKeys[index-1];editable=settingSupport(key)==SettingSupport::Editable&&!((hard()||locked())&&pauseOrOverrideSetting(key));}
        if(HWND action=GetDlgItem(hwnd,SettingsEdit))EnableWindow(action,editable);
    }
};
App* app{};

std::wstring lower(std::wstring s);
struct BlockOverlay {
    std::vector<HWND> windows;
    std::wstring target,profile,custom;
    Clock::time_point until;
    bool timer=true,quote=true;
    COLORREF background=RGB(12,26,43);
    int opacity=245;
    // Background or relaunching processes must not keep every screen covered.
    std::map<std::wstring,Clock::time_point> shown;
    Clock::time_point closedAt{};bool closedOnce=false;
};
BlockOverlay blockOverlay;
constexpr wchar_t kOverlayClass[]=L"FocusGuard.Block.Overlay";
int overlayRemaining(){return std::max(0,static_cast<int>(std::chrono::duration_cast<std::chrono::seconds>(blockOverlay.until-Clock::now()).count())+1);}
void closeOverlay(){auto windows=blockOverlay.windows;if(!windows.empty()){blockOverlay.closedAt=Clock::now();blockOverlay.closedOnce=true;}blockOverlay.windows.clear();for(auto h:windows)if(IsWindow(h))DestroyWindow(h);}
LRESULT CALLBACK overlayProc(HWND h,UINT m,WPARAM w,LPARAM l){
    switch(m){
    case WM_CREATE:SetTimer(h,1,250,nullptr);return 0;
    case WM_ERASEBKGND:return 1;
    case WM_PAINT:{PAINTSTRUCT ps{};HDC dc=BeginPaint(h,&ps);RECT r{};GetClientRect(h,&r);fill(dc,r,blockOverlay.background);int width=MulDiv(r.right,96,dpi),height=MulDiv(r.bottom,96,dpi);int left=std::max(24,(width-620)/2),top=std::max(28,(height-420)/2),cw=std::min(620,width-48);
#ifdef FG_TEST_BUILD
        fill(dc,box(0,0,width,4),RGB(232,166,58));fill(dc,box(0,height-4,width,4),RGB(232,166,58));fill(dc,box(0,0,4,height),RGB(232,166,58));fill(dc,box(width-4,0,4,height),RGB(232,166,58));
#endif
        shield(dc,left+cw/2-25,top,50,kBrandBlue);label(dc,L"A moment to refocus.",box(left,top+82,cw,50),titleFont,RGB(243,248,251),DT_CENTER|DT_VCENTER|DT_SINGLELINE);
        label(dc,blockOverlay.target,box(left,top+146,cw,30),headingFont,RGB(125,211,252),DT_CENTER|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS);
        label(dc,L"Blocked by "+blockOverlay.profile,box(left,top+184,cw,27),bodyFont,RGB(163,181,197),DT_CENTER|DT_VCENTER|DT_SINGLELINE);
        auto text=blockOverlay.custom.empty()?L"Your focus session is still running. Take a breath and return to what you set out to do.":blockOverlay.custom;label(dc,text,box(left+20,top+232,cw-40,58),bodyFont,RGB(195,207,217),DT_CENTER|DT_WORDBREAK);
        int remaining=overlayRemaining();std::wstring wait=remaining?(blockOverlay.timer?L"Return to focus in "+std::to_wstring(remaining)+L"s":L"Take a short pause…"):L"Press Enter or click to return to focus";
        roundBox(dc,left+cw/2-150,top+312,300,46,RGB(12,48,70),RGB(24,100,140),10);label(dc,wait,box(left+cw/2-145,top+312,290,46),bodyFont,RGB(224,242,254),DT_CENTER|DT_VCENTER|DT_SINGLELINE);
        if(blockOverlay.quote)label(dc,L"One small step, then the next.",box(left,top+383,cw,23),smallFont,RGB(132,153,169),DT_CENTER|DT_VCENTER|DT_SINGLELINE);watermark(dc,r);EndPaint(h,&ps);return 0;}
    case WM_TIMER:InvalidateRect(h,nullptr,FALSE);if(!overlayRemaining())closeOverlay();return 0;
    case WM_KEYDOWN:if((w==VK_RETURN||w==VK_ESCAPE)&&!overlayRemaining())closeOverlay();return 0;
    case WM_LBUTTONUP:if(!overlayRemaining())closeOverlay();return 0;
    case WM_CLOSE:if(!overlayRemaining())closeOverlay();return 0;
    case WM_DESTROY:KillTimer(h,1);return 0;
    }return DefWindowProcW(h,m,w,l);
}
void openOverlayWindow(RECT bounds){auto h=CreateWindowExW(WS_EX_TOPMOST|WS_EX_TOOLWINDOW|WS_EX_LAYERED,kOverlayClass,kTitle,WS_POPUP,bounds.left,bounds.top,bounds.right-bounds.left,bounds.bottom-bounds.top,nullptr,nullptr,instance,nullptr);if(h){SetLayeredWindowAttributes(h,0,static_cast<BYTE>(blockOverlay.opacity),LWA_ALPHA);blockOverlay.windows.push_back(h);ShowWindow(h,SW_SHOW);UpdateWindow(h);}}
BOOL CALLBACK overlayMonitor(HMONITOR,HDC,LPRECT rect,LPARAM){openOverlayWindow(*rect);return TRUE;}
void showBlockOverlay(App& app,const Json& event){
    if(app.setting("app.show_block_screen",L"true")!=L"true")return;
    // In allow-only mode, background helpers and updaters are blocked and may
    // respawn. The block itself still happens; only the full-screen pause is
    // limited: once per target per 5 minutes, and never within 60 s of the last.
    const auto now=Clock::now();const auto target=str(event,"target");
    if(blockOverlay.windows.empty()){
        if(blockOverlay.closedOnce&&now-blockOverlay.closedAt<std::chrono::seconds(60))return;
        if(auto it=blockOverlay.shown.find(lower(target));it!=blockOverlay.shown.end()&&now-it->second<std::chrono::minutes(5))return;
    }
    if(blockOverlay.shown.size()>256)blockOverlay.shown.clear();
    blockOverlay.shown[lower(target)]=now;
    blockOverlay.target=target;blockOverlay.profile=app.profileName(number(event,"profile_id"));blockOverlay.custom=app.setting("app.block_screen_custom_text");blockOverlay.timer=app.setting("app.block_screen_show_timer",L"true")==L"true";blockOverlay.quote=app.setting("app.block_screen_show_quote",L"true")==L"true";
    if(!blockOverlay.windows.empty()){for(auto h:blockOverlay.windows)InvalidateRect(h,nullptr,FALSE);return;}
    int seconds=30;try{seconds=std::clamp(std::stoi(app.setting("app.default_cooldown_seconds",L"30")),1,600);blockOverlay.opacity=std::clamp(static_cast<int>(std::stod(app.setting("app.block_screen_opacity",L"0.95"))*255),128,255);}catch(...){}
    auto hex=app.setting("app.block_screen_color",L"#0C1A2B");if(hex.size()==7&&hex[0]==L'#'){try{auto rgb=std::stoul(hex.substr(1),nullptr,16);blockOverlay.background=RGB((rgb>>16)&255,(rgb>>8)&255,rgb&255);}catch(...){}}
    blockOverlay.until=Clock::now()+std::chrono::seconds(seconds);
    if(app.setting("app.block_screen_fullscreen",L"true")==L"true")EnumDisplayMonitors(nullptr,nullptr,overlayMonitor,0);
    // A minimized window reports a parking position far off-screen; centre on its monitor instead.
    else{RECT parent{};if(IsIconic(app.hwnd)||!IsWindowVisible(app.hwnd)){MONITORINFO monitor{};monitor.cbSize=sizeof(monitor);GetMonitorInfoW(MonitorFromWindow(app.hwnd,MONITOR_DEFAULTTOPRIMARY),&monitor);parent=monitor.rcWork;}else GetWindowRect(app.hwnd,&parent);int width=px(700),height=px(510),x=parent.left+(parent.right-parent.left-width)/2,y=parent.top+(parent.bottom-parent.top-height)/2;openOverlayWindow(RECT{x,y,x+width,y+height});}
}

void App::navigate(Page target){page=target;searchValue.clear();otherSearchValue.clear();build();}
void App::build(){
    // In particular CBN_SELCHANGE is a synchronous COMCTL notification. Never
    // destroy its combo box before that control's own message handler returns.
    if(buildPending||!IsWindow(hwnd))return;
    buildPending=PostMessageW(hwnd,WM_REBUILD_CONTROLS,0,0)!=FALSE;
}
void App::rebuildControls(){
    buildPending=false;
    if(modal||rebuilding||!IsWindow(hwnd))return;
    rebuilding=true;struct Complete{bool& value;~Complete(){value=false;}} complete{rebuilding};
    settingsTab=std::clamp(settingsTab,0,8);
    const auto nextView=viewKey();const bool preserve=builtView==nextView;
    const auto mainViewport=preserve?ListViewport::capture(list):ListViewport{},otherViewport=preserve?ListViewport::capture(otherList):ListViewport{};
    int focusedId=0;HWND focus=GetFocus();while(focus&&GetParent(focus)!=hwnd)focus=GetParent(focus);if(focus)focusedId=GetDlgCtrlID(focus);
    const int logFilter=preserve&&page==Page::Logs&&filter?static_cast<int>(SendMessageW(filter,CB_GETCURSEL,0,0)):0;
    DWORD editStart=0,editEnd=0;if(preserve&&search&&focusedId==Search)SendMessageW(search,EM_GETSEL,reinterpret_cast<WPARAM>(&editStart),reinterpret_cast<LPARAM>(&editEnd));
    if(preserve&&otherSearch&&focusedId==SecondarySearch)SendMessageW(otherSearch,EM_GETSEL,reinterpret_cast<WPARAM>(&editStart),reinterpret_cast<LPARAM>(&editEnd));
    auto oldChildren=std::move(children);children.clear();list=otherList=search=otherSearch=filter=profileFilter=dateFilter=nullptr;
    for(auto h:oldChildren)if(IsWindow(h))DestroyWindow(h);
    RECT rc{};GetClientRect(hwnd,&rc);width=MulDiv(rc.right,96,dpi);height=MulDiv(rc.bottom,96,dpi);
    try{sidebar=std::clamp(std::stoi(setting("ui.sidebar_width",L"216")),160,std::max(160,width-610));}catch(...){}
    int x=sidebar+32,cw=width-x-32,bottom=height-(setting("ui.show_status_bar",L"true")==L"true"?58:26);
    {int mx=sidebar+12;for(int i=0;i<5;++i){auto b=add(L"BUTTON",kMenuNames[i],BS_OWNERDRAW,MenuBase+i,mx,19,kMenuWidths[i],34);SetPropW(b,L"Tab",reinterpret_cast<HANDLE>(1));SetPropW(b,L"Flat",reinterpret_cast<HANDLE>(1));setBackdrop(b,colors.surface);mx+=kMenuWidths[i]+2;}}
    if(setting("ui.show_toolbar",L"true")==L"true"){setBackdrop(button(hard()?L"Hard mode on":L"Hard mode",HardMode,width-277,19,124,false,connected),colors.surface);
    setBackdrop(button(locked()?L"Unlock settings":L"Lock settings",LockMode,width-141,19,120,false,connected),colors.surface);}
    if(page==Page::Profiles){
        button(L"+  New profile",NewProfile,width-174,105,142,true,connected&&!locked());
        search=add(L"EDIT",searchValue,ES_AUTOHSCROLL|WS_TABSTOP,Search,x,300,std::max(160,cw-380),32,WS_EX_CLIENTEDGE);searchStyle(search);SendMessageW(search,EM_SETCUEBANNER,TRUE,reinterpret_cast<LPARAM>(L"Search profiles…"));
        button(L"Import",ImportProfile,width-248,298,96,false,!readonly());button(L"Open profile",OverviewTab,width-140,298,108,false,connected);
        list=table(MainList,x,346,cw,std::max(90,bottom-346),{{L"Profile",std::max(180,cw-422)},{L"Status",130},{L"Websites",90},{L"Apps",70},{L"Schedules",96}});
    }else if(page==Page::Profile){
        auto p=currentProfile();if(!flag(p,"is_active")||(!hard()&&!locked()))button(flag(p,"is_active")?L"Deactivate":L"Activate profile",Activate,width-189,105,157,true,connected&&!profileReadonly());
        const wchar_t* tabs[]={L"Overview",L"Website rules",L"App rules",L"Schedules"};int tabWidth=std::min(128,(cw-24)/4);for(int i=0;i<4;++i){auto b=button(tabs[i],OverviewTab+i,x+i*tabWidth,177,tabWidth);RemovePropW(b,L"Icon");SetPropW(b,L"Tab",reinterpret_cast<HANDLE>(1));if(i==profileTab)SetPropW(b,L"Selected",reinterpret_cast<HANDLE>(1));}
        if(profileTab==0){
            button(L"Edit profile",EditProfile,x,367,117,false,!profileReadonly());button(L"Duplicate",DuplicateProfile,x+129,367,110,false,connected&&!locked());button(L"Export .fgp",ExportProfile,x+251,367,118,false,connected);button(L"Delete",DeleteProfile,x+381,367,94,false,!profileReadonly());
            if(!hard()&&!locked())button(L"Request override",Override,x,420,160,false,connected);button(L"+  Add schedule",NewSchedule,x+172,420,155,false,canAddSchedule());
        }else if(profileTab==1||profileTab==2){
            int half=(cw-20)/2;
            search=add(L"EDIT",searchValue,ES_AUTOHSCROLL|WS_TABSTOP,Search,x,263,half,31,WS_EX_CLIENTEDGE);otherSearch=add(L"EDIT",otherSearchValue,ES_AUTOHSCROLL|WS_TABSTOP,SecondarySearch,x+half+20,263,half,31,WS_EX_CLIENTEDGE);searchStyle(search);searchStyle(otherSearch);
            SendMessageW(search,EM_SETCUEBANNER,TRUE,reinterpret_cast<LPARAM>(L"Search blocklist…"));SendMessageW(otherSearch,EM_SETCUEBANNER,TRUE,reinterpret_cast<LPARAM>(L"Search allowlist…"));
            int listHeight=std::max(80,bottom-391);list=table(MainList,x,306,half,listHeight,{{L"Rule",std::max(100,half-174)},{L"Match",108},{L"Enabled",66}});otherList=table(OtherList,x+half+20,306,half,listHeight,{{L"Rule",std::max(100,half-174)},{L"Match",108},{L"Enabled",66}});
            int by=306+listHeight+12;int bw=(half-24)/4;
            button(L"+ Add",BlockAdd,x,by,bw,true,connected&&!locked());button(L"Edit",BlockEdit,x+bw+8,by,bw,false,!profileReadonly());button(L"On / off",BlockToggle,x+(bw+8)*2,by,bw,false,!profileReadonly());button(L"Delete",BlockDelete,x+(bw+8)*3,by,bw,false,!profileReadonly());
            int ax=x+half+20;button(L"+ Add",AllowAdd,ax,by,bw,true,!profileReadonly());button(L"Edit",AllowEdit,ax+bw+8,by,bw,false,!profileReadonly());button(L"On / off",AllowToggle,ax+(bw+8)*2,by,bw,false,!profileReadonly());button(L"Delete",AllowDelete,ax+(bw+8)*3,by,bw,false,!profileReadonly());
            button(L"Bulk add",BulkRules,x,by+44,96,false,connected&&!locked());button(L"Import .txt",ImportRules,x+108,by+44,111,false,connected&&!locked());
            if(profileTab==1){button(L"Categories",CategoryRules,x+231,by+44,112,false,connected&&!locked());button(L"Test a rule",TestRule,x+355,by+44,116,false,connected);}
        }else{
            button(L"+  Add schedule",NewSchedule,x,230,153,true,canAddSchedule());button(L"Edit",ScheduleEdit,x+165,230,86,false,!readonly());button(L"Enable / disable",ScheduleToggle,x+263,230,145,false,!readonly());button(L"Delete",ScheduleDelete,x+420,230,86,false,!readonly());
            list=table(MainList,x,282,cw,std::max(100,bottom-282),{{L"Schedule",std::max(150,cw-460)},{L"Recurrence",108},{L"Time windows",160},{L"Status",86},{L"Next activation",166}});
        }
    }else if(page==Page::Schedules){
        button(L"+  Add schedule",NewSchedule,width-190,105,158,true,canAddSchedule());button(L"Edit",ScheduleEdit,x,390,86,false,!readonly());button(L"Enable / disable",ScheduleToggle,x+98,390,145,false,!readonly());button(L"Delete",ScheduleDelete,x+255,390,86,false,!readonly());
        list=table(MainList,x,438,cw,std::max(85,bottom-438),{{L"Schedule",std::max(145,cw-520)},{L"Profile",120},{L"Windows",140},{L"Status",85},{L"Next activation",166}});
    }else if(page==Page::Statistics){
        button(L"Export CSV",StatsExport,width-156,105,124,false,connected);
        profileFilter=add(WC_COMBOBOXW,L"",CBS_DROPDOWNLIST|WS_TABSTOP|WS_VSCROLL,ProfileFilter,x,171,220,300);SendMessageW(profileFilter,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(L"All profiles"));int selectedProfile=0,profileIndex=1;for(auto&p:profiles()){SendMessageW(profileFilter,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(str(p,"name").c_str()));if(number(p,"id")==statsProfileId)selectedProfile=profileIndex;++profileIndex;}if(!selectedProfile&&statsProfileId){statsProfileId=0;statistics=Json::object();statisticsRefresh={};}SendMessageW(profileFilter,CB_SETCURSEL,selectedProfile,0);
        dateFilter=add(WC_COMBOBOXW,L"",CBS_DROPDOWNLIST|WS_TABSTOP,DateFilter,x+232,171,190,250);for(auto s:{L"Last 24 hours",L"Last 7 days",L"Last 30 days",L"All retained events"})SendMessageW(dateFilter,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(s));SendMessageW(dateFilter,CB_SETCURSEL,statsPeriod,0);
        list=table(MainList,x,430,cw,std::max(90,bottom-430),{{L"Blocked target",std::max(180,cw-325)},{L"Type",100},{L"Profile",145},{L"Attempts",80}});
    }else if(page==Page::Logs){
        button(L"Export CSV",LogsExport,width-156,105,124,false,connected);
        search=add(L"EDIT",searchValue,ES_AUTOHSCROLL|WS_TABSTOP,Search,x,179,std::max(150,cw-230),32,WS_EX_CLIENTEDGE);searchStyle(search);SendMessageW(search,EM_SETCUEBANNER,TRUE,reinterpret_cast<LPARAM>(L"Search activity, targets, or details…"));
        filter=add(WC_COMBOBOXW,L"",CBS_DROPDOWNLIST|WS_TABSTOP|WS_VSCROLL,Filter,width-250,179,218,300);
        for(auto s:{L"All event types",L"PROFILE",L"DOMAIN",L"APP",L"SCHEDULE",L"HARD_MODE",L"OVERRIDE",L"TAMPER",L"SERVICE"})SendMessageW(filter,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(s));SendMessageW(filter,CB_SETCURSEL,std::max(0,logFilter),0);
        list=table(MainList,x,230,cw,std::max(100,bottom-230),{{L"Time",160},{L"Event",150},{L"Details",std::max(200,cw-394)},{L"Level",84}});
    }else if(page==Page::Settings){
        filter=add(WC_COMBOBOXW,L"",CBS_DROPDOWNLIST|WS_TABSTOP,Filter,x,177,205,320);for(auto s:{L"General",L"Appearance",L"Website blocking",L"Application blocking",L"Protection",L"Notifications",L"Backup",L"Advanced",L"About FocusGuard"})SendMessageW(filter,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(s));SendMessageW(filter,CB_SETCURSEL,settingsTab,0);
        if(settingsTab==8){
            button(L"Change password",ChangePassword,x,418,172,false,!readonly());button(L"Export backup",BackupExport,x+184,418,153,false,connected);button(L"Restore backup",BackupImport,x+349,418,159,false,!readonly());
            if(!hard())button(fg::TestBuild?L"Uninstall test build":L"Uninstall FocusGuard",TestUninstall,x,470,181,false,canUninstall());
            if(*FG_UPDATE_REPO)button(updateRunning?L"Checking…":L"Check for updates",CheckUpdates,x+cw-190,318,190,!updateAvailable.empty(),!updateRunning);
        }else{
            button(L"Edit setting",SettingsEdit,width-159,175,127,false,false);
            int top=229;
            if(settingsTab==1){button(L"System theme",ThemeSystem,x,229,137,false,!readonly());button(L"Light",ThemeLight,x+149,229,86,false,!readonly());button(L"Dark",ThemeDark,x+247,229,86,false,!readonly());top=282;}
            if(settingsTab==6){button(L"Export backup",BackupExport,x,229,149,false,connected);button(L"Restore backup",BackupImport,x+161,229,151,false,!readonly());top=282;}
            if(settingsTab==0){button(L"Change password",ChangePassword,x,229,174,false,!readonly());top=282;}
            if(settingsTab==5){button(L"Test notification",TestNotification,x,229,171,false,connected);top=308;}
            list=table(MainList,x,top,cw,std::max(100,bottom-top),{{L"Setting",std::max(200,cw-325)},{L"Value",180},{L"Availability",145}});
        }
    }else if(page==Page::Test){
#ifdef FG_TEST_BUILD
        button(L"Refresh now",TestRefresh,width-158,105,126);
        int actions=bottom-94;
        list=table(MainList,x,219,cw,std::max(95,actions-232),{{L"Subsystem",std::max(200,cw/3)},{L"Live status",std::max(300,cw-cw/3-12)}});
        int bw=(cw-32)/5;int ids[]={TestPing,TestHTTP,TestHTTPS,TestReset,TestStopSchedules,TestNotification,TestServiceRestart,TestServiceStop,TestClear,TestUninstall};
        const wchar_t* captions[]={L"Test IPC",L"HTTP page",L"HTTPS page",L"Clear expired locks",L"Stop schedules",L"Notification",L"Restart service",L"Stop service",L"Clear test data",L"Uninstall test"};
        for(int i=0;i<10;++i){if((hard()||locked())&&(i==3||i==4||i==6||i==7||i==8))continue;if(i==9&&hard())continue;button(captions[i],ids[i],x+(i%5)*(bw+8),actions+(i/5)*44,bw,false,i==9?canUninstall():i==6||connected);}
#endif
    }
    updateLists();mainViewport.restore(list,true);otherViewport.restore(otherList,true);builtView=nextView;
    if(focusedId)if(HWND target=GetDlgItem(hwnd,focusedId)){SetFocus(target);if(preserve&&(focusedId==Search||focusedId==SecondarySearch))SendMessageW(target,EM_SETSEL,editStart,editEnd);}
    if(page==Page::Statistics&&rpc)requestStatistics();InvalidateRect(hwnd,nullptr,TRUE);
}

std::wstring lower(std::wstring s){std::transform(s.begin(),s.end(),s.begin(),[](wchar_t c){return static_cast<wchar_t>(towlower(c));});return s;}
bool contains(const std::wstring&text,const std::wstring&needle){return needle.empty()||lower(text).find(lower(needle))!=std::wstring::npos;}
std::wstring windowsText(const Json&s){std::wstring result;for(auto&w:s.value("windows",Json::array())){if(!result.empty())result+=L", ";result+=str(w,"start")+L"-"+str(w,"end");}return result;}
bool scheduleHasProfile(const Json&s,int id){if(s.contains("profile_ids")&&s["profile_ids"].is_array())return std::find(s["profile_ids"].begin(),s["profile_ids"].end(),Json(id))!=s["profile_ids"].end();return number(s,"profile_id")==id;}
std::wstring scheduleProfileNames(const App&a,const Json&s){std::wstring result;auto ids=s.value("profile_ids",Json::array({number(s,"profile_id")}));for(auto&id:ids){if(!result.empty())result+=L", ";result+=a.profileName(id.get<int>());}return result;}
void App::updateLists(){
    if(updatingLists||(!rebuilding&&(buildPending||builtView!=viewKey())))return;
    updatingLists=true;struct Complete{bool& value;~Complete(){value=false;}} complete{updatingLists};
    const auto mainViewport=ListViewport::capture(list),otherViewport=ListViewport::capture(otherList);
    if(list){SendMessageW(list,WM_SETREDRAW,FALSE,0);ListView_DeleteAllItems(list);}if(otherList){SendMessageW(otherList,WM_SETREDRAW,FALSE,0);ListView_DeleteAllItems(otherList);}
    auto redraw=[](HWND h){if(h){SendMessageW(h,WM_SETREDRAW,TRUE,0);InvalidateRect(h,nullptr,TRUE);}};
    if(page==Page::Profiles){for(auto&p:profiles())if(contains(str(p,"name")+L" "+str(p,"description"),searchValue)){int id=number(p,"id"),ns=0;for(auto&s:schedules())if(scheduleHasProfile(s,id))++ns;
        row(list,{str(p,"name"),flag(p,"effective_active")?(flag(p,"scheduled")?L"Scheduled · active":L"Active"):L"Ready",std::to_wstring(p.value("website_rules",Json::array()).size()),std::to_wstring(p.value("app_rules",Json::array()).size()),std::to_wstring(ns)},id);}}
    else if(page==Page::Profile&&(profileTab==1||profileTab==2)){auto p=currentProfile();for(auto&r:p.value(profileTab==1?"website_rules":"app_rules",Json::array())){bool allow=str(r,"list")==L"allowlist";if(contains(str(r,"value")+L" "+str(r,"match"),allow?otherSearchValue:searchValue))row(allow?otherList:list,{str(r,"value"),str(r,"match"),flag(r,"enabled",true)?L"Yes":L"No"},number(r,"id"));}}
    else if(page==Page::Schedules||(page==Page::Profile&&profileTab==3)){for(auto&s:schedules()){if(page==Page::Profile&&!scheduleHasProfile(s,profileId))continue;row(list,{str(s,"name"),page==Page::Schedules?scheduleProfileNames(*this,s):str(s,"recurrence"),windowsText(s),flag(s,"active")?(flag(s,"in_break")?L"Break":L"Active"):flag(s,"enabled")?L"Scheduled":L"Disabled",timeValue(s,"next_activation")},number(s,"id"));}}
    else if(page==Page::Statistics){
        for(auto&target:statistics.value("targets",Json::array()))row(list,{str(target,"target"),str(target,"event_type"),str(target,"profile_name",profileName(number(target,"profile_id"))),str(target,"count",L"0")});
        if(flag(statistics,"targets_truncated"))row(list,{L"Other targets (beyond the top "+str(statistics,"targets_limit",L"1000")+L")",L"Combined",L"Selected profiles",str(statistics,"other_target_blocks",L"0")});
    }else if(page==Page::Logs){std::wstring kind=filter?textOf(filter):L"All event types";auto logs=snapshot.value("logs",Json::array());for(auto&e:logs){auto details=str(e,"details"),type=str(e,"event_type");if(!contains(type+L" "+details,searchValue)||(kind!=L"All event types"&&!contains(type,kind)))continue;row(list,{timeValue(e,"timestamp"),type,details,str(e,"severity",L"info")});}}
    else if(page==Page::Settings&&settingsTab>=0&&settingsTab<8){
        const char* prefixes[]={"general.","ui.","web.","app.","protection.","notif.","backup.","advanced."};settingKeys.clear();auto settings=snapshot.value("settings",Json::object());
        for(auto it=settings.begin();it!=settings.end();++it){
            if(it.key().rfind(prefixes[settingsTab],0)!=0||it.key().find("password_hash")!=std::string::npos||it.key().find("salt")!=std::string::npos)continue;
            if((hard()||locked())&&pauseOrOverrideSetting(it.key()))continue;
            settingKeys.push_back(it.key());std::wstring name=wide(it.key().substr(std::string(prefixes[settingsTab]).size()));std::replace(name.begin(),name.end(),L'_',L' ');if(!name.empty())name[0]=static_cast<wchar_t>(towupper(name[0]));
            if(it.key()=="protection.block_clock_change")name=L"Protect timers from clock changes";
            const auto support=settingSupport(it.key());auto value=it.value().is_string()?wide(it.value().get<std::string>()):wide(it.value().dump());
            // Do not display a persisted default (for example "true") as the
            // effective state of a feature that this build cannot provide.
            if(support==SettingSupport::Unavailable)value=L"-";
            const wchar_t* availability=support==SettingSupport::Editable?L"Available":support==SettingSupport::Managed?L"Managed · read-only":L"Unavailable";
            row(list,{name,value,availability},static_cast<int>(settingKeys.size()));
        }
        if(settingsTab==2){
            const auto health=snapshot.value("health",Json::object());const auto guard=health.value("browser_guard",Json::object());
            row(list,{L"Required browser protection",L"Companion installed and private access enabled - 30-second grace",L"Enforced by service"});
            row(list,{L"Supported browsers",L"Chrome, Chrome Beta, Chrome Dev, Edge, Firefox, Firefox Beta and LibreWolf",L"Verified browser installation"});
            row(list,{L"Browser guard",!connected?L"Service offline":flag(guard,"active")?L"Active - browser requirements enforced":L"Waiting for active website block rules",L"Service status"});
            for(const auto& browser:guard.value("browsers",Json::array()))row(list,{str(browser,"browser")+L" (PID "+str(browser,"pid")+L")",flag(browser,"compliant")?L"Extension and private access verified":str(browser,"reason")+L" - closes in "+str(browser,"remaining_seconds",L"0")+L"s",L"Service status"});
            if(!str(guard,"error").empty())row(list,{L"Browser guard error",str(guard,"error"),L"Service status"});
        }
        if(settingsTab==6){
            const auto health=snapshot.value("health",Json::object());const auto lastSuccess=integer64(health,"automatic_backup_last_success");
            row(list,{L"Last successful automatic backup",!connected?L"Service offline":lastSuccess?localTime(lastSuccess):L"No successful backup yet",L"Service status"});
            row(list,{L"Last automatic backup file",!connected?L"Service offline":str(health,"automatic_backup_last_file").empty()?L"No archive recorded":str(health,"automatic_backup_last_file"),L"Service status"});
            row(list,{L"Last automatic backup error",!connected?L"Service offline":str(health,"automatic_backup_error").empty()?L"None reported":str(health,"automatic_backup_error"),L"Service status"});
            row(list,{L"Automatic backup folder",!connected?L"Service offline":str(health,"automatic_backup_folder",L"Not reported"),L"Service status"});
        }
    }else if(page==Page::Test){
        auto h=snapshot.value("health",Json::object());
        auto state=[&](const char*k,const wchar_t*yes,const wchar_t*no){return !connected?L"OFFLINE - awaiting service":!h.contains(k)?L"NOT REPORTED":flag(h,k)?std::wstring(yes):std::wstring(no);};
        row(list,{L"Named pipe IPC",connected?L"CONNECTED · last roundtrip "+std::to_wstring(latency)+L" ms":L"OFFLINE · automatic retry every 2 seconds"});
        row(list,{L"Core service",connected?L"RUNNING · PID "+str(h,"service_pid",L"not reported"):L"NOT CONNECTED"});
        row(list,{L"Windows Filtering Platform",state("wfp_open",L"OPEN",L"DEGRADED - WFP is unavailable")});
        row(list,{L"Installed WFP filters",connected?str(h,"filter_count",L"Not reported"):L"Not available"});
        row(list,{L"HTTP block page",state("proxy_http",L"LISTENING",L"NOT LISTENING")});row(list,{L"HTTPS block page",state("proxy_https",L"LISTENING",L"UNAVAILABLE")});
        row(list,{L"WMI process detection",state("wmi_active",L"ACTIVE",L"INACTIVE - see polling status")});row(list,{L"Process polling",state("polling_active",L"ACTIVE",L"INACTIVE")});
        row(list,{L"Database",state("db_ok",L"OK",L"ERROR")+L" · "+str(h,"db_size",L"0")+L" bytes"});row(list,{L"Application blocks today",str(h,"kills_today",L"Not reported")});
        row(list,{L"Automatic backups",state("automatic_backup_enabled",L"ENABLED",L"DISABLED")});
        auto lastBackup=integer64(h,"automatic_backup_last_success");row(list,{L"Last successful backup",!connected?L"Service offline":lastBackup?localTime(lastBackup):L"No successful backup yet"});
        row(list,{L"Last backup error",!connected?L"Service offline":str(h,"automatic_backup_error").empty()?L"None reported":str(h,"automatic_backup_error")});
        for(auto key:{"automatic_backup_last_file","automatic_backup_folder"})if(h.contains(key))row(list,{wide(key),str(h,key)});
        row(list,{L"Browser policy",state("browser_policy_ready",L"READY - supported browser policies applied",L"NOT READY - check details below")});
        row(list,{L"Browser companion",state("browser_companion_connected",L"CONNECTED - see per-browser verification",L"NOT CONNECTED - install the matching browser companion")});
        const auto guard=h.value("browser_guard",Json::object());
        row(list,{L"Browser guard",!connected?L"OFFLINE":flag(guard,"active")?L"ACTIVE - companion and private access required":L"No active website blocks"});
        for(const auto& browser:guard.value("browsers",Json::array()))row(list,{str(browser,"browser")+L" PID "+str(browser,"pid"),flag(browser,"compliant")?L"VERIFIED":str(browser,"reason")+L" - "+str(browser,"remaining_seconds",L"0")+L"s remaining"});
        if(!str(guard,"error").empty())row(list,{L"Browser guard error",str(guard,"error")});
        for(auto key:{"browser_policy_error","browser_policy_conflicts","browser_policy_limited_patterns"})if(h.contains(key))row(list,{wide(key),str(h,key)});
        row(list,{L"WFP layer limits",str(h,"web_limitations",L"Not reported by the service")});
        row(list,{L"VPN/browser coverage",L"Companions act before browser VPN routing. Supported browsers require extension/private access; verified unsupported browsers close. Custom executable detection is not a zero-loophole guarantee."});
        row(list,{L"Binary integrity",!connected?L"OFFLINE":!h.contains("integrity_ok")||h["integrity_ok"].is_null()?L"NOT CHECKED":flag(h,"integrity_ok")?L"VERIFIED":L"ERROR - check integrity details"});
        for(auto key:{"integrity_error","protection_error"})if(h.contains(key)&&!str(h,key).empty())row(list,{wide(key),str(h,key)});
        row(list,{L"Protection status",str(h,"protection_status",L"Not reported by the service")});
        for(auto key:{"watchdog_pid","helper_pid","proxy_pid","ca_status","dns_status","wfp_error","proxy_error"})if(h.contains(key))row(list,{wide(key),str(h,key)});
    }
    // COMCTL commits its new item layout and scroll range when redraw resumes.
    // Restoring before that point uses stale bounds and the commit can reset the
    // viewport again. Paint remains queued until this handler returns.
    redraw(list);redraw(otherList);mainViewport.restore(list);otherViewport.restore(otherList);updateSettingAction();
}

void App::requestStatistics(bool force){
    if(!rpc||!connected||page!=Page::Statistics)return;
    if(statsPending)return;
    if(!force&&Clock::now()-statisticsRefresh<std::chrono::seconds(2))return;
    const int period=statsPeriod,pid=statsProfileId;std::int64_t now=std::time(nullptr);
    const std::int64_t since=period==0?now-86400:period==1?now-7*86400:period==2?now-30*86400:0;
    statsPending=true;rpc->call("stats.summary",{{"since",since},{"profile_id",pid}},[this,period,pid](Json result){
        statsPending=false;if(period!=statsPeriod||pid!=statsProfileId){requestStatistics(true);return;}
        statisticsRefresh=Clock::now();if(flag(result,"ok")){statistics=std::move(result);statsError.clear();}else{statistics=Json::object();statsError=str(result,"error",L"Statistics are currently unavailable.");}
        if(page==Page::Statistics){updateLists();InvalidateRect(hwnd,nullptr,FALSE);}
    });
}

// ---- Opt-in update check ------------------------------------------------------
// Reads the latest GitHub release on a worker thread and only ever links to the
// release page; it never downloads or installs anything. Automatic checks run only
// when general.check_for_updates is on: one minute after start, then once a day.
// An upgrade replaces FocusGuard.exe while this copy keeps running the old code.
// Once Windows Installer has finished, start the new copy and exit, keeping the
// window's visibility. Upgrades are refused during Hard Mode, so this never shortens it.
void App::restartIfReplaced(){
    if(!fg::imageReplacedAndSettled(imageAtStart))return;
    if(!IsWindowEnabled(hwnd))return;          // a dialog is open; retry on a later tick
    imageAtStart=fg::currentImageIdentity();   // act once per replacement
    std::wstring path(32768,L'\0');const DWORD length=GetModuleFileNameW(nullptr,path.data(),static_cast<DWORD>(path.size()));
    if(!length||length>=path.size())return;path.resize(length);
    std::wstring command=L"\""+path+L"\""+(IsWindowVisible(hwnd)?L"":L" --tray");
    if(singletonMutex){CloseHandle(singletonMutex);singletonMutex=nullptr;}
    STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION process{};
    if(!CreateProcessW(path.c_str(),command.data(),nullptr,nullptr,FALSE,0,nullptr,nullptr,&startup,&process)){
        singletonMutex=CreateMutexW(nullptr,FALSE,fg::MutexName);return;}
    CloseHandle(process.hThread);CloseHandle(process.hProcess);
    intentionalExit=true;DestroyWindow(hwnd);
}
void App::checkForUpdates(bool manual){
    if(!*FG_UPDATE_REPO)return;
    if(updateRunning){if(manual)updateManual=true;return;}
    updateRunning=true;updateManual=manual;if(manual)build();
    HWND target=hwnd;
    std::thread([target]{
        auto info=std::make_unique<fg::UpdateInfo>(fg::checkLatestRelease(FG_UPDATE_REPO,FG_VERSION));
        if(PostMessageW(target,WM_UPDATE_RESULT,0,reinterpret_cast<LPARAM>(info.get())))info.release();
    }).detach();
}
void App::autoUpdateCheck(){
    if(!*FG_UPDATE_REPO||updateRunning||!connected||setting("general.check_for_updates",L"false")!=L"true")return;
    const ULONGLONG now=GetTickCount64();
    if(lastAutoUpdateCheck?now-lastAutoUpdateCheck<24ull*60*60*1000:now-updateStarted<60ull*1000)return;
    lastAutoUpdateCheck=now;checkForUpdates(false);
}
void App::updateResult(fg::UpdateInfo info){
    const bool manual=updateManual;updateRunning=false;updateManual=false;
    if(info.ok)updateAvailable=info.newer?info.latest:std::wstring();
    if(page==Page::Settings&&settingsTab==8)build();
    if(!info.ok){if(manual)message(hwnd,L"Couldn't check for updates.\n\n"+info.error,true);return;}
    const std::wstring hardNote=hard()?L"\n\nHard Mode is on, so the new version can be installed after it ends.":L"";
    if(!info.newer){if(manual)message(hwnd,L"FocusGuard is up to date.\n\nYou have version "+wide(FG_VERSION)+L", the latest release.");return;}
    if(manual){
        if(confirm(hwnd,L"FocusGuard "+info.latest+L" is available. You have "+wide(FG_VERSION)+L".\n\nOpen the release page to download it?"+hardNote))
            ShellExecuteW(hwnd,L"open",info.url.c_str(),nullptr,nullptr,SW_SHOWNORMAL);
        return;
    }
    // Automatic checks announce each new version once, not on every start.
    wchar_t seen[64]{};DWORD bytes=sizeof(seen);
    RegGetValueW(HKEY_CURRENT_USER,preferenceKey().c_str(),L"UpdateNotifiedVersion",RRF_RT_REG_SZ,nullptr,seen,&bytes);
    if(info.latest==seen)return;
    HKEY key{};if(RegCreateKeyExW(HKEY_CURRENT_USER,preferenceKey().c_str(),0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr)==ERROR_SUCCESS){
        RegSetValueExW(key,L"UpdateNotifiedVersion",0,REG_SZ,reinterpret_cast<const BYTE*>(info.latest.c_str()),static_cast<DWORD>((info.latest.size()+1)*sizeof(wchar_t)));RegCloseKey(key);}
    balloon(L"FocusGuard "+info.latest+L" is available",L"Open Help > Check for updates to download it."+hardNote);
}

void App::balloon(const std::wstring& title,const std::wstring& body){
    if(setting("notif.enabled",L"true")==L"false"){notificationStatus=L"Notifications are disabled in FocusGuard";return;}
    if(!ownsNotifications())return;
    bool sound=setting("notif.sound_enabled",L"true")==L"true";auto soundType=setting("notif.sound_type",L"default");std::wstring fallbackReason;
    if(setting("notif.use_windows_toast",L"true")==L"true"){
        auto result=fg::showToast(title,body,sound,soundType);notificationStatus=result.detail;
        if(result.sent||result.disabledByWindows){InvalidateRect(hwnd,nullptr,FALSE);return;}
        fallbackReason=result.detail;
    }
    tray.uFlags=NIF_INFO;wcsncpy_s(tray.szInfoTitle,title.c_str(),_TRUNCATE);wcsncpy_s(tray.szInfo,body.c_str(),_TRUNCATE);tray.dwInfoFlags=NIIF_INFO;
    if(!sound||soundType==L"none"||soundType==L"subtle")tray.dwInfoFlags|=NIIF_NOSOUND;
    bool sent=Shell_NotifyIconW(NIM_MODIFY,&tray)!=FALSE;
    if(sent&&sound&&soundType==L"subtle")PlaySoundW(L"SystemAsterisk",nullptr,SND_ALIAS|SND_ASYNC|SND_NODEFAULT);
    notificationStatus=sent?L"Windows tray notification submitted":L"Windows tray notification could not be submitted";
    if(!fallbackReason.empty())notificationStatus+=L" - "+fallbackReason;
    InvalidateRect(hwnd,nullptr,FALSE);
}
void App::notifyChanges(const Json& previous){
    if(!ownsNotifications())return;
    if(setting("protection.alert_on_tamper",L"true")==L"true"){
        auto currentHealth=snapshot.value("health",Json::object()),oldHealth=previous.value("health",Json::object());std::wstring issue;
        for(auto key:{"integrity_error","protection_error"}){auto current=str(currentHealth,key);if(!current.empty()&&current!=str(oldHealth,key)&&(std::string(key)!="integrity_error"||(currentHealth.contains("integrity_ok")&&!currentHealth["integrity_ok"].is_null()&&!flag(currentHealth,"integrity_ok")))){if(!issue.empty())issue+=L" ";issue+=current;}}
        if(previous.contains("settings")){std::int64_t cursor=0;for(auto&e:previous.value("logs",Json::array()))cursor=std::max(cursor,integer64(e,"id"));for(auto&e:snapshot.value("logs",Json::array()))if(integer64(e,"id")>cursor&&str(e,"event_type").find(L"TAMPER")!=std::wstring::npos){if(issue.empty())issue=str(e,"details");break;}}
        if(!issue.empty())balloon(L"FocusGuard protection alert",issue);
    }
    if(!previous.contains("settings"))return;
    // Warn once per browser and reason before the service closes it; otherwise
    // the browser simply disappears after the grace period.
    {const auto guard=snapshot.value("health",Json::object()).value("browser_guard",Json::object());std::set<std::wstring> pending;
     if(flag(guard,"active"))for(const auto& browser:guard.value("browsers",Json::array())){
        const auto seconds=integer64(browser,"remaining_seconds");if(flag(browser,"compliant")||seconds<=0)continue;
        const auto key=str(browser,"pid")+L"|"+str(browser,"reason");pending.insert(key);
        if(browserWarningsSent.insert(key).second)balloon(str(browser,"browser",L"A browser")+L" will close in "+durationText(seconds),str(browser,"reason")+L" See Settings > Website blocking for details.");
     }
     std::erase_if(browserWarningsSent,[&](const std::wstring& key){return !pending.contains(key);});}
    {std::int64_t cursor=0;for(auto&e:previous.value("logs",Json::array()))cursor=std::max(cursor,integer64(e,"id"));bool closed=false,deferred=false;
     for(auto&e:snapshot.value("logs",Json::array())){
        if(integer64(e,"id")<=cursor)continue;const auto type=str(e,"event_type");
        if(type==L"BROWSER_CLOSED"&&!closed){closed=true;const auto details=Json::parse(e.value("details",std::string{}),nullptr,false);
            const auto reason=details.is_object()?str(details,"reason"):std::wstring{};
            balloon(L"FocusGuard closed "+(details.is_object()?str(details,"browser",L"a browser"):std::wstring(L"a browser")),reason.empty()?L"It did not meet the browser protection requirements.":reason);}
        if(type==L"TIME_ZONE_CHANGE_DEFERRED"&&!deferred){deferred=true;balloon(L"Time zone change deferred",str(e,"details"));}
     }}
    if(flag(previous,"hard_mode")!=hard()){
        if(hard()&&setting("notif.hard_mode_on",L"true")==L"true")balloon(L"Hard mode enabled",hardCountdown()+L" remaining. "+hardRelaxation());
        if(!hard()&&setting("notif.hard_mode_off",L"true")==L"true")balloon(L"Hard mode ended",L"The protected period has ended. Check active profiles for any remaining blocking.");
    }
    std::map<int,Json> oldSchedules;for(auto&s:previous.value("schedules",Json::array()))oldSchedules[number(s,"id")]=s;
    const auto now=integer64(snapshot,"evaluation_time",std::time(nullptr));int warning=5;try{warning=std::stoi(setting("notif.schedule_warning_minutes",L"5"));}catch(...){}
    for(auto&s:schedules()){
        const int id=number(s,"id");auto before=oldSchedules.contains(id)?oldSchedules[id]:Json::object();bool wasActive=flag(before,"active"),active=flag(s,"active"),wasBreak=flag(before,"in_break"),inBreak=flag(s,"in_break");
        if(active&&!wasActive&&setting("notif.schedule_start",L"true")==L"true")balloon(L"Schedule started",str(s,"name")+L" is now active for "+scheduleProfileNames(*this,s)+L".");
        if(!active&&wasActive&&setting("notif.schedule_end",L"true")==L"true")balloon(L"Schedule ended",str(s,"name")+L" has finished its time window.");
        if(inBreak&&!wasBreak&&setting("notif.break_reminder",L"true")==L"true")balloon(L"Time for a break",str(s,"name")+L": "+durationText(integer64(s,"break_remaining"))+L" until work resumes.");
        if(active&&!inBreak&&wasBreak&&setting("notif.break_end_warning",L"true")==L"true")balloon(L"Break ended",str(s,"name")+L" has resumed blocking.");
        auto next=integer64(s,"next_activation");if(warning>0&&flag(s,"enabled")&&!active&&next>now&&next-now<=warning*60&&scheduleWarningSent[id]!=next){scheduleWarningSent[id]=next;balloon(L"Focus session starts soon",str(s,"name")+L" starts at "+localTime(flag(snapshot,"clock_protected")?std::time(nullptr)+next-now:next,false)+L" (in "+durationText(next-now)+L").");}
        auto remaining=integer64(s,"break_remaining"),deadline=now+remaining;if(inBreak&&wasBreak&&remaining>0&&remaining<=60&&setting("notif.break_end_warning",L"true")==L"true"&&std::llabs(breakWarningSent[id]-deadline)>5){breakWarningSent[id]=deadline;balloon(L"Your break is almost over",str(s,"name")+L" resumes in "+durationText(remaining)+L".");}
        oldSchedules.erase(id);
    }
    for(auto&[id,s]:oldSchedules)if(flag(s,"active")&&setting("notif.schedule_end",L"true")==L"true")balloon(L"Schedule ended",str(s,"name")+L" is no longer active.");
    if(setting("notif.app_blocked",L"false")==L"true"&&sameAppEventStream(previous,snapshot)){
        std::int64_t cursor=0;for(auto&e:appBlockEvents(previous))cursor=std::max(cursor,integer64(e,"id"));int count=0;std::wstring target;
        for(auto&e:appBlockEvents(snapshot))if(integer64(e,"id")>cursor&&str(e,"event_type")==L"app"&&integer64(e,"blocked_at")>=std::time(nullptr)-10){if(target.empty())target=str(e,"target");++count;}
        if(count)balloon(L"Application blocked",target+(count>1?L" and "+std::to_wstring(count-1)+L" other attempt(s)":L"")+L" matched an active focus rule.");
    }
}

void App::applyPreferences(){
    cachePreference(L"StartMinimized",setting("general.start_minimized",L"true")==L"true");cachePreference(L"AllowMultipleInstances",setting("advanced.allow_multiple_instances",L"false")==L"true");
    if(startupLaunch&&!startupPreferenceApplied){startupPreferenceApplied=true;if(flag(snapshot,"first_run")||setting("general.start_minimized",L"true")==L"false"){ShowWindow(hwnd,SW_SHOW);SetForegroundWindow(hwnd);}else ShowWindow(hwnd,SW_HIDE);}
    updateTray();
}
void App::updateTray(){
    if(!tray.hWnd)return;int active=0;for(auto&p:profiles())if(flag(p,"effective_active"))++active;
    std::wstring tooltip=std::wstring(kTitle)+L" - "+(!connected?L"Service offline":hard()?L"Hard mode: "+hardCountdown()+L" - "+hardRelaxation():std::to_wstring(active)+L" profile(s) active");
    tray.uFlags=NIF_TIP;wcsncpy_s(tray.szTip,tooltip.c_str(),_TRUNCATE);auto style=setting("ui.tray_icon_style",L"color"),key=style+(style==L"monochrome"?(darkTheme?L"-dark":L"-light"):L"");HICON old{};
    if(key!=trayStyle){HICON icon=trayIconForStyle(style);if(icon){old=styledTrayIcon;styledTrayIcon=icon;tray.hIcon=icon;tray.uFlags|=NIF_ICON;trayStyle=key;}}
    Shell_NotifyIconW(NIM_MODIFY,&tray);if(old)DestroyIcon(old);
}

void App::paint(HDC dc){
    RECT client{};GetClientRect(hwnd,&client);fill(dc,client,colors.background);
    const int footer=setting("ui.show_status_bar",L"true")==L"true"?32:0;
    fill(dc,box(0,0,width,72),colors.surface);fill(dc,box(0,72,sidebar,height-72-footer),colors.sidebar);
    line(dc,0,71,width,71,colors.border);line(dc,sidebar,72,sidebar,height-footer,colors.border);
    roundBox(dc,18,16,40,40,colors.accentSoft,colors.accentSoft,16);shield(dc,24,21,28,kBrandBlue);
    label(dc,L"FocusGuard",box(68,14,sidebar-72,28),headingFont,colors.text);label(dc,
#ifdef FG_TEST_BUILD
        L"TEST WORKSPACE",
#else
        L"YOUR FOCUS WORKSPACE",
#endif
        box(69,41,sidebar-72,18),smallFont,colors.muted);
    int active=0,rules=0,enabledSchedules=0;for(auto&p:profiles()){if(flag(p,"effective_active"))++active;rules+=static_cast<int>(p.value("website_rules",Json::array()).size()+p.value("app_rules",Json::array()).size());}for(auto&s:schedules())if(flag(s,"enabled"))++enabledSchedules;
    int x=sidebar+32,cw=width-x-32;
    bool browserAttention=false;{const auto guard=snapshot.value("health",Json::object()).value("browser_guard",Json::object());
        if(connected&&flag(guard,"active"))for(const auto& browser:guard.value("browsers",Json::array()))browserAttention=browserAttention||!flag(browser,"compliant");}
    {   // Status pill between the menu buttons and the header actions. The text ends in an
        // ellipsis when narrow, so it leads with the warning to keep that visible.
        const std::wstring status=(browserAttention?std::wstring(L"Browser needs attention  ·  "):std::wstring())+(!connected?L"Service offline  ·  retrying":hard()?L"HARD MODE  "+hardCountdown():L"Service online  ·  "+std::to_wstring(active)+L" active");
        const COLORREF tone=!connected||hard()||browserAttention?colors.amber:colors.positive;
        const int left=menuBarRight(sidebar)+14,right=(setting("ui.show_toolbar",L"true")==L"true"?width-277:width-20)-14;
        if(right-left>=110){auto old=SelectObject(dc,smallFont);SIZE size{};GetTextExtentPoint32W(dc,status.c_str(),static_cast<int>(status.size()),&size);SelectObject(dc,old);
            const int pill=std::min(right-left,MulDiv(size.cx,96,dpi)+44);roundBox(dc,left,22,pill,28,blend(colors.surface,tone,9),blend(colors.surface,tone,24),28);
            roundBox(dc,left+13,32,8,8,tone,tone,8);label(dc,status,box(left+29,22,pill-38,28),smallFont,colors.text);}
    }
    const wchar_t* nav[]={L"Profiles",L"Schedules",L"Statistics",L"Activity log",L"Settings",L"Test dashboard"};
    const wchar_t icons[]={Icon::Profiles,Icon::Calendar,Icon::Chart,Icon::History,Icon::Settings,Icon::Bug};
    int navCount=fg::TestBuild?6:5;
    const COLORREF hover=blend(colors.sidebar,colors.text,6);
    for(int i=0;i<navCount;++i){int y=112+i*49;bool selected=(i==0&&(page==Page::Profiles||page==Page::Profile))||(i==1&&page==Page::Schedules)||(i==2&&page==Page::Statistics)||(i==3&&page==Page::Logs)||(i==4&&page==Page::Settings)||(i==5&&page==Page::Test);
        if(selected){roundBox(dc,14,y-5,sidebar-28,40,colors.accentSoft,colors.accentSoft,12);roundBox(dc,14,y+6,4,18,colors.accent,colors.accent,4);}
        else if(hotItem==i)roundBox(dc,14,y-5,sidebar-28,40,hover,hover,12);
        glyph(dc,icons[i],box(28,y,24,30),selected?colors.accent:colors.muted);label(dc,nav[i],box(62,y,sidebar-112,30),bodyFont,selected?colors.accentText:colors.text);
        if(i==0&&connected){const auto text=std::to_wstring(profiles().size());roundBox(dc,sidebar-62,y+5,30,20,selected?colors.surface:blend(colors.sidebar,colors.text,8),selected?colors.surface:blend(colors.sidebar,colors.text,8),20);label(dc,text,box(sidebar-62,y+5,30,20),smallFont,colors.muted,DT_CENTER|DT_VCENTER|DT_SINGLELINE);}
    }
    int py=navCount==6?444:403;
    line(dc,25,py,sidebar-25,py,colors.border);label(dc,L"YOUR PROFILES",box(28,py+18,sidebar-56,22),labelFont,colors.muted);
    int count=0;for(auto&p:profiles()){int yy=py+52+count*33;if(yy>height-115)break;
        const bool current=page==Page::Profile&&number(p,"id")==profileId,on=flag(p,"effective_active");
        if(current)roundBox(dc,18,yy-3,sidebar-36,30,colors.surface,colors.border,12);else if(hotItem==100+count)roundBox(dc,18,yy-3,sidebar-36,30,hover,hover,12);
        roundBox(dc,31,yy+9,8,8,on?colors.positive:blend(colors.muted,colors.sidebar,35),on?colors.positive:blend(colors.muted,colors.sidebar,35),8);
        label(dc,str(p,"name"),box(50,yy,sidebar-72,26),bodyFont,current?colors.accentText:colors.text);++count;}
    label(dc,L"Less noise. More intention.",box(26,height-footer-58,sidebar-48,22),smallFont,colors.muted);
    label(dc,L"OFFLINE BY DESIGN",box(26,height-footer-34,sidebar-48,18),labelFont,blend(colors.muted,colors.sidebar,25));
    std::wstring title,sub;
    if(page==Page::Profiles){title=L"Make room for focus.";sub=L"Create a profile. Choose what stays out. Get into your flow.";}
    if(page==Page::Profile){auto p=currentProfile();title=str(p,"name",L"Profile");sub=str(p,"description",L"A little structure for what matters most.");if(sub.empty())sub=L"A little structure for what matters most.";}
    if(page==Page::Schedules){title=L"Build your rhythm.";sub=flag(snapshot,"time_zone_deferred")?L"Time zone change deferred · schedules keep the previous zone until protection ends":L"Local time · overlapping profiles combine · blocking wins across profiles";}
    if(page==Page::Statistics){title=L"Focus, in perspective.";sub=statsError.empty()?L"Database totals for the selected range. Last 24 hours is a rolling window.":statsError;}
    if(page==Page::Logs){title=L"A clear record.";sub=L"Profile changes, schedules, blocks and service activity in one place.";}
    if(page==Page::Settings){title=L"Make it yours.";sub=readonly()?L"Settings are read-only while disconnected, locked or in hard mode.":L"Select a setting to edit. Service status and managed values are read-only.";}
    if(page==Page::Test){title=L"Test dashboard";sub=L"Live subsystem health · refreshes every 2 seconds · no simulated status";}
    label(dc,title,box(x,98,std::max(210,cw-180),45),titleFont,colors.text);
    label(dc,sub,box(x,146,cw,24),smallFont,colors.muted);
    auto card=[&](int cx,int cy,int ww,const std::wstring&name,const std::wstring&value,const std::wstring&detail){
        roundBox(dc,cx,cy,ww,100,colors.surface,colors.border,16);
        auto has=[&](const wchar_t* word){return name.find(word)!=std::wstring::npos;};
        const wchar_t icon=has(L"HARD")?Icon::Shield:has(L"WEBSITE")?Icon::Globe:has(L"APP")?Icon::Apps:has(L"SCHEDULE")?Icon::Calendar:has(L"ATTEMPT")?Icon::Chart:has(L"RULES")?Icon::Tag:Icon::Profiles;
        const int text=ww>=190?ww-82:ww-38;if(ww>=190){roundBox(dc,cx+ww-56,cy+18,38,38,colors.accentSoft,colors.accentSoft,38);glyph(dc,icon,box(cx+ww-56,cy+18,38,38),colors.accent);}
        label(dc,name,box(cx+20,cy+15,text,20),labelFont,colors.muted);label(dc,value,box(cx+20,cy+36,text,36),value.size()>10?headingFont:titleFont,colors.text);label(dc,detail,box(cx+20,cy+74,ww-40,18),smallFont,colors.muted);};
    if(page==Page::Profiles){int ww=(cw-28)/3;card(x,181,ww,hard()?L"HARD MODE REMAINING":L"ACTIVE PROFILES",hard()?hardCountdown():connected?std::to_wstring(active):L"-",hard()?hardRelaxation():active?L"Keeping distractions out":L"Ready when you are");card(x+ww+14,181,ww,L"RULES IN YOUR WORKSPACE",connected?std::to_wstring(rules):L"-",L"Websites + applications");card(x+(ww+14)*2,181,cw-2*(ww+14),L"SCHEDULES",connected?std::to_wstring(enabledSchedules):L"-",L"Enabled local-time routines");}
    if(page==Page::Profile){auto p=currentProfile();line(dc,x,210,x+cw,210,colors.border);
        if(profileTab==0){int ww=(cw-28)/3;card(x,239,ww,hard()?L"HARD MODE REMAINING":L"PROFILE STATUS",hard()?hardCountdown():flag(p,"effective_active")?L"Active":L"Ready",hard()?hardRelaxation():flag(p,"scheduled")?L"Controlled by a schedule":L"Manual activation");card(x+ww+14,239,ww,L"WEBSITE RULES",std::to_wstring(p.value("website_rules",Json::array()).size()),L"Blocklist + allowlist");card(x+2*(ww+14),239,cw-2*(ww+14),L"APP RULES",std::to_wstring(p.value("app_rules",Json::array()).size()),L"Blocklist + allowlist");
            label(dc,L"How this profile works",box(x,480,cw,28),headingFont,colors.text);label(dc,L"An enabled allowlist permits only matching websites or apps. Website and app lists work separately. Other active profiles can still block a match. FocusGuard and essential Windows processes remain available.",box(x,517,cw,78),bodyFont,colors.muted,DT_LEFT|DT_WORDBREAK);
        }else if(profileTab==1||profileTab==2){int half=(cw-20)/2;label(dc,L"Blocklist",box(x,230,half,25),headingFont,colors.text);label(dc,L"Allowlist - allow only",box(x+half+20,230,half,25),headingFont,colors.text);}
    }
    if(page==Page::Schedules){
        int top=187,weekHeight=186,dayWidth=cw/7;roundBox(dc,x,top,cw,weekHeight,colors.surface,colors.border);
        std::time_t now=std::time(nullptr);std::tm today{};localtime_s(&today,&now);today.tm_hour=12;today.tm_min=today.tm_sec=0;today.tm_mday-=((today.tm_wday+6)%7);std::mktime(&today);
        for(int d=0;d<7;++d){auto date=today;date.tm_mday+=d;auto dayEpoch=std::mktime(&date);(void)dayEpoch;wchar_t caption[32]{},iso[16]{};wcsftime(caption,32,L"%a  %d",&date);wcsftime(iso,16,L"%Y-%m-%d",&date);
            int dx=x+d*dayWidth;label(dc,caption,box(dx+12,top+12,dayWidth-24,24),smallFont,colors.muted);if(d)line(dc,dx,top+8,dx,top+weekHeight-8,colors.border);
            int sy=top+49,count=0;for(auto&s:schedules()){if(!flag(s,"enabled"))continue;auto rec=str(s,"recurrence");int days=number(s,"days",127);bool applies=rec==L"daily"||rec==L"one_time"||(days&(1<<date.tm_wday));auto start=str(s,"start_date"),end=str(s,"end_date");if(!start.empty()&&std::wstring(iso)<start)applies=false;if(!end.empty()&&std::wstring(iso)>end)applies=false;if(!applies)continue;
                if(count>=2){label(dc,L"+ more",box(dx+12,sy,dayWidth-24,20),smallFont,colors.muted);break;}
                roundBox(dc,dx+8,sy,dayWidth-16,48,colors.accentSoft,colors.accentSoft,7);label(dc,str(s,"name"),box(dx+15,sy+4,dayWidth-30,20),smallFont,colors.accentText);label(dc,windowsText(s),box(dx+15,sy+25,dayWidth-30,18),smallFont,colors.muted);sy+=56;++count;
            }if(!count)label(dc,L"Open day",box(dx+12,top+61,dayWidth-24,22),smallFont,colors.muted);
        }
    }
    if(page==Page::Statistics){
        bool loaded=flag(statistics,"ok")&&connected;int metric=(cw-28)/3;card(x,218,metric,L"RECORDED ATTEMPTS",loaded?str(statistics,"total_blocks",str(statistics,"total",L"0")):L"-",statsPeriod==0?L"Rolling last 24 hours":L"Within selected range");card(x+metric+14,218,metric,L"WEBSITE BLOCKS",loaded?str(statistics,"website_blocks",L"0"):L"-",L"Recorded by enforcement");card(x+2*(metric+14),218,cw-2*(metric+14),L"APPLICATION BLOCKS",loaded?str(statistics,"app_blocks",L"0"):L"-",L"Recorded process blocks");
        const auto source=statistics.value(statsPeriod==0?"hourly":"daily",Json::array());std::vector<std::int64_t> bins;if(statsPeriod==0){bins.assign(25,0);auto endHour=integer64(statistics,"to",std::time(nullptr))/3600*3600;for(auto&entry:source){auto index=(integer64(entry,"hour")-(endHour-24*3600))/3600;if(index>=0&&index<25)bins[static_cast<size_t>(index)]+=integer64(entry,"count");}}else{for(auto&entry:source)bins.push_back(integer64(entry,"count"));if(bins.empty())bins.assign(statsPeriod==1?7:30,0);if(bins.size()>36){std::vector<std::int64_t> compact(36);for(size_t i=0;i<bins.size();++i)compact[i*36/bins.size()]+=bins[i];bins=std::move(compact);}}
        label(dc,statsPeriod==0?L"Hourly attempts - last 24 hours":L"Blocking history - selected range",box(x,337,cw/2,22),smallFont,colors.muted);
        auto max=*std::max_element(bins.begin(),bins.end());int chartX=x+cw/2,bw=std::max(3,(cw/2-10)/static_cast<int>(bins.size()));for(size_t i=0;i<bins.size();++i){int bh=max?std::max(2,static_cast<int>(bins[i]*54/max)):2;roundBox(dc,chartX+static_cast<int>(i)*bw,401-bh,std::max(2,bw-4),bh,bins[i]?colors.accent:colors.border,bins[i]?colors.accent:colors.border,3);}
        label(dc,loaded?L"Recorded events: "+str(statistics,"total",L"0")+L". Website events include IP connection drops, not unique page visits.":statsError.empty()?L"Loading database statistics...":L"Statistics are currently unavailable.",box(x,369,cw/2-12,45),smallFont,colors.muted,DT_LEFT|DT_WORDBREAK);
    }
    if(page==Page::Settings&&settingsTab==5)label(dc,notificationStatus,box(x,276,cw,22),smallFont,colors.muted);
    if(page==Page::Settings&&settingsTab==8){
#ifdef FG_TEST_BUILD
        roundBox(dc,x,233,cw,69,colors.accentSoft,colors.border);label(dc,L"TEST BUILD - protection features are relaxed",box(x+18,244,cw-36,24),headingFont,colors.amber);label(dc,L"Test and production installations keep separate services, ports and data.",box(x+18,273,cw-36,20),smallFont,colors.muted);
#else
        label(dc,L"A quieter workspace, built for Windows.",box(x,238,cw,30),headingFont,colors.text);
#endif
        label(dc,L"FocusGuard "+wide(FG_VERSION)+L"  ·  Windows x64  ·  Native Win32",box(x,324,cw-210,27),bodyFont,colors.text);
        if(!updateAvailable.empty())label(dc,L"Version "+updateAvailable+L" is available",box(x,300,cw-210,22),smallFont,colors.accentText);
        label(dc,L"Your profiles and schedule decisions stay on this computer. Privileged operations run in the local service. The test dashboard reports actual enforcement capabilities and limitations.",box(x,360,cw,50),smallFont,colors.muted,DT_LEFT|DT_WORDBREAK);
    }
    if(page==Page::Test){roundBox(dc,x,181,cw,28,colors.accentSoft,colors.accentSoft,5);label(dc,L"TEST BUILD  ·  Protection relaxed  ·  Easy uninstall available",box(x+12,183,cw-24,24),smallFont,colors.amber);}
    if(footer){fill(dc,box(0,height-32,width,32),colors.surface);line(dc,0,height-33,width,height-33,colors.border);
    std::wstring status=!connected?L"Service unavailable. Install the MSI and start the FocusGuard service to manage profiles.":hard()?L"HARD MODE - "+hardCountdown()+L" - "+hardRelaxation():locked()?L"SETTINGS LOCKED - enter your password to make changes.":L"All changes saved locally  ·  "+std::to_wstring(active)+L" profile"+(active==1?L"":L"s")+L" active";
    const bool warn=!connected||hard()||locked();glyph(dc,!connected?Icon::Warning:hard()?Icon::Shield:locked()?Icon::Lock:Icon::Check,box(16,height-32,20,32),warn?colors.amber:colors.positive,iconSmallFont);
    label(dc,status,box(42,height-32,width-170,32),smallFont,warn?colors.amber:colors.muted);}watermark(dc,client);
}

void App::applySnapshot(Json data,long long roundtrip){
    latency=roundtrip;lastRefresh=Clock::now();
    if(!flag(data,"ok")){bool wasConnected=connected;connected=false;connectionError=str(data,"error",L"Service unavailable");if(wasConnected||firstSnapshot){firstSnapshot=false;build();}InvalidateRect(hwnd,nullptr,FALSE);return;}
    bool wasConnected=connected;connected=true;auto previous=snapshot;snapshot=std::move(data);hardReceived=Clock::now();
    auto appEvents=appBlockEvents(snapshot);std::int64_t cursor=0;for(auto&e:appEvents)cursor=std::max(cursor,integer64(e,"id"));
    if(!sameAppEventStream(previous,snapshot)||cursor<newestEvent)eventsInitialized=false;
    Json newAppEvent=Json::object();for(auto&e:appEvents){auto id=integer64(e,"id");if(eventsInitialized&&id>newestEvent&&str(e,"event_type")==L"app"&&integer64(e,"blocked_at")>=std::time(nullptr)-10&&(newAppEvent.empty()||id>integer64(newAppEvent,"id")))newAppEvent=e;}
    newestEvent=cursor;eventsInitialized=true;
    if(!newAppEvent.empty()&&ownsNotifications())showBlockOverlay(*this,newAppEvent);
    if(profileId==0&&!profiles().empty())profileId=number(profiles()[0],"id");
    bool modeChanged=flag(previous,"hard_mode")!=hard()||flag(previous,"locked")!=locked();
    if(modeChanged&&(hard()||locked())){
        // A schedule can lock the workspace while a modal or tray menu is open.
        // Dismiss only the override dialog; unrelated forms retain their inputs.
        if(trayMenuOpen)EndMenu();
        if(overrideForm&&IsWindow(overrideForm->hwnd))SendMessageW(overrideForm->hwnd,WM_CLOSE,0,0);
        for(int id:{Override,Pause,TestReset,TestStopSchedules,TestServiceRestart,TestServiceStop,TestClear})
            if(HWND action=GetDlgItem(hwnd,id))ShowWindow(action,SW_HIDE);
        if(hard())if(HWND action=GetDlgItem(hwnd,TestUninstall))ShowWindow(action,SW_HIDE);
        if(flag(currentProfile(),"is_active"))if(HWND action=GetDlgItem(hwnd,Activate))ShowWindow(action,SW_HIDE);
    }
    notifyChanges(previous);
    // Countdown, rule and health changes repaint/update rows. Only fields that
    // determine actual child controls rebuild the page.
    bool profileChanged=profileControlState(previous)!=profileControlState(snapshot);bool settingsChanged=previous.value("settings",Json::object())!=snapshot.value("settings",Json::object());
    if(!modal&&(firstSnapshot||!wasConnected||modeChanged||profileChanged||settingsChanged)){firstSnapshot=false;build();}else if(!modal)updateLists();
    refreshTheme();if(settingsChanged||!wasConnected)applyPreferences();else updateTray();if(page==Page::Statistics)requestStatistics();
    if(flag(snapshot,"first_run")&&!setupOffered&&!modal){setupOffered=true;PostMessageW(hwnd,WM_COMMAND,6000,0);}
    InvalidateRect(hwnd,nullptr,FALSE);
}

int integer(const Json&j,const char*key,int lo,int hi){auto value=j.at(key).get<std::string>();size_t pos=0;int n=std::stoi(value,&pos);if(pos!=value.size()||n<lo||n>hi)throw std::runtime_error(std::string(key)+" must be between "+std::to_string(lo)+" and "+std::to_string(hi)+".");return n;}
std::wstring trim(const std::wstring&s){auto begin=s.find_first_not_of(L" \t\r\n"),end=s.find_last_not_of(L" \t\r\n");return begin==std::wstring::npos?L"":s.substr(begin,end-begin+1);}

void App::setup(){
    Form f;f.title=L"Welcome to FocusGuard";f.submit=L"Create workspace";
    f.description=L"Build a calmer workspace with website rules, app rules and recurring focus sessions. Your password protects settings. Forgotten passwords cannot be recovered; a timed hard-mode session ends only when its timer expires.";
    f.fields={{"password",L"Choose a password",fg::TestBuild?L"test":L"",Field::Password},{"confirm",L"Confirm password",fg::TestBuild?L"test":L"",Field::Password},{"hint",L"Password hint (optional, stored as plain text)",L""},{"understood",L"I understand password recovery is not available.",L"false",Field::Check}};
    f.accept=[this](const Json&j){if(!flag(j,"understood")){message(hwnd,L"Please acknowledge the password and hard-mode information before continuing.",true);return false;}auto pass=j.at("password").get<std::string>();if(pass!=j.at("confirm").get<std::string>()){message(hwnd,L"The passwords do not match.",true);return false;}if(!fg::TestBuild&&pass.size()<8){message(hwnd,L"Choose a password with at least 8 characters.",true);return false;}
        send("setup",{{"password",pass},{"confirm",j.at("confirm")},{"hint",j.at("hint")}},[this](Json){message(hwnd,L"Your workspace is ready.\n\nStart with the Default profile, add website or app rules and activate it when you are ready. Use Schedules to make focus repeat automatically.\n\nWebsite enforcement capabilities are listed in the service health information. This build does not claim transparent HTTPS interception.");});return true;};
    modal=true;showForm(hwnd,f);modal=false;build();
}
void App::saveProfile(bool edit){
    auto p=edit?currentProfile():Json::object();Form f;f.title=edit?L"Edit profile":L"A new space to focus";f.submit=edit?L"Save changes":L"Create profile";f.description=L"A profile groups website and application rules. Give it a name that describes when you will use it.";
    f.fields={{"name",L"Profile name",str(p,"name")},{"description",L"Description (optional)",str(p,"description")},{"color",L"Profile color (#RRGGBB)",str(p,"color",L"#0284C7")},{"priority",L"Priority",str(p,"priority",L"0")}};
    int id=edit?profileId:0;f.accept=[this,id](Json j){j["id"]=id;j["priority"]=integer(j,"priority",-10000,10000);if(trim(str(j,"name")).empty())throw std::runtime_error("Please enter a profile name.");send("profile.save",j,[this](Json r){if(r.contains("id"))profileId=number(r,"id");navigate(Page::Profiles);});return true;};modal=true;showForm(hwnd,f);modal=false;build();
}
void App::ruleDialog(const std::string&which,int id){
    bool website=profileTab==1;Json rule=Json::object();for(auto&r:currentProfile().value(website?"website_rules":"app_rules",Json::array()))if(number(r,"id")==id)rule=r;
    Form f;f.title=(id?L"Edit ":L"Add ")+std::wstring(website?L"website rule":L"application rule");f.submit=id?L"Save rule":L"Add rule";
    f.description=website?L"Domain matches the whole site including www and every page. Exact matches one hostname. An enabled allowlist blocks every nonmatching website while this profile is active. Other active profiles can still block a match.":L"Choose an executable, full path, Store package family name or window title. For a Store app choose store_pfn and pick its package name (it ends in _ and 13 letters) from the list while the app is running. Apps built on web views may also need msedgewebview2.exe allowed. An enabled allowlist blocks every nonmatching app while this profile is active. FocusGuard and essential Windows processes remain available.";
    f.fields={{"match",L"Match type",str(rule,"match",website?L"domain":L"exe_name"),Field::Combo,website?std::vector<std::wstring>{L"domain",L"exact",L"wildcard",L"regex",L"ip",L"cidr"}:std::vector<std::wstring>{L"exe_name",L"exe_path",L"store_pfn",L"window_title"}},
        {"value",website?L"Hostname or pattern":L"Executable, path, package family name, or title",str(rule,"value"),website?Field::Text:Field::Suggest},
        {"note",L"Note (optional)",str(rule,"note")},{"enabled",L"Rule enabled",flag(rule,"enabled",true)?L"true":L"false",Field::Check}};
    if(!website){std::vector<std::wstring> names,packages;HANDLE h=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);if(h!=INVALID_HANDLE_VALUE){PROCESSENTRY32W pe{sizeof(pe)};if(Process32FirstW(h,&pe))do{names.emplace_back(pe.szExeFile);
        // Store apps match by package family name; offer those of running apps.
        if(HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pe.th32ProcessID)){UINT32 length=0;if(GetPackageFamilyName(process,&length,nullptr)==ERROR_INSUFFICIENT_BUFFER&&length>1){std::wstring family(length,L'\0');if(GetPackageFamilyName(process,&length,family.data())==ERROR_SUCCESS){family.resize(wcsnlen(family.c_str(),family.size()));packages.push_back(std::move(family));}}CloseHandle(process);}
        }while(Process32NextW(h,&pe));CloseHandle(h);}for(auto* items:{&names,&packages}){std::sort(items->begin(),items->end());items->erase(std::unique(items->begin(),items->end()),items->end());}names.insert(names.end(),packages.begin(),packages.end());f.fields[1].choices=std::move(names);
        f.extraLabel=L"Browse executable…";f.extra=[&f](const Json&,HWND h){auto path=fileDialog(h,false,L"Windows applications (*.exe)\0*.exe\0All files\0*.*\0",L"exe");if(!path.empty()){setText(f.fields[1].control,path);SendMessageW(f.fields[0].control,CB_SETCURSEL,1,0);}};
    }else{f.fields.push_back({"test_host",L"Test hostname (optional)",L""});f.extraLabel=L"Test match";f.extra=[this](const Json&j,HWND h){if(trim(str(j,"test_host")).empty()){message(h,L"Enter a test hostname first.",true);return;}rpc->call("rule.test",{{"match",j.at("match")},{"value",j.at("value")},{"host",j.at("test_host")}},[this,h](Json r){HWND owner=IsWindow(h)?h:hwnd;if(!flag(r,"ok"))message(owner,str(r,"error"),true);else message(owner,flag(r,"matched",flag(r,"matches",flag(r,"blocked")))?L"This rule matches the hostname.":L"This rule does not match the hostname.");});};}
    int pid=profileId;f.accept=[this,id,pid,which,website](Json j){if(trim(str(j,"value")).empty())throw std::runtime_error("Please enter a rule value.");j.erase("test_host");j["id"]=id;j["profile_id"]=pid;j["target"]=website?"website":"app";j["list"]=which;send("rule.save",j);return true;};modal=true;showForm(hwnd,f);modal=false;build();
}
void App::bulkRules(bool fromFile){
    std::wstring content;if(fromFile){auto path=fileDialog(hwnd,false,L"Text files (*.txt)\0*.txt\0All files\0*.*\0",L"txt");if(path.empty())return;std::ifstream in{std::filesystem::path(path),std::ios::binary};if(!in){message(hwnd,L"Could not open this file.",true);return;}std::string bytes((std::istreambuf_iterator<char>(in)),{});if(bytes.size()>1024*1024){message(hwnd,L"Please import a text file smaller than 1 MB.",true);return;}if(bytes.rfind("\xEF\xBB\xBF",0)==0)bytes.erase(0,3);content=wide(bytes);}
    Form f;f.title=L"Add rules in bulk";f.submit=L"Add rules";f.description=L"Enter one rule per line. Empty lines and lines starting with # are ignored. Choosing allowlist blocks every nonmatching website or app while this profile is active. Website and app lists work separately.";
    f.fields={{"list",L"Add to",L"blocklist",Field::Combo,profileReadonly()?std::vector<std::wstring>{L"blocklist"}:std::vector<std::wstring>{L"blocklist",L"allowlist"}},{"values",L"Rules (one per line)",content,Field::Multiline}};
    bool web=profileTab==1;int pid=profileId;f.accept=[this,web,pid](const Json&j){std::wistringstream stream(str(j,"values"));std::wstring lineText;std::vector<Json> rulesToAdd;
        while(std::getline(stream,lineText)){lineText=trim(lineText);if(lineText.empty()||lineText[0]==L'#')continue;std::string match=web?"domain":"exe_name";if(web){if(lineText[0]==L'/'&&lineText.back()==L'/')match="regex";else if(lineText.find(L'*')!=std::wstring::npos)match="wildcard";else if(lineText.find(L'/')!=std::wstring::npos&&lineText.find(L"://")==std::wstring::npos)match="cidr";}else if(lineText.find(L'\\')!=std::wstring::npos)match="exe_path";else if(!lower(lineText).ends_with(L".exe")&&lineText.find(L'_')!=std::wstring::npos)match="store_pfn";
            rulesToAdd.push_back({{"id",0},{"profile_id",pid},{"target",web?"website":"app"},{"list",j.at("list")},{"match",match},{"value",utf8(lineText)},{"enabled",true},{"note",""}});}
        if(rulesToAdd.empty()||rulesToAdd.size()>1000)throw std::runtime_error("Enter between 1 and 1,000 rules.");
        auto todo=std::make_shared<std::vector<Json>>(std::move(rulesToAdd));auto next=std::make_shared<std::function<void(size_t)>>();
        *next=[this,todo,next](size_t index){if(index==todo->size()){message(hwnd,std::to_wstring(index)+L" rules added.");rpc->call("snapshot",Json::object(),[this](Json r){applySnapshot(std::move(r),latency);});*next={};return;}rpc->call("rule.save",(*todo)[index],[this,todo,next,index](Json r){if(!flag(r,"ok")){message(hwnd,L"Added "+std::to_wstring(index)+L" rules before an error:\n\n"+str(r,"error"),true);rpc->call("snapshot",Json::object(),[this](Json s){applySnapshot(std::move(s),latency);});*next={};return;}(*next)(index+1);});};(*next)(0);return true;};modal=true;showForm(hwnd,f);modal=false;build();
}
void App::categoryRules(){
    auto cats=snapshot.value("categories",Json::object());std::vector<std::wstring> choices;if(cats.is_object()){for(auto it=cats.begin();it!=cats.end();++it)choices.push_back(wide(it.key()));}else if(cats.is_array()){for(auto&c:cats)choices.push_back(c.is_string()?wide(c.get<std::string>()):str(c,"name"));}
    if(choices.empty()){message(hwnd,L"The service did not provide any built-in categories.",true);return;}
    Form f;f.title=L"Block a category";f.submit=L"Add category";f.description=L"Category rules use the built-in domain lists bundled with FocusGuard. No network download is needed.";f.fields={{"category",L"Category",choices.front(),Field::Combo,choices}};int pid=profileId;
    f.accept=[this,pid](const Json&j){send("rule.save",{{"id",0},{"profile_id",pid},{"target","website"},{"list","blocklist"},{"match","category"},{"value",j.at("category")},{"enabled",true},{"note","Built-in category"}});return true;};modal=true;showForm(hwnd,f);modal=false;build();
}
void App::scheduleDialog(int id){
    if(id?readonly():!canAddSchedule())return;
    Json s=Json::object();for(auto&item:schedules())if(number(item,"id")==id)s=item;
    if(flag(s,"active")){message(hwnd,L"Active schedules are read-only until their time window ends.");return;}
    auto ps=profiles();if(ps.empty()){message(hwnd,L"Create a profile before adding a schedule.");return;}
    std::vector<std::wstring> names;std::vector<int> ids;for(auto&p:ps){names.push_back(str(p,"name"));ids.push_back(number(p,"id"));}
    int pid=number(s,"profile_id",profileId?profileId:ids.front());Json selectedProfiles=s.value("profile_ids",Json::array({pid})),selectedDays=Json::array();int mask=number(s,"days",62);for(int i=0;i<7;++i)if(mask&(1<<i))selectedDays.push_back(i);
    Json windows=s.value("windows",Json::array({{{"start","09:00"},{"end","17:00"}}}));
    Form f;f.title=id?L"Edit schedule":L"Give focus a place in your week";f.submit=id?L"Save schedule":L"Create schedule";f.description=L"Select one or more profiles and the days they should run. Add separate time windows for morning or evening sessions. Times use this computer's local timezone; overnight windows continue into the next day.";
    f.fields={{"name",L"Schedule name",str(s,"name",L"Focus session")},{"profile_ids",L"Profiles (check all that should run)",wide(selectedProfiles.dump()),Field::Checklist,names},{"recurrence",L"Recurrence",str(s,"recurrence",L"weekly"),Field::Combo,{L"daily",L"weekly",L"one_time",L"custom"}},{"day_indices",L"Days of the week",wide(selectedDays.dump()),Field::Checklist,{L"Sunday",L"Monday",L"Tuesday",L"Wednesday",L"Thursday",L"Friday",L"Saturday"}},{"start_date",L"Start date (YYYY-MM-DD, optional)",str(s,"start_date")},{"end_date",L"End date (YYYY-MM-DD, optional)",str(s,"end_date")},{"enabled",L"Schedule enabled",flag(s,"enabled",true)?L"true":L"false",Field::Check},
        {"windows",L"Time windows - add, edit or remove rows",wide(windows.dump()),Field::TimeWindows},{"hard_mode",L"Automatically enable hard mode",flag(s,"hard_mode")?L"true":L"false",Field::Check},{"pre_minutes",L"Hard mode starts early (minutes)",str(s,"pre_minutes",L"0")},{"post_minutes",L"Hard mode ends later (minutes)",str(s,"post_minutes",L"0")},{"breaks",L"Enable recurring breaks",flag(s,"breaks")?L"true":L"false",Field::Check},{"work_minutes",L"Work interval (minutes)",str(s,"work_minutes",L"25")},{"break_minutes",L"Break duration (minutes)",str(s,"break_minutes",L"5")},{"grace_seconds",L"Grace period before blocking (seconds)",str(s,"grace_seconds",L"0")}};
    for(size_t i=0;i<f.fields.size();++i)f.fields[i].column=i<7?0:1;f.fields[1].choiceIds=ids;
    f.accept=[this,id](Json j){if(id?readonly():!canAddSchedule())return false;j["id"]=id;if(j.at("profile_ids").empty())throw std::runtime_error("Select at least one profile.");j["profile_id"]=j["profile_ids"][0];int dayMask=0;for(auto&day:j.at("day_indices"))dayMask|=1<<day.get<int>();j["days"]=dayMask;j.erase("day_indices");if(j.at("windows").empty())throw std::runtime_error("Add at least one time window.");
        for(auto key:{"pre_minutes","post_minutes"})j[key]=integer(j,key,0,1440);j["work_minutes"]=integer(j,"work_minutes",1,1440);j["break_minutes"]=integer(j,"break_minutes",1,1440);j["grace_seconds"]=integer(j,"grace_seconds",0,3600);
        if(flag(j,"hard_mode")&&!confirm(hwnd,L"This schedule will enable hard mode. Settings and schedule changes will be restricted until the protected window ends. Save this schedule?"))return false;
        send("schedule.save",j);return true;};modal=true;showForm(hwnd,f);modal=false;build();
}
void App::passwordAction(const std::string&cmd,Json args,std::wstring title){
    Form f;f.title=std::move(title);f.submit=L"Continue";f.description=L"Enter your FocusGuard password to authorize this change. The service checks active schedules and hard-mode restrictions before applying it.";f.fields={{"password",L"Password",L"",Field::Password}};
    f.accept=[this,cmd,args](const Json&j)mutable{args["password"]=j.at("password");send(cmd,args);return true;};modal=true;showForm(hwnd,f);modal=false;build();
}
void App::overrideDialog(int seconds){
    if(hard()||locked())return;
    if(overrideForm){if(IsWindow(overrideForm->hwnd))SetForegroundWindow(overrideForm->hwnd);return;}
    if(profileId==0&&!profiles().empty())profileId=number(profiles()[0],"id");if(profileId==0){message(hwnd,L"Create a profile first.");return;}
    auto defaultDuration=[this](const std::wstring&type){return type==L"app"?setting("app.override_duration",L"900"):setting("web.override_duration",L"900");};
    Form f;f.title=L"Request a temporary override";f.submit=L"Request override";f.description=L"Overrides require your password and are unavailable during hard mode or active schedules. Other active profiles can still block the target.";f.fields={{"target_type",L"Override type",L"profile",Field::Combo,{L"profile",L"website",L"app"}},{"target",L"Hostname or app name (blank for whole profile)",L""},{"seconds",L"Duration (seconds, up to 86400)",seconds<0?defaultDuration(L"website"):std::to_wstring(seconds)},{"password",L"Password",L"",Field::Password}};int pid=profileId;
    f.change=[&f,defaultDuration,seconds](int field,const Json&j){if(field==0&&seconds<0)setText(f.fields[2].control,defaultDuration(str(j,"target_type")));};
    f.accept=[this,pid](Json j){if(!connected||hard()||locked())return true;j["profile_id"]=pid;j["seconds"]=integer(j,"seconds",1,86400);send("override",j);return true;};overrideForm=&f;modal=true;showForm(hwnd,f);overrideForm=nullptr;modal=false;build();
}

void App::settingsDialog(){
    int idx=selected(list);if(idx<1||idx>static_cast<int>(settingKeys.size())||readonly())return;std::string key=settingKeys[idx-1];
    if((hard()||locked())&&pauseOrOverrideSetting(key))return;
    const auto support=settingSupport(key);
    if(support==SettingSupport::Unavailable){message(hwnd,L"This setting is unavailable in this build. Its saved default does not enable the feature.");return;}
    if(support==SettingSupport::Managed){message(hwnd,key=="general.password_hint"?L"Use Change password to update your password hint.":L"This value is managed by FocusGuard and is read-only.");return;}
    auto value=setting(key.c_str());Form f;f.title=L"Edit setting";f.description=wide(key)+L"\nThe local service validates this supported setting. Display preferences update when the workspace refreshes.";Field field{"value",L"Value",value};
    if(value==L"true"||value==L"false"){field.kind=Field::Combo;field.choices={L"true",L"false"};}
    if(key=="ui.theme"||key=="web.block_page_theme"){field.kind=Field::Combo;field.choices={L"system",L"light",L"dark"};}
    if(key=="advanced.log_level"){field.kind=Field::Combo;field.choices={L"debug",L"info",L"warning",L"error"};}
    if(key=="app.detection_method"){field.kind=Field::Combo;field.choices={L"wmi_primary",L"polling_primary",L"both"};}
    if(key=="ui.tray_icon_style"){field.kind=Field::Combo;field.choices={L"color",L"monochrome",L"white",L"black"};}
    if(key=="notif.sound_type"){field.kind=Field::Combo;field.choices={L"default",L"subtle",L"none"};}
    f.fields={field};f.accept=[this,key](const Json&j){if(readonly()||settingSupport(key)!=SettingSupport::Editable||((hard()||locked())&&pauseOrOverrideSetting(key)))return false;send("settings.save",{{"values",{{key,j.at("value")}}}});return true;};modal=true;showForm(hwnd,f);modal=false;build();
}
void App::passwordChange(){
    Form f;f.title=L"Change your password";f.submit=L"Change password";f.description=L"Remember this password. FocusGuard does not offer password recovery. A hint is stored as plain text, so do not put your password in it.";f.fields={{"current",L"Current password",L"",Field::Password},{"password",L"New password",L"",Field::Password},{"confirm",L"Confirm new password",L"",Field::Password},{"hint",L"New password hint (optional)",L""}};
    f.accept=[this](const Json&j){if(j.at("password")!=j.at("confirm"))throw std::runtime_error("The new passwords do not match.");send("password.change",j);return true;};modal=true;showForm(hwnd,f);modal=false;build();
}
void writeFile(const std::wstring&path,const std::string&data){std::ofstream out{std::filesystem::path(path),std::ios::binary|std::ios::trunc};if(!out)throw std::runtime_error("Unable to create this file.");out.write(data.data(),static_cast<std::streamsize>(data.size()));out.flush();if(!out)throw std::runtime_error("The file could not be written completely.");}
std::string readFile(const std::wstring&path){std::error_code ec;auto size=std::filesystem::file_size(path,ec);if(ec||size>16*1024*1024)throw std::runtime_error("The file cannot be read or exceeds the 16 MB import limit.");std::ifstream in{std::filesystem::path(path),std::ios::binary};if(!in)throw std::runtime_error("Could not open this file.");return std::string((std::istreambuf_iterator<char>(in)),{});}
void App::exportProfile(){
    auto path=fileDialog(hwnd,true,L"FocusGuard profile (*.fgp)\0*.fgp\0",L"fgp",L"FocusGuard-profile.fgp");if(path.empty())return;send("export.profile",{{"id",profileId}},[this,path](Json r){try{writeFile(path,r.at("data").dump(2));message(hwnd,L"Profile exported successfully.");}catch(const std::exception&e){message(hwnd,wide(e.what()),true);}});
}
void App::importProfile(){
    auto path=fileDialog(hwnd,false,L"FocusGuard profile (*.fgp)\0*.fgp\0JSON files\0*.json\0",L"fgp");if(path.empty())return;try{auto data=Json::parse(readFile(path));send("import.profile",{{"data",data}},[this](Json){navigate(Page::Profiles);});}catch(const std::exception&e){message(hwnd,wide(e.what()),true);}
}
std::string hexEncode(const std::string&bytes){const char*hex="0123456789abcdef";std::string out;out.reserve(bytes.size()*2);for(unsigned char c:bytes){out+=hex[c>>4];out+=hex[c&15];}return out;}
std::string hexDecode(const std::string&hex){if(hex.size()%2)throw std::runtime_error("The service returned an invalid backup.");auto digit=[](char c){if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;throw std::runtime_error("Invalid backup encoding.");};std::string out;out.reserve(hex.size()/2);for(size_t i=0;i<hex.size();i+=2)out+=static_cast<char>((digit(hex[i])<<4)|digit(hex[i+1]));return out;}
void App::backup(bool restore){
    if(restore&&(hard()||locked()))return;
    auto path=fileDialog(hwnd,!restore,restore?L"FocusGuard backups (*.fgbak;*.fgauto)\0*.fgbak;*.fgauto\0":L"FocusGuard backup (*.fgbak)\0*.fgbak\0",L"fgbak",restore?L"":L"FocusGuard-backup.fgbak");if(path.empty())return;
    const bool automatic=restore&&_wcsicmp(std::filesystem::path(path).extension().c_str(),L".fgauto")==0;
    if(restore&&!confirm(hwnd,L"Restore profiles, schedules and settings from this backup? Current workspace data will be replaced. Export a backup first if you want to keep it."))return;
    Form f;f.title=restore?L"Restore your workspace":L"Back up your workspace";f.submit=restore?L"Restore backup":L"Save backup";f.description=automatic?L"Enter your current FocusGuard password. Automatic backups can be restored on the Windows installation that created them.":restore?L"Enter the password used to protect this backup.":L"The service creates a portable encrypted backup. Enter your current FocusGuard password; you will need this password to restore the backup.";f.fields={{"password",automatic?L"Current FocusGuard password":L"Backup password",L"",Field::Password}};
    f.accept=[this,path,restore,automatic](Json j){if(restore){if(readonly())return false;j["data"]=hexEncode(readFile(path));send(automatic?"backup.restore_auto":"import.backup",j,[this](Json){message(hwnd,L"Backup restored.");navigate(Page::Profiles);});}else send("export.backup",j,[this,path](Json r){try{writeFile(path,hexDecode(r.at("data").get<std::string>()));message(hwnd,L"Backup saved.");}catch(const std::exception&e){message(hwnd,wide(e.what()),true);}});return true;};modal=true;showForm(hwnd,f);modal=false;build();
}
void App::exportRows(bool statistics){
    auto path=fileDialog(hwnd,true,L"CSV files (*.csv)\0*.csv\0",L"csv",statistics?L"FocusGuard-statistics.csv":L"FocusGuard-activity.csv");if(path.empty())return;
    auto csv=[](std::wstring s){if(!s.empty()&&(s[0]==L'='||s[0]==L'+'||s[0]==L'-'||s[0]==L'@'||s[0]==L'\t'||s[0]==L'\r'))s.insert(s.begin(),L'\'');std::wstring out=L"\"";for(auto c:s){if(c==L'\"')out+=L'\"';out+=c;}return utf8(out+L"\"");};
    std::string output="\xEF\xBB\xBF";int cols=statistics?4:4;std::vector<std::wstring> headers=statistics?std::vector<std::wstring>{L"Target",L"Type",L"Profile",L"Attempts"}:std::vector<std::wstring>{L"Timestamp",L"Event",L"Details",L"Severity"};for(int c=0;c<cols;++c){if(c)output+=',';output+=csv(headers[c]);}output+="\r\n";
    for(int r=0;r<ListView_GetItemCount(list);++r){for(int c=0;c<cols;++c){wchar_t buf[16384]{};ListView_GetItemText(list,r,c,buf,16384);if(c)output+=',';output+=csv(buf);}output+="\r\n";}
    try{writeFile(path,output);message(hwnd,L"The current filtered view was exported.");}catch(const std::exception&e){message(hwnd,wide(e.what()),true);}
}
void App::testUninstall(){
    if(!canUninstall())return;
    if(!confirm(hwnd,L"Uninstall FocusGuard? Windows Installer will request administrator permission. Export a backup first if you want to keep this workspace."))return;
    auto launch=[this](Json r){auto code=str(r,"product_code");if(!std::regex_match(code,std::wregex(L"\\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}"))){message(hwnd,L"The service did not return a valid installed product code. Open Windows Settings > Apps to find the installed FocusGuard product.",true);return;}std::wstring args=L"/x "+code;auto result=ShellExecuteW(hwnd,L"runas",L"msiexec.exe",args.c_str(),nullptr,SW_SHOWNORMAL);if(reinterpret_cast<INT_PTR>(result)<=32){message(hwnd,L"Windows Installer could not be started.",true);return;}PostMessageW(hwnd,WM_COMMAND,TrayExit,0);};
    send("uninstall.prepare",Json::object(),launch);
}

void App::command(int id){
    if(rebuilding||updatingLists)return;
    if((hard()||locked())&&(id==Override||id==Pause||id==TrayPause15||id==TrayPause60||id==TestReset||id==TestStopSchedules||id==TestServiceStop||id==TestClear))return;
    if(id==Search||id==SecondarySearch){searchValue=search?textOf(search):L"";otherSearchValue=otherSearch?textOf(otherSearch):L"";updateLists();return;}
    if(id==Filter){if(!filter)return;const auto selection=SendMessageW(filter,CB_GETCURSEL,0,0);if(selection==CB_ERR)return;if(page==Page::Settings){if(selection<0||selection>8)return;settingsTab=static_cast<int>(selection);build();}else updateLists();return;}
    if(id==ProfileFilter||id==DateFilter){if(!dateFilter||!profileFilter)return;const auto period=SendMessageW(dateFilter,CB_GETCURSEL,0,0),selection=SendMessageW(profileFilter,CB_GETCURSEL,0,0);if(period==CB_ERR||selection==CB_ERR)return;statsPeriod=std::clamp(static_cast<int>(period),0,3);int index=static_cast<int>(selection);statsProfileId=index>0&&index<=static_cast<int>(profiles().size())?number(profiles()[index-1],"id"):0;statistics=Json::object();statsError.clear();requestStatistics(true);updateLists();InvalidateRect(hwnd,nullptr,FALSE);return;}
    if(id>=MenuBase&&id<MenuBase+5){openMenu(id-MenuBase);return;}
    if(id>=NavBase&&id<NavBase+6){const Page pages[]={Page::Profiles,Page::Schedules,Page::Statistics,Page::Logs,Page::Settings,Page::Test};navigate(pages[id-NavBase]);return;}
    if(id>=ProfileBase&&id<SettingsBase){int index=id-ProfileBase;auto ps=profiles();if(index<static_cast<int>(ps.size())){profileId=number(ps[index],"id");profileTab=0;navigate(Page::Profile);}return;}
    if(id>=OverviewTab&&id<=ScheduleTab){if(page==Page::Profiles){int selection=selected(list);if(selection)profileId=selection;if(profileId==0)return;profileTab=0;navigate(Page::Profile);}else{profileTab=id-OverviewTab;searchValue.clear();otherSearchValue.clear();build();}return;}
    switch(id){
    case 6000:if(connected)setup();break;
    case NewProfile:if(connected&&!locked())saveProfile();break;
    case EditProfile:if(!profileReadonly())saveProfile(true);break;
    case DuplicateProfile:send("profile.duplicate",{{"id",profileId}},[this](Json){navigate(Page::Profiles);});break;
    case DeleteProfile:if(!profileReadonly()&&confirm(hwnd,L"Delete this profile and all its rules and schedules?"))send("profile.delete",{{"id",profileId}},[this](Json){profileId=0;navigate(Page::Profiles);});break;
    case Activate:{auto p=currentProfile();if(!profileReadonly())send("profile.activate",{{"id",profileId},{"active",!flag(p,"is_active")}});break;}
    case Pause:case Override:overrideDialog();break;
    case HardMode:{
        if(hard()){if(flag(snapshot,"scheduled_hard_mode")||!hardIndefinite()){message(hwnd,L"Hard mode remains active for "+hardCountdown()+L".\n\n"+hardRelaxation()+L". The protected session cannot end early.");break;}passwordAction("hard.set",{{"enabled",false}},L"Disable manual hard mode");break;}
        if(locked())break;
        Form f;f.title=L"Protect a focus session";f.submit=L"Enable hard mode";f.description=L"Choose days, hours and minutes, up to 365 days. A timed lock cannot end early. Set all three to 0 for an indefinite manual lock that requires your password to end when no protected schedule is active.";f.fields={{"days",L"Days (0-365)",L"0"},{"hours",L"Hours (0-23)",L"1"},{"minutes",L"Minutes (0-59)",L"0"},{"password",L"Password",L"",Field::Password},{"understood",L"I understand these lock-duration rules.",L"false",Field::Check}};
        f.accept=[this](const Json&j){if(hard()||locked())return true;if(!flag(j,"understood"))throw std::runtime_error("Please acknowledge the hard-mode restriction.");std::int64_t seconds=integer(j,"days",0,365)*86400LL+integer(j,"hours",0,23)*3600LL+integer(j,"minutes",0,59)*60LL;if(seconds>365LL*86400)throw std::runtime_error("The total duration cannot exceed 365 days.");if(!seconds&&!confirm(hwnd,L"Create an indefinite manual hard lock? It has no automatic end time. You will need your password to end it when no protected schedule is active."))return false;send("hard.set",{{"enabled",true},{"seconds",seconds},{"password",j.at("password")}});return true;};modal=true;showForm(hwnd,f);modal=false;build();break;}
    case LockMode:if(locked()){if(!hard())passwordAction("lock.set",{{"enabled",false}},L"Unlock settings");else message(hwnd,L"Settings stay locked while hard mode is active.");}else if(connected&&confirm(hwnd,L"Lock settings? You will need your FocusGuard password to unlock them."))send("lock.set",{{"enabled",true}});break;
    case SettingsNav:navigate(Page::Settings);break;
    case BlockAdd:if(!locked())ruleDialog("blocklist");break;
    case AllowAdd:if(!profileReadonly())ruleDialog("allowlist");break;
    case BlockEdit:case AllowEdit:{int selectedId=selected(id==BlockEdit?list:otherList);if(selectedId&&!profileReadonly())ruleDialog(id==BlockEdit?"blocklist":"allowlist",selectedId);break;}
    case BlockDelete:case AllowDelete:{int selectedId=selected(id==BlockDelete?list:otherList);if(selectedId&&!profileReadonly()&&confirm(hwnd,L"Delete the selected rule?"))send("rule.delete",{{"id",selectedId},{"target",profileTab==1?"website":"app"}});break;}
    case BlockToggle:case AllowToggle:{int selectedId=selected(id==BlockToggle?list:otherList);if(selectedId&&!profileReadonly()){for(auto r:currentProfile().value(profileTab==1?"website_rules":"app_rules",Json::array()))if(number(r,"id")==selectedId){r["enabled"]=!flag(r,"enabled",true);r["target"]=profileTab==1?"website":"app";send("rule.save",r);break;}}break;}
    case BulkRules:if(!locked())bulkRules();break;case ImportRules:if(!locked())bulkRules(true);break;case CategoryRules:if(!locked())categoryRules();break;
    case TestRule:{Form f;f.title=L"Test a website rule";f.submit=L"Test rule";f.description=L"This checks the service's rule matcher. A match does not prove network interception; the test dashboard reports enforcement capabilities.";f.fields={{"match",L"Match type",L"domain",Field::Combo,{L"domain",L"exact",L"wildcard",L"regex",L"ip",L"cidr",L"category"}},{"value",L"Rule value",L""},{"host",L"Hostname or URL to test",L""}};f.accept=[this](const Json&j){send("rule.test",j,[this](Json r){message(hwnd,flag(r,"matches")?L"The rule matches this hostname.":L"The rule does not match this hostname.");});return true;};modal=true;showForm(hwnd,f);modal=false;build();break;}
    case NewSchedule:if(canAddSchedule())scheduleDialog();break;
    case ScheduleEdit:{int selectedId=selected(list);if(selectedId&&!readonly())scheduleDialog(selectedId);break;}
    case ScheduleDelete:{int selectedId=selected(list);if(selectedId&&!readonly()&&confirm(hwnd,L"Delete the selected schedule?"))send("schedule.delete",{{"id",selectedId}});break;}
    case ScheduleToggle:{int selectedId=selected(list);if(selectedId&&!readonly())for(auto s:schedules())if(number(s,"id")==selectedId){if(flag(s,"active")){message(hwnd,L"Active schedules are read-only until the current window ends.");break;}s["enabled"]=!flag(s,"enabled");send("schedule.save",s);break;}break;}
    case ExportProfile:exportProfile();break;case ImportProfile:if(!readonly())importProfile();break;
    case StatsExport:exportRows(true);break;case LogsExport:exportRows(false);break;
    case SettingsEdit:settingsDialog();break;
    case ThemeSystem:case ThemeLight:case ThemeDark:if(!readonly())send("settings.save",{{"values",{{"ui.theme",id==ThemeSystem?"system":id==ThemeLight?"light":"dark"}}}});break;
    case ChangePassword:if(!readonly())passwordChange();break;
    case BackupExport:backup(false);break;case BackupImport:backup(true);break;
    case About:settingsTab=8;navigate(Page::Settings);break;
    case CheckUpdates:checkForUpdates(true);break;
    case TestRefresh:rpc->call("snapshot",Json::object(),[this](Json r){applySnapshot(std::move(r),latency);});break;
    case TestHTTP:case TestHTTPS:{auto health=snapshot.value("health",Json::object());if(id==TestHTTPS&&!flag(health,"proxy_https")){message(hwnd,L"HTTPS interception and a TLS block-page server are unavailable in this build.\n\nThe HTTP button opens a local block-page preview. WFP enforcement status is shown separately in this dashboard.");break;}if(id==TestHTTP&&!flag(health,"proxy_http")){message(hwnd,L"The HTTP block-page server is not listening. Check the service health status.",true);break;}std::wstring url=(id==TestHTTP?L"http://127.0.0.1:":L"https://localhost:")+std::to_wstring(id==TestHTTP?fg::HttpPort:fg::HttpsPort)+L"/";ShellExecuteW(hwnd,L"open",url.c_str(),nullptr,nullptr,SW_SHOWNORMAL);break;}
    case TestPing:{
        struct Sample{int count=0;long long sum=0,min=LLONG_MAX,max=0;};auto sample=std::make_shared<Sample>();auto step=std::make_shared<std::function<void()>>();
        *step=[this,sample,step]{auto start=Clock::now();rpc->call("ping",Json::object(),[this,sample,step,start](Json r){if(!flag(r,"ok")){message(hwnd,str(r,"error"),true);*step={};return;}auto us=std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count();sample->min=std::min(sample->min,static_cast<long long>(us));sample->max=std::max(sample->max,static_cast<long long>(us));sample->sum+=us;if(++sample->count<100)(*step)();else{message(hwnd,L"100 authenticated IPC roundtrips completed.\n\nMinimum: "+std::to_wstring(sample->min/1000.0)+L" ms\nAverage: "+std::to_wstring(sample->sum/100000.0)+L" ms\nMaximum: "+std::to_wstring(sample->max/1000.0)+L" ms");*step={};}});};(*step)();break;}
    case TestReset:send("test.reset_locks");break;
    case TestStopSchedules:if(confirm(hwnd,L"Disable all test schedules? Active manual profiles remain active."))send("test.stop_schedules");break;
    case TestClear:if(confirm(hwnd,L"Clear all test profiles, rules, schedules and recorded events? This cannot be undone."))send("test.clear");break;
    case TestNotification:balloon(L"FocusGuard notification test",L"Your selected notification and sound preferences are being used.");message(hwnd,notificationStatus);break;
    case TestServiceStop:if(confirm(hwnd,L"Stop the test services? Blocking will stop. Use Restart service or Windows Services to start them again."))send("service.stop");break;
    case TestServiceRestart:{
#ifdef FG_TEST_BUILD
        if(hard()||locked())break;
        auto exe=fg::executableDirectory()/L"FocusGuardSvc.exe";auto result=ShellExecuteW(hwnd,L"runas",exe.c_str(),L"--restart-services",exe.parent_path().c_str(),SW_HIDE);if(reinterpret_cast<INT_PTR>(result)<=32)message(hwnd,L"The restart command could not be started.",true);
#endif
        break;}
    case TestUninstall:testUninstall();break;
    case TrayOpen:ShowWindow(hwnd,SW_RESTORE);SetForegroundWindow(hwnd);break;
    case TrayPause15:overrideDialog(900);break;case TrayPause60:overrideDialog(3600);break;
    case TrayQuickSocial:if(!readonly()){profileTab=1;categoryRules();}break;
    case TrayFocus:if(profileId){navigate(Page::Profile);profileTab=0;command(Activate);}break;
    case TrayExit:if(hard()){message(hwnd,L"FocusGuard stays available while hard mode is active. You can close the window to keep it in the tray.");break;}intentionalExit=true;DestroyWindow(hwnd);break;
    }
}

int App::trackMenu(HMENU menu,int x,int y,UINT align){
    MENUINFO info{sizeof(info)};info.fMask=MIM_BACKGROUND|MIM_APPLYTOSUBMENUS;info.hbrBack=surfaceBrush;SetMenuInfo(menu,&info);
    return TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON|align,x,y,0,hwnd,nullptr);
}
void App::openMenu(int index){
    if(!menuBar||index<0||index>=5)return;HMENU popup=GetSubMenu(menuBar,index);if(!popup)return;
    HWND anchor=GetDlgItem(hwnd,MenuBase+index);RECT r{};if(anchor)GetWindowRect(anchor,&r);else{GetWindowRect(hwnd,&r);r.bottom=r.top;}
    if(anchor){SetPropW(anchor,L"Selected",reinterpret_cast<HANDLE>(1));InvalidateRect(anchor,nullptr,FALSE);UpdateWindow(anchor);}
    const int id=trackMenu(popup,r.left,r.bottom+px(2),TPM_LEFTALIGN|TPM_TOPALIGN);
    if(anchor&&IsWindow(anchor)){RemovePropW(anchor,L"Selected");InvalidateRect(anchor,nullptr,FALSE);}
    if(id)command(id);
}
void App::copyRow(HWND source)const{
    const int index=source?ListView_GetNextItem(source,-1,LVNI_SELECTED):-1;if(index<0)return;
    std::wstring text;const int columns=Header_GetItemCount(ListView_GetHeader(source));
    for(int column=0;column<columns;++column){wchar_t cell[4096]{};ListView_GetItemText(source,index,column,cell,static_cast<int>(std::size(cell)));if(column)text+=L'\t';text+=cell;}
    if(!OpenClipboard(hwnd))return;EmptyClipboard();
    if(HGLOBAL memory=GlobalAlloc(GMEM_MOVEABLE,(text.size()+1)*sizeof(wchar_t))){if(void* target=GlobalLock(memory)){memcpy(target,text.c_str(),(text.size()+1)*sizeof(wchar_t));GlobalUnlock(memory);if(!SetClipboardData(CF_UNICODETEXT,memory))GlobalFree(memory);}else GlobalFree(memory);}
    CloseClipboard();
}
// Right-click menu for the page's list. Each entry mirrors a visible page button,
// so it is offered exactly when that button is available.
void App::listMenu(HWND source){
    const bool other=source==otherList,rules=page==Page::Profile&&(profileTab==1||profileTab==2),scheduleList=page==Page::Schedules||(page==Page::Profile&&profileTab==3);
    std::vector<std::pair<int,const wchar_t*>> items;
    if(page==Page::Profiles)items={{OverviewTab,L"Open profile"},{0,nullptr},{NewProfile,L"New profile…"},{ImportProfile,L"Import profile…"}};
    else if(rules&&other)items={{AllowEdit,L"Edit rule…"},{AllowToggle,L"Turn on / off"},{AllowDelete,L"Delete rule"},{0,nullptr},{AllowAdd,L"Add allow rule…"}};
    else if(rules)items={{BlockEdit,L"Edit rule…"},{BlockToggle,L"Turn on / off"},{BlockDelete,L"Delete rule"},{0,nullptr},{BlockAdd,L"Add block rule…"},{BulkRules,L"Bulk add…"}};
    else if(scheduleList)items={{ScheduleEdit,L"Edit schedule…"},{ScheduleToggle,L"Enable / disable"},{ScheduleDelete,L"Delete schedule"},{0,nullptr},{NewSchedule,L"New schedule…"}};
    else if(page==Page::Settings)items={{SettingsEdit,L"Edit setting…"}};
    else if(page==Page::Statistics)items={{StatsExport,L"Export CSV…"}};
    else if(page==Page::Logs)items={{LogsExport,L"Export CSV…"}};
    const bool hasSelection=ListView_GetNextItem(source,-1,LVNI_SELECTED)>=0;
    if(!items.empty())items.push_back({0,nullptr});items.push_back({CopyRow,L"Copy row\tCtrl+C"});
    HMENU menu=CreatePopupMenu();
    for(auto [id,text]:items){
        if(!id){AppendMenuW(menu,MF_SEPARATOR,0,nullptr);continue;}
        const bool needsSelection=id==CopyRow||id==OverviewTab||id==BlockEdit||id==BlockToggle||id==BlockDelete||id==AllowEdit||id==AllowToggle||id==AllowDelete||id==ScheduleEdit||id==ScheduleToggle||id==ScheduleDelete||id==SettingsEdit;
        HWND action=GetDlgItem(hwnd,id);const bool available=id==CopyRow||(action&&IsWindowVisible(action)&&IsWindowEnabled(action));
        AppendMenuW(menu,MF_STRING|(available&&(!needsSelection||hasSelection)?0:MF_GRAYED),static_cast<UINT_PTR>(id),text);
    }
    std::deque<MenuEntry> entries;ownerDrawMenu(menu,entries);POINT pt{};GetCursorPos(&pt);
    const int chosen=trackMenu(menu,pt.x,pt.y);DestroyMenu(menu);
    if(chosen==CopyRow)copyRow(source);else if(chosen)command(chosen);
}
int App::hitItem(int x,int y)const{
    if(x>=sidebar||y<72)return -1;const int count=fg::TestBuild?6:5;
    for(int i=0;i<count;++i)if(y>=107+i*49&&y<=147+i*49)return i;
    const int py=count==6?444:403,index=(y-py-49)/33;
    if(y>=py+49&&index>=0&&py+52+index*33<=height-115&&index<static_cast<int>(profiles().size()))return 100+index;
    return -1;
}
void App::trayMenu(){
    HMENU m=CreatePopupMenu();AppendMenuW(m,MF_STRING|MF_DISABLED,0,kTitle);AppendMenuW(m,MF_SEPARATOR,0,nullptr);AppendMenuW(m,MF_STRING,TrayOpen,L"Open FocusGuard");AppendMenuW(m,MF_STRING,SettingsNav,L"Settings");
    if(connected&&!hard()&&!locked()){AppendMenuW(m,MF_SEPARATOR,0,nullptr);AppendMenuW(m,MF_STRING,TrayFocus,L"Start selected profile");AppendMenuW(m,MF_STRING,TrayPause15,L"Request 15-minute override…");AppendMenuW(m,MF_STRING,TrayPause60,L"Request 1-hour override…");AppendMenuW(m,MF_STRING,TrayQuickSocial,L"Block a category…");}
    AppendMenuW(m,MF_SEPARATOR,0,nullptr);AppendMenuW(m,MF_STRING|(hard()?MF_GRAYED:0),TrayExit,L"Exit interface (service keeps running)");std::deque<MenuEntry> entries;ownerDrawMenu(m,entries);POINT pt{};GetCursorPos(&pt);SetForegroundWindow(hwnd);trayMenuOpen=true;int id=trackMenu(m,pt.x,pt.y);trayMenuOpen=false;DestroyMenu(m);if(id)command(id);PostMessageW(hwnd,WM_NULL,0,0);
}

HMENU makeMenu(){
    HMENU menu=CreateMenu(),file=CreatePopupMenu(),profiles=CreatePopupMenu(),tools=CreatePopupMenu(),view=CreatePopupMenu(),help=CreatePopupMenu();
    AppendMenuW(file,MF_STRING,ImportProfile,L"Import profile…");AppendMenuW(file,MF_STRING,ExportProfile,L"Export selected profile…");AppendMenuW(file,MF_SEPARATOR,0,nullptr);AppendMenuW(file,MF_STRING,BackupExport,L"Back up workspace…");AppendMenuW(file,MF_STRING,BackupImport,L"Restore backup…");AppendMenuW(file,MF_SEPARATOR,0,nullptr);AppendMenuW(file,MF_STRING,TrayExit,L"Exit interface");
    AppendMenuW(profiles,MF_STRING,NewProfile,L"New profile…\tCtrl+N");AppendMenuW(profiles,MF_STRING,DuplicateProfile,L"Duplicate selected profile");
    AppendMenuW(tools,MF_STRING,HardMode,L"Hard mode…");AppendMenuW(tools,MF_STRING,LockMode,L"Lock / unlock settings…");AppendMenuW(tools,MF_STRING,ChangePassword,L"Change password…");AppendMenuW(tools,MF_STRING,6000,L"First-run setup…");
    AppendMenuW(view,MF_STRING,NavBase,L"Profiles");AppendMenuW(view,MF_STRING,NavBase+1,L"Schedules");AppendMenuW(view,MF_STRING,NavBase+2,L"Statistics");AppendMenuW(view,MF_STRING,NavBase+3,L"Activity log");AppendMenuW(view,MF_STRING,NavBase+4,L"Settings");
#ifdef FG_TEST_BUILD
    AppendMenuW(view,MF_STRING,NavBase+5,L"Test dashboard");
#endif
    if(*FG_UPDATE_REPO)AppendMenuW(help,MF_STRING,CheckUpdates,L"Check for updates…");
    AppendMenuW(help,MF_STRING,About,L"About FocusGuard");AppendMenuW(menu,MF_POPUP,reinterpret_cast<UINT_PTR>(file),L"&File");AppendMenuW(menu,MF_POPUP,reinterpret_cast<UINT_PTR>(profiles),L"&Profiles");AppendMenuW(menu,MF_POPUP,reinterpret_cast<UINT_PTR>(tools),L"&Tools");AppendMenuW(menu,MF_POPUP,reinterpret_cast<UINT_PTR>(view),L"&View");AppendMenuW(menu,MF_POPUP,reinterpret_cast<UINT_PTR>(help),L"&Help");return menu;
}
LRESULT CALLBACK windowProc(HWND h,UINT m,WPARAM w,LPARAM l){
    if(m==WM_NCCREATE){app=static_cast<App*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);app->hwnd=h;SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(app));}
    auto*a=reinterpret_cast<App*>(GetWindowLongPtrW(h,GWLP_USERDATA));if(!a)return DefWindowProcW(h,m,w,l);
    try{
    switch(m){
    case WM_CREATE:{
        dpi=GetDpiForWindow(h);fonts();windowChrome(h);a->build();
        a->tray={sizeof(NOTIFYICONDATAW)};a->tray.hWnd=h;a->tray.uID=1;a->tray.uFlags=NIF_MESSAGE|NIF_ICON|NIF_TIP;a->tray.uCallbackMessage=WM_TRAY;a->styledTrayIcon=trayIconForStyle(L"color");a->tray.hIcon=a->styledTrayIcon;a->trayStyle=L"color";wcsncpy_s(a->tray.szTip,kTitle,_TRUNCATE);Shell_NotifyIconW(NIM_ADD,&a->tray);a->tray.uVersion=NOTIFYICON_VERSION_4;Shell_NotifyIconW(NIM_SETVERSION,&a->tray);a->rpc=std::make_unique<RpcWorker>(h);SetTimer(h,1,1000,nullptr);SetPropW(h,fg::DesktopSelfRestartProperty,reinterpret_cast<HANDLE>(1));return 0;}
    case WM_GETMINMAXINFO:{auto mi=reinterpret_cast<MINMAXINFO*>(l);mi->ptMinTrackSize={px(900),px(600)};return 0;}
    case WM_SIZE:if(w!=SIZE_MINIMIZED)a->build();return 0;
    case WM_REBUILD_CONTROLS:a->rebuildControls();return 0;
    case WM_UPDATE_RESULT:{std::unique_ptr<fg::UpdateInfo> info(reinterpret_cast<fg::UpdateInfo*>(l));if(info)a->updateResult(std::move(*info));return 0;}
    case WM_DPICHANGED:{dpi=HIWORD(w);fonts();auto r=reinterpret_cast<RECT*>(l);SetWindowPos(h,nullptr,r->left,r->top,r->right-r->left,r->bottom-r->top,SWP_NOZORDER|SWP_NOACTIVATE);a->build();return 0;}
    case WM_SETTINGCHANGE:if(a->setting("ui.theme",L"system")==L"system")a->refreshTheme();return 0;
    case WM_DRAWITEM:drawButton(reinterpret_cast<DRAWITEMSTRUCT*>(l));return TRUE;
    case WM_CTLCOLORSTATIC:case WM_CTLCOLORBTN:SetTextColor(reinterpret_cast<HDC>(w),colors.text);SetBkColor(reinterpret_cast<HDC>(w),colors.background);return reinterpret_cast<LRESULT>(backgroundBrush);
    case WM_CTLCOLOREDIT:case WM_CTLCOLORLISTBOX:SetTextColor(reinterpret_cast<HDC>(w),colors.text);SetBkColor(reinterpret_cast<HDC>(w),colors.surface);return reinterpret_cast<LRESULT>(surfaceBrush);
    case WM_ERASEBKGND:return 1;
    case WM_PAINT:{PAINTSTRUCT ps{};HDC dest=BeginPaint(h,&ps);RECT rc{};GetClientRect(h,&rc);HDC dc=CreateCompatibleDC(dest);HBITMAP bitmap=CreateCompatibleBitmap(dest,std::max(1L,rc.right),std::max(1L,rc.bottom));auto old=SelectObject(dc,bitmap);a->paint(dc);BitBlt(dest,0,0,rc.right,rc.bottom,dc,0,0,SRCCOPY);SelectObject(dc,old);DeleteObject(bitmap);DeleteDC(dc);EndPaint(h,&ps);return 0;}
    case WM_LBUTTONUP:{const int item=a->hitItem(MulDiv(GET_X_LPARAM(l),96,dpi),MulDiv(GET_Y_LPARAM(l),96,dpi));if(item>=100)a->command(ProfileBase+item-100);else if(item>=0)a->command(NavBase+item);return 0;}
    case WM_MOUSEMOVE:{const int item=a->hitItem(MulDiv(GET_X_LPARAM(l),96,dpi),MulDiv(GET_Y_LPARAM(l),96,dpi));
        if(item!=a->hotItem){a->hotItem=item;RECT r=box(0,72,a->sidebar,a->height-72);InvalidateRect(h,&r,FALSE);TRACKMOUSEEVENT track{sizeof(track),TME_LEAVE,h,0};TrackMouseEvent(&track);}return 0;}
    case WM_MOUSELEAVE:if(a->hotItem!=-1){a->hotItem=-1;RECT r=box(0,72,a->sidebar,a->height-72);InvalidateRect(h,&r,FALSE);}return 0;
    case WM_SETCURSOR:if(reinterpret_cast<HWND>(w)==h&&LOWORD(l)==HTCLIENT&&a->hotItem>=0){SetCursor(LoadCursorW(nullptr,IDC_HAND));return TRUE;}break;
    case WM_MEASUREITEM:if(measureItem(reinterpret_cast<MEASUREITEMSTRUCT*>(l)))return TRUE;break;
    // The menus live in the header command bar; Alt, F10 and Alt+letter still open them.
    case WM_SYSCOMMAND:if((w&0xFFF0)==SC_KEYMENU&&a->menuBar){const wchar_t key=static_cast<wchar_t>(towlower(static_cast<wint_t>(l)));const wchar_t* keys=L"fptvh";
        if(!key){a->openMenu(0);return 0;}if(auto found=wcschr(keys,key);found&&key){a->openMenu(static_cast<int>(found-keys));return 0;}}break;
    case WM_COMMAND:{comboNotification(w,l);if(a->rebuilding||a->updatingLists)return 0;int id=LOWORD(w),event=HIWORD(w);if(l&&(!IsWindow(reinterpret_cast<HWND>(l))||GetParent(reinterpret_cast<HWND>(l))!=h))return 0;if((id==Search||id==SecondarySearch)&&event!=EN_CHANGE)return 0;if((id==Filter||id==ProfileFilter||id==DateFilter)&&event!=CBN_SELCHANGE)return 0;a->command(id);return 0;}
    case WM_NOTIFY:{if(auto n=reinterpret_cast<NMHDR*>(l);n&&n->code==NM_CUSTOMDRAW&&isListView(n->hwndFrom))return listCustomDraw(l);
        if(a->rebuilding||a->updatingLists)return 0;auto n=reinterpret_cast<NMHDR*>(l);if(!n)return 0;if(n->code==LVN_ITEMCHANGED&&n->hwndFrom==a->list&&a->page==Page::Settings){a->updateSettingAction();return 0;}if(n->code==NM_DBLCLK){if(n->hwndFrom==a->list){if(a->page==Page::Profiles)a->command(OverviewTab);else if(a->page==Page::Profile&&(a->profileTab==1||a->profileTab==2))a->command(BlockEdit);else if(a->page==Page::Schedules||(a->page==Page::Profile&&a->profileTab==3))a->command(ScheduleEdit);else if(a->page==Page::Settings)a->command(SettingsEdit);}else if(n->hwndFrom==a->otherList)a->command(AllowEdit);return 0;}
        if((n->code==NM_RCLICK||n->code==NM_RETURN)&&(n->hwndFrom==a->list||n->hwndFrom==a->otherList)){if(n->code==NM_RCLICK)a->listMenu(n->hwndFrom);else{NMHDR click=*n;click.code=NM_DBLCLK;SendMessageW(h,WM_NOTIFY,w,reinterpret_cast<LPARAM>(&click));}return TRUE;}
        if(n->code==LVN_KEYDOWN&&(n->hwndFrom==a->list||n->hwndFrom==a->otherList)){const auto key=reinterpret_cast<NMLVKEYDOWN*>(l)->wVKey;
            if(key=='C'&&GetKeyState(VK_CONTROL)<0){a->copyRow(n->hwndFrom);return TRUE;}
            if(key==VK_DELETE){const bool other=n->hwndFrom==a->otherList;const int action=a->page==Page::Profile&&(a->profileTab==1||a->profileTab==2)?(other?AllowDelete:BlockDelete):a->page==Page::Schedules||(a->page==Page::Profile&&a->profileTab==3)?ScheduleDelete:0;
                if(HWND button=action?GetDlgItem(h,action):nullptr;button&&IsWindowVisible(button)&&IsWindowEnabled(button))a->command(action);return TRUE;}}
        if(n->code==LVN_GETEMPTYMARKUP){auto empty=reinterpret_cast<NMLVEMPTYMARKUP*>(l);empty->dwFlags=EMF_CENTERED;const wchar_t*text=!a->connected?L"Waiting for the local service.\nInstall the FocusGuard MSI, then this view will reconnect automatically.":a->page==Page::Logs?L"No matching activity.\nEvents will appear here as you use FocusGuard.":a->page==Page::Statistics?(!a->statsError.empty()?a->statsError.c_str():flag(a->statistics,"ok")?L"No recorded blocks in this range.":L"Loading database statistics..."):L"Nothing here yet.\nUse the add button to get started.";wcsncpy_s(empty->szMarkup,text,_TRUNCATE);return TRUE;}
        break;}
    case WM_INITMENUPOPUP:{HMENU menu=reinterpret_cast<HMENU>(w);for(int id:{ImportProfile,BackupImport,ChangePassword})EnableMenuItem(menu,id,MF_BYCOMMAND|(a->readonly()?MF_GRAYED:MF_ENABLED));EnableMenuItem(menu,NewProfile,MF_BYCOMMAND|(!a->connected||a->locked()?MF_GRAYED:MF_ENABLED));EnableMenuItem(menu,TrayExit,MF_BYCOMMAND|(a->hard()?MF_GRAYED:MF_ENABLED));EnableMenuItem(menu,6000,MF_BYCOMMAND|(!a->connected||!flag(a->snapshot,"first_run")?MF_GRAYED:MF_ENABLED));return 0;}
    case WM_RPC:{std::unique_ptr<Reply> reply(reinterpret_cast<Reply*>(l));if(reply->snapshot)a->applySnapshot(std::move(reply->data),reply->latency);else if(reply->callback)reply->callback(std::move(reply->data));return 0;}
    case WM_ALLOW_MULTIPLE_INSTANCES:return a->setting("advanced.allow_multiple_instances",cachedPreference(L"AllowMultipleInstances",false)?L"true":L"false")==L"true";
    case WM_TIMER:if(w==1){RECT r=box(0,a->height-33,a->width,33);InvalidateRect(h,&r,FALSE);r=box(a->sidebar,0,a->width-a->sidebar,72);InvalidateRect(h,&r,FALSE);if(a->hard()&&(a->page==Page::Profiles||(a->page==Page::Profile&&a->profileTab==0))){r=box(a->sidebar+32,a->page==Page::Profiles?181:239,a->width-a->sidebar-64,100);InvalidateRect(h,&r,FALSE);}a->updateTray();a->autoUpdateCheck();a->restartIfReplaced();}return 0;
    case WM_TRAY:{UINT event=LOWORD(l);if(event==WM_CONTEXTMENU||event==WM_RBUTTONUP)a->trayMenu();else if(event==NIN_SELECT||event==NIN_KEYSELECT||event==WM_LBUTTONDBLCLK){ShowWindow(h,SW_RESTORE);SetForegroundWindow(h);}return 0;}
    case WM_CLOSE:if(a->setting("general.minimize_to_tray",L"true")==L"true"||a->hard())ShowWindow(h,SW_HIDE);else a->command(TrayExit);return 0;
    case WM_QUERYENDSESSION:return TRUE;
    case WM_DESTROY:KillTimer(h,1);RemovePropW(h,fg::DesktopSelfRestartProperty);closeOverlay();Shell_NotifyIconW(NIM_DELETE,&a->tray);if(a->styledTrayIcon)DestroyIcon(a->styledTrayIcon);if(a->notificationMutex){if(a->notificationOwner)ReleaseMutex(a->notificationMutex);CloseHandle(a->notificationMutex);a->notificationMutex=nullptr;}a->rpc.reset();{MSG msg{};while(PeekMessageW(&msg,h,WM_RPC,WM_RPC,PM_REMOVE))delete reinterpret_cast<Reply*>(msg.lParam);}PostQuitMessage(0);return 0;
    }
    }catch(const std::exception&e){message(h,wide(e.what()),true);}
    return DefWindowProcW(h,m,w,l);
}
} // namespace

int WINAPI wWinMain(HINSTANCE inst,HINSTANCE,PWSTR commandLine,int show){
    instance=inst;SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);fg::initializeNotifications();
    HANDLE& singleton=singletonMutex;singleton=CreateMutexW(nullptr,FALSE,fg::MutexName);bool primary=!(singleton&&GetLastError()==ERROR_ALREADY_EXISTS);if(!primary){HWND previous=FindWindowW(kWindowClass,kTitle);bool multiple=cachedPreference(L"AllowMultipleInstances",false);DWORD_PTR answer{};if(previous&&SendMessageTimeoutW(previous,WM_ALLOW_MULTIPLE_INSTANCES,0,0,SMTO_ABORTIFHUNG,500,&answer))multiple=answer!=0;if(!multiple){if(previous){ShowWindow(previous,SW_RESTORE);SetForegroundWindow(previous);}CloseHandle(singleton);return 0;}}
    INITCOMMONCONTROLSEX controls{sizeof(controls),ICC_LISTVIEW_CLASSES|ICC_STANDARD_CLASSES|ICC_WIN95_CLASSES};InitCommonControlsEx(&controls);theme(systemDark());fonts();
    WNDCLASSEXW wc{sizeof(wc)};wc.hInstance=inst;wc.lpfnWndProc=windowProc;wc.lpszClassName=kWindowClass;wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);wc.hIcon=static_cast<HICON>(LoadImageW(inst,MAKEINTRESOURCEW(101),IMAGE_ICON,32,32,LR_DEFAULTCOLOR));wc.hIconSm=static_cast<HICON>(LoadImageW(inst,MAKEINTRESOURCEW(101),IMAGE_ICON,16,16,LR_DEFAULTCOLOR));RegisterClassExW(&wc);
    wc.lpfnWndProc=formProc;wc.lpszClassName=kFormClass;wc.hbrBackground=backgroundBrush;RegisterClassExW(&wc);
    wc.lpfnWndProc=overlayProc;wc.lpszClassName=kOverlayClass;wc.hbrBackground=nullptr;RegisterClassExW(&wc);
    wc.lpfnWndProc=timeWindowsProc;wc.lpszClassName=kTimeWindowsClass;RegisterClassExW(&wc);
    App state;state.primaryInstance=primary;state.startupLaunch=commandLine&&wcsstr(commandLine,L"--startup");state.notificationMutex=CreateMutexW(nullptr,FALSE,(std::wstring(fg::MutexName)+L".Notifications").c_str());HWND hwnd=CreateWindowExW(0,kWindowClass,kTitle,WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,CW_USEDEFAULT,CW_USEDEFAULT,px(1148),px(788),nullptr,nullptr,inst,&state);if(!hwnd){if(singleton)CloseHandle(singleton);if(state.notificationMutex)CloseHandle(state.notificationMutex);return 1;}
    state.menuBar=makeMenu();ownerDrawMenu(state.menuBar,state.menuEntries);
    bool trayStart=commandLine&&(wcsstr(commandLine,L"--tray")||wcsstr(commandLine,L"--minimized"));if(state.startupLaunch&&!wcsstr(commandLine,L"--visible")&&!wcsstr(commandLine,L"--minimized"))trayStart=cachedPreference(L"StartMinimized",true);ShowWindow(hwnd,trayStart?SW_HIDE:(show==SW_HIDE?SW_SHOWNORMAL:show));UpdateWindow(hwnd);
    ACCEL entries[]={{FCONTROL|FVIRTKEY,'N',NewProfile},{FCONTROL|FVIRTKEY,'1',NavBase},{FCONTROL|FVIRTKEY,'2',NavBase+1},{FCONTROL|FVIRTKEY,'3',NavBase+2},{FVIRTKEY,VK_F5,TestRefresh}};HACCEL shortcuts=CreateAcceleratorTableW(entries,static_cast<int>(std::size(entries)));
    MSG msg{};while(GetMessageW(&msg,nullptr,0,0)>0){if(!TranslateAcceleratorW(hwnd,shortcuts,&msg)){if(!IsDialogMessageW(hwnd,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}}
    DestroyAcceleratorTable(shortcuts);if(singleton)CloseHandle(singleton);return static_cast<int>(msg.wParam);
}
