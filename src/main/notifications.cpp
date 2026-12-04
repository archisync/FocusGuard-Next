#include "notifications.h"
#include "constants.h"
#include <windows.h>
#include <shobjidl.h>
#include <roapi.h>
// WIDL's MinGW headers map both boolean and BYTE to unsigned char, then
// specialize IReference twice. Toast delivery uses neither reference type.
// Skip only the unused Boolean specialization on this toolchain.
#ifdef __MINGW32__
#define ____FIReference_1_boolean_INTERFACE_DEFINED__
#endif
#include <windows.data.xml.dom.h>
#include <windows.ui.notifications.h>
#include <wrl/client.h>
#include <wrl/wrappers/corewrappers.h>

namespace fg {
namespace {
using Microsoft::WRL::ComPtr;
using Microsoft::WRL::Wrappers::HString;
using Microsoft::WRL::Wrappers::HStringReference;
namespace Toasts=ABI::Windows::UI::Notifications;
namespace Xml=ABI::Windows::Data::Xml::Dom;
const wchar_t* appId(){return TestBuild?L"FocusGuard.Desktop.Test":L"FocusGuard.Desktop";}
std::wstring escapeXml(const std::wstring& value){std::wstring result;for(auto ch:value){switch(ch){case L'&':result+=L"&amp;";break;case L'<':result+=L"&lt;";break;case L'>':result+=L"&gt;";break;case L'\"':result+=L"&quot;";break;case L'\'':result+=L"&apos;";break;default:if(ch>=32||ch==L'\n'||ch==L'\t')result+=ch;}}return result;}
struct Runtime {HRESULT initialized=RoInitialize(RO_INIT_SINGLETHREADED);~Runtime(){if(SUCCEEDED(initialized))RoUninitialize();}};
ToastResult unavailable(HRESULT hr){wchar_t value[32]{};swprintf_s(value,L"0x%08lX",static_cast<unsigned long>(hr));return {false,false,L"Windows toast unavailable ("+std::wstring(value)+L")"};}
}
void initializeNotifications(){SetCurrentProcessExplicitAppUserModelID(appId());}
ToastResult showToast(const std::wstring& title,const std::wstring& body,bool sound,const std::wstring& soundType){
    wchar_t product[80]{};DWORD size=sizeof(product);
    if(RegGetValueW(HKEY_LOCAL_MACHINE,RegistryRoot,L"ProductCode",RRF_RT_REG_SZ,nullptr,product,&size)!=ERROR_SUCCESS)
        return {false,false,L"Native toasts require the installed Start-menu shortcut"};
    Runtime runtime;if(FAILED(runtime.initialized)&&runtime.initialized!=RPC_E_CHANGED_MODE)return unavailable(runtime.initialized);
    ComPtr<Toasts::IToastNotificationManagerStatics> manager;
    HRESULT hr=RoGetActivationFactory(HStringReference(L"Windows.UI.Notifications.ToastNotificationManager").Get(),IID_PPV_ARGS(&manager));if(FAILED(hr))return unavailable(hr);
    HString application;application.Set(appId());ComPtr<Toasts::IToastNotifier> notifier;
    hr=manager->CreateToastNotifierWithId(application.Get(),&notifier);if(FAILED(hr))return unavailable(hr);
    Toasts::NotificationSetting setting=Toasts::NotificationSetting_Enabled;
    hr=notifier->get_Setting(&setting);if(SUCCEEDED(hr)&&setting!=Toasts::NotificationSetting_Enabled)return {false,true,L"Notifications are disabled in Windows settings or policy"};
    ComPtr<IInspectable> inspectable;hr=RoActivateInstance(HStringReference(L"Windows.Data.Xml.Dom.XmlDocument").Get(),&inspectable);if(FAILED(hr))return unavailable(hr);
    ComPtr<Xml::IXmlDocument> document;ComPtr<Xml::IXmlDocumentIO> loader;hr=inspectable.As(&document);if(FAILED(hr))return unavailable(hr);hr=inspectable.As(&loader);if(FAILED(hr))return unavailable(hr);
    std::wstring xml=L"<toast duration=\"short\"><visual><binding template=\"ToastGeneric\"><text>"+escapeXml(title)+L"</text><text>"+escapeXml(body)+L"</text></binding></visual>";
    if(!sound||soundType==L"none")xml+=L"<audio silent=\"true\"/>";
    else xml+=soundType==L"subtle"?L"<audio src=\"ms-winsoundevent:Notification.IM\"/>":L"<audio src=\"ms-winsoundevent:Notification.Default\"/>";
    xml+=L"</toast>";HString xmlString;hr=xmlString.Set(xml.c_str(),static_cast<UINT32>(xml.size()));if(FAILED(hr))return unavailable(hr);hr=loader->LoadXml(xmlString.Get());if(FAILED(hr))return unavailable(hr);
    ComPtr<Toasts::IToastNotificationFactory> factory;hr=RoGetActivationFactory(HStringReference(L"Windows.UI.Notifications.ToastNotification").Get(),IID_PPV_ARGS(&factory));if(FAILED(hr))return unavailable(hr);
    ComPtr<Toasts::IToastNotification> notification;hr=factory->CreateToastNotification(document.Get(),&notification);if(FAILED(hr))return unavailable(hr);hr=notifier->Show(notification.Get());if(FAILED(hr))return unavailable(hr);
    return {true,false,L"Windows toast submitted; Windows Focus Assist controls its visibility"};
}
}
