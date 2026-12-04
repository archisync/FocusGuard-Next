#pragma once
#include <string>

namespace fg {
struct ToastResult {
    bool sent=false;
    bool disabledByWindows=false;
    std::wstring detail;
};
void initializeNotifications();
ToastResult showToast(const std::wstring& title,const std::wstring& body,bool sound,const std::wstring& soundType);
}
