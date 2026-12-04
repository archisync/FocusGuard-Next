#pragma once
#include "client.h"
#include <windows.h>
#include <functional>
#include <vector>

namespace fg {
using Bytes = std::vector<std::uint8_t>;
// The final fields are the authenticated session, actual pipe-client PID and
// whether the caller's token is LocalSystem (installer custom actions).
using RequestHandler = std::function<Json(const std::string&, const Json&, DWORD, DWORD, bool)>;
// Installer records OwnerSid. Only that interactive user and SYSTEM can use IPC.
void initializeSecurity();
std::wstring ownerSid();
void servePipe(HANDLE stop, const RequestHandler& handler);
void setMachineFlag(const wchar_t* name, DWORD value);
DWORD machineFlag(const wchar_t* name, DWORD fallback = 0);
bool isSystem();
}
