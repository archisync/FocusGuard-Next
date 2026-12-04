#pragma once
#include <windows.h>
#include <cstdint>
#if __has_include("fg_version.h")
#include "fg_version.h"
#endif

#ifndef FG_VERSION
#define FG_VERSION "1.0.0"
#endif
#ifndef FG_CHROME_EXTENSION_ID
#error "fg_version.h must define FG_CHROME_EXTENSION_ID (configured by CMakeLists.txt)."
#endif
#ifndef FG_CHROME_STORE_ID
#define FG_CHROME_STORE_ID ""
#endif

namespace fg {
#ifdef FG_TEST_BUILD
inline constexpr bool TestBuild = true;
inline constexpr wchar_t AppTitle[] = L"FocusGuard - TEST BUILD";
inline constexpr wchar_t ServiceName[] = L"FocusGuardSvcTest";
inline constexpr wchar_t WatchdogName[] = L"FocusGuardWatchdogTest";
inline constexpr wchar_t RegistryRoot[] = L"SOFTWARE\\FocusGuard-Test";
inline constexpr wchar_t PipeName[] = L"\\\\.\\pipe\\FocusGuardIPCTest";
inline constexpr wchar_t InstallSubdir[] = L"FocusGuard-Test";
inline constexpr wchar_t DatabaseName[] = L"data-test.db";
inline constexpr wchar_t MutexName[] = L"Local\\FocusGuardUITest";
inline constexpr std::uint16_t HttpPort = 8977;
inline constexpr std::uint16_t HttpsPort = 8978;
inline constexpr GUID WfpProviderGuid = {0x531f0728,0xa9bf,0x45bb,{0x9e,0xd8,0xe4,0x4e,0xdd,0xa0,0xd2,0x28}};
inline constexpr GUID WfpSublayerGuid = {0x70764e85,0x38b3,0x402e,{0xac,0x39,0x4b,0xb7,0xcd,0x76,0x16,0xb5}};
#else
inline constexpr bool TestBuild = false;
inline constexpr wchar_t AppTitle[] = L"FocusGuard";
inline constexpr wchar_t ServiceName[] = L"FocusGuardSvc";
inline constexpr wchar_t WatchdogName[] = L"FocusGuardWatchdog";
inline constexpr wchar_t RegistryRoot[] = L"SOFTWARE\\FocusGuard";
inline constexpr wchar_t PipeName[] = L"\\\\.\\pipe\\FocusGuardIPC";
inline constexpr wchar_t InstallSubdir[] = L"FocusGuard";
inline constexpr wchar_t DatabaseName[] = L"data.db";
inline constexpr wchar_t MutexName[] = L"Local\\FocusGuardUI";
inline constexpr std::uint16_t HttpPort = 8877;
inline constexpr std::uint16_t HttpsPort = 8878;
inline constexpr GUID WfpProviderGuid = {0xbd9ce763,0x30c6,0x4911,{0xb7,0xaf,0xbc,0x5c,0x2c,0x89,0xb0,0xa0}};
inline constexpr GUID WfpSublayerGuid = {0x56b18aec,0x9ad7,0x48da,{0xb8,0x5c,0xe3,0xa0,0x80,0x4f,0x72,0xc3}};
#endif
inline constexpr std::uint32_t WireMagic = 0x50494746; // FGIP
inline constexpr std::uint32_t MaxWireBytes = 16 * 1024 * 1024;
}
