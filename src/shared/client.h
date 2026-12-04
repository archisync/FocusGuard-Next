#pragma once
#include "engine.h"
namespace fg {
class Client {
public:
    Json call(const std::string& command, const Json& args = Json::object()) const;
};
std::wstring widen(const std::string& text);
std::string narrow(const std::wstring& text);
// Never fails: unpaired surrogates become U+FFFD. Use for names Windows reports
// (process images, window titles), which any program can make ill-formed.
std::string narrowLossy(const std::wstring& text);
std::filesystem::path executableDirectory();
std::filesystem::path dataDirectory();
}
