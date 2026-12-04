#pragma once
#include <cstdint>
#include <string>
#include <vector>
namespace fg::crypto {
using Bytes=std::vector<std::uint8_t>;
Bytes randomBytes(std::size_t size);
std::string hex(const Bytes& data);
Bytes unhex(const std::string& encoded);
Bytes hmacSha256(const Bytes& key,const Bytes& data);
std::string hashPassword(const std::string& password);
bool verifyPassword(const std::string& password,const std::string& encoded);
Bytes encryptBackup(const std::string& jsonText,const std::string& password);
std::string decryptBackup(const Bytes& archive,const std::string& password);
}
