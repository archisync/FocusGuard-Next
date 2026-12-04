#include "crypto.h"
#include <windows.h>
#include <bcrypt.h>
#include <zlib.h>
#include <algorithm>
#include <array>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace fg::crypto {
namespace {
constexpr ULONG kPasswordIterations=210000;
constexpr ULONG kBackupIterations=210000;
constexpr std::size_t kMaxBytes=32*1024*1024;
void check(NTSTATUS result) { if(result<0) throw std::runtime_error("Windows cryptography operation failed."); }
struct Algorithm {
    BCRYPT_ALG_HANDLE handle=nullptr;
    Algorithm(LPCWSTR name,ULONG flags=0) { check(BCryptOpenAlgorithmProvider(&handle,name,nullptr,flags)); }
    ~Algorithm() { if(handle) BCryptCloseAlgorithmProvider(handle,0); }
};
struct Key { BCRYPT_KEY_HANDLE handle=nullptr; ~Key() { if(handle) BCryptDestroyKey(handle); } };
struct Hash { BCRYPT_HASH_HANDLE handle=nullptr; ~Hash() { if(handle) BCryptDestroyHash(handle); } };
struct Secret {
    Bytes bytes;
    explicit Secret(Bytes b):bytes(std::move(b)){}
    ~Secret() { if(!bytes.empty()) SecureZeroMemory(bytes.data(),bytes.size()); }
};
Bytes derive(const std::string& password,const Bytes& salt,ULONG count,ULONG length) {
    if(password.empty() || password.size()>1024) throw std::runtime_error("Enter a password between 1 and 1024 bytes.");
    Algorithm algorithm(BCRYPT_SHA256_ALGORITHM,BCRYPT_ALG_HANDLE_HMAC_FLAG);
    Bytes result(length);
    check(BCryptDeriveKeyPBKDF2(algorithm.handle,reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())),
        static_cast<ULONG>(password.size()),const_cast<PUCHAR>(salt.data()),static_cast<ULONG>(salt.size()),count,result.data(),length,0));
    return result;
}
bool constantEqual(const Bytes& a,const Bytes& b) {
    if(a.size()!=b.size()) return false;
    unsigned char diff=0; for(size_t i=0;i<a.size();++i) diff|=a[i]^b[i]; return diff==0;
}
void append32(Bytes& b,std::uint32_t n) { for(int i=0;i<4;++i) b.push_back(static_cast<std::uint8_t>(n>>(i*8))); }
std::uint32_t read32(const Bytes& b,size_t p) { std::uint32_t n=0; for(int i=0;i<4;++i) n|=static_cast<std::uint32_t>(b.at(p+i))<<(i*8); return n; }
Bytes aes(const Bytes& input,const Bytes& secret,const Bytes& iv,bool encrypt) {
    Algorithm algorithm(BCRYPT_AES_ALGORITHM);
    check(BCryptSetProperty(algorithm.handle,BCRYPT_CHAINING_MODE,reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_CBC)),sizeof(BCRYPT_CHAIN_MODE_CBC),0));
    ULONG objectSize=0,got=0;
    check(BCryptGetProperty(algorithm.handle,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&objectSize),sizeof(objectSize),&got,0));
    Secret object{Bytes(objectSize)};
    Key key;
    check(BCryptGenerateSymmetricKey(algorithm.handle,&key.handle,object.bytes.data(),objectSize,const_cast<PUCHAR>(secret.data()),static_cast<ULONG>(secret.size()),0));
    Bytes output(input.size()+32),nonce=iv;
    NTSTATUS status=encrypt?BCryptEncrypt(key.handle,const_cast<PUCHAR>(input.data()),static_cast<ULONG>(input.size()),nullptr,
        nonce.data(),static_cast<ULONG>(nonce.size()),output.data(),static_cast<ULONG>(output.size()),&got,BCRYPT_BLOCK_PADDING):
        BCryptDecrypt(key.handle,const_cast<PUCHAR>(input.data()),static_cast<ULONG>(input.size()),nullptr,
        nonce.data(),static_cast<ULONG>(nonce.size()),output.data(),static_cast<ULONG>(output.size()),&got,BCRYPT_BLOCK_PADDING);
    check(status); output.resize(got); return output;
}
}
Bytes randomBytes(size_t size) {
    if(size>kMaxBytes) throw std::runtime_error("Random data request is too large.");
    Bytes b(size); check(BCryptGenRandom(nullptr,b.data(),static_cast<ULONG>(b.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)); return b;
}
std::string hex(const Bytes& data) {
    static constexpr char alphabet[]="0123456789abcdef";
    std::string out; out.reserve(data.size()*2);
    for(auto c:data) { out.push_back(alphabet[c>>4]); out.push_back(alphabet[c&15]); } return out;
}
Bytes unhex(const std::string& s) {
    if(s.size()%2 || s.size()>kMaxBytes*2) throw std::runtime_error("Invalid binary encoding or file too large.");
    auto digit=[](char c)->int { if(c>='0' && c<='9') return c-'0'; if(c>='a' && c<='f') return c-'a'+10; if(c>='A' && c<='F') return c-'A'+10; return -1; };
    Bytes out; out.reserve(s.size()/2);
    for(size_t i=0;i<s.size();i+=2) { auto a=digit(s[i]),b=digit(s[i+1]); if(a<0 || b<0) throw std::runtime_error("Invalid binary encoding."); out.push_back(static_cast<std::uint8_t>(a*16+b)); } return out;
}
Bytes hmacSha256(const Bytes& key,const Bytes& data) {
    Algorithm algorithm(BCRYPT_SHA256_ALGORITHM,BCRYPT_ALG_HANDLE_HMAC_FLAG);
    ULONG objectSize=0,got=0; check(BCryptGetProperty(algorithm.handle,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&objectSize),sizeof(objectSize),&got,0));
    Secret object{Bytes(objectSize)}; Hash hash;
    check(BCryptCreateHash(algorithm.handle,&hash.handle,object.bytes.data(),objectSize,const_cast<PUCHAR>(key.data()),static_cast<ULONG>(key.size()),0));
    check(BCryptHashData(hash.handle,const_cast<PUCHAR>(data.data()),static_cast<ULONG>(data.size()),0));
    Bytes out(32); check(BCryptFinishHash(hash.handle,out.data(),32,0)); return out;
}
std::string hashPassword(const std::string& password) {
    auto salt=randomBytes(16); Secret hash(derive(password,salt,kPasswordIterations,32));
    return "pbkdf2-sha256$"+std::to_string(kPasswordIterations)+"$"+hex(salt)+"$"+hex(hash.bytes);
}
bool verifyPassword(const std::string& password,const std::string& encoded) {
    try {
        std::stringstream stream(encoded); std::string kind,count,salt,expected,extra;
        if(!std::getline(stream,kind,'$') || !std::getline(stream,count,'$') || !std::getline(stream,salt,'$') || !std::getline(stream,expected,'$') || std::getline(stream,extra,'$')) return false;
        if(kind!="pbkdf2-sha256" || count.empty() || count.size()>7 || count.find_first_not_of("0123456789")!=std::string::npos) return false;
        auto iterations=std::stoul(count); if(iterations<100000 || iterations>1000000) return false;
        auto saltBytes=unhex(salt),expectedBytes=unhex(expected); if(saltBytes.size()!=16 || expectedBytes.size()!=32) return false;
        Secret actual(derive(password,saltBytes,static_cast<ULONG>(iterations),32)); return constantEqual(actual.bytes,expectedBytes);
    } catch(...) { return false; }
}
Bytes encryptBackup(const std::string& data,const std::string& password) {
    if(data.size()>kMaxBytes) throw std::runtime_error("Backup exceeds the 32 MiB size limit.");
    Bytes salt=randomBytes(16),iv=randomBytes(16);
    Secret derived(derive(password,salt,kBackupIterations,64));
    Secret encryption(Bytes(derived.bytes.begin(),derived.bytes.begin()+32));
    Secret authentication(Bytes(derived.bytes.begin()+32,derived.bytes.end()));
    uLongf size=compressBound(static_cast<uLong>(data.size())); Bytes compressed(size);
    if(compress2(compressed.data(),&size,reinterpret_cast<const Bytef*>(data.data()),static_cast<uLong>(data.size()),Z_BEST_COMPRESSION)!=Z_OK) throw std::runtime_error("Backup compression failed.");
    compressed.resize(size); Bytes cipher=aes(compressed,encryption.bytes,iv,true);
    Bytes archive{'F','G','B','K'}; append32(archive,2); append32(archive,kBackupIterations);
    archive.insert(archive.end(),salt.begin(),salt.end()); archive.insert(archive.end(),iv.begin(),iv.end());
    Bytes authenticated=archive; authenticated.insert(authenticated.end(),cipher.begin(),cipher.end());
    auto mac=hmacSha256(authentication.bytes,authenticated);
    archive.insert(archive.end(),mac.begin(),mac.end()); archive.insert(archive.end(),cipher.begin(),cipher.end());
    return archive;
}
std::string decryptBackup(const Bytes& archive,const std::string& password) {
    constexpr size_t header=76;
    if(archive.size()<header+16 || archive.size()>kMaxBytes || std::string(archive.begin(),archive.begin()+4)!="FGBK" || read32(archive,4)!=2 || (archive.size()-header)%16) throw std::runtime_error("This file is not a supported FocusGuard backup.");
    auto iterations=read32(archive,8); if(iterations<100000 || iterations>1000000) throw std::runtime_error("Backup key derivation settings are invalid.");
    Bytes salt(archive.begin()+12,archive.begin()+28),iv(archive.begin()+28,archive.begin()+44),mac(archive.begin()+44,archive.begin()+76),cipher(archive.begin()+76,archive.end());
    Secret derived(derive(password,salt,iterations,64)); Secret encryption(Bytes(derived.bytes.begin(),derived.bytes.begin()+32)); Secret authentication(Bytes(derived.bytes.begin()+32,derived.bytes.end()));
    Bytes authenticated(archive.begin(),archive.begin()+44); authenticated.insert(authenticated.end(),cipher.begin(),cipher.end());
    if(!constantEqual(mac,hmacSha256(authentication.bytes,authenticated))) throw std::runtime_error("The backup password is incorrect or the file has been modified.");
    Secret compressed(aes(cipher,encryption.bytes,iv,false));
    z_stream stream{};
    stream.next_in=compressed.bytes.data(); stream.avail_in=static_cast<uInt>(compressed.bytes.size());
    if(inflateInit(&stream)!=Z_OK) throw std::runtime_error("Cannot read compressed backup.");
    std::string output; std::array<char,32768> chunk{}; int result=Z_OK;
    do {
        stream.next_out=reinterpret_cast<Bytef*>(chunk.data()); stream.avail_out=static_cast<uInt>(chunk.size());
        result=inflate(&stream,Z_NO_FLUSH); output.append(chunk.data(),chunk.size()-stream.avail_out);
        if(output.size()>kMaxBytes) { inflateEnd(&stream); throw std::runtime_error("Expanded backup exceeds the 32 MiB size limit."); }
    } while(result==Z_OK);
    bool valid=result==Z_STREAM_END && stream.avail_in==0; inflateEnd(&stream);
    if(!valid) throw std::runtime_error("Backup compression data is invalid.");
    return output;
}
}
