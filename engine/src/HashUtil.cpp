#include "HashUtil.hpp"
#include <openssl/evp.h>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>

namespace kestrel {

std::string HashUtil::toHex(const unsigned char* bytes, unsigned int length) {
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    for (unsigned int i = 0; i < length; ++i) {
        ss << std::setw(2) << static_cast<int>(bytes[i]);
    }
    return ss.str();
}

FileHashes HashUtil::computeAllHashes(const std::filesystem::path& path) {
    FileHashes result;
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        return result;
    }

    // Allocate EVP contexts for all four algorithms
    EVP_MD_CTX* ctxMd5 = EVP_MD_CTX_new();
    EVP_MD_CTX* ctxSha1 = EVP_MD_CTX_new();
    EVP_MD_CTX* ctxSha256 = EVP_MD_CTX_new();
    EVP_MD_CTX* ctxSha512 = EVP_MD_CTX_new();

    if (!ctxMd5 || !ctxSha1 || !ctxSha256 || !ctxSha512) {
        if (ctxMd5) EVP_MD_CTX_free(ctxMd5);
        if (ctxSha1) EVP_MD_CTX_free(ctxSha1);
        if (ctxSha256) EVP_MD_CTX_free(ctxSha256);
        if (ctxSha512) EVP_MD_CTX_free(ctxSha512);
        return result;
    }

    // Initialize all four digest contexts
    bool initOk = (EVP_DigestInit_ex(ctxMd5, EVP_md5(), nullptr) == 1) &&
                  (EVP_DigestInit_ex(ctxSha1, EVP_sha1(), nullptr) == 1) &&
                  (EVP_DigestInit_ex(ctxSha256, EVP_sha256(), nullptr) == 1) &&
                  (EVP_DigestInit_ex(ctxSha512, EVP_sha512(), nullptr) == 1);

    if (!initOk) {
        EVP_MD_CTX_free(ctxMd5);
        EVP_MD_CTX_free(ctxSha1);
        EVP_MD_CTX_free(ctxSha256);
        EVP_MD_CTX_free(ctxSha512);
        return result;
    }

    // Read the file in 64 KB chunks in a SINGLE pass, feeding all 4 contexts simultaneously
    std::vector<char> buffer(64 * 1024);
    while (file.read(buffer.data(), buffer.size()) || file.gcount() > 0) {
        std::streamsize bytesRead = file.gcount();
        EVP_DigestUpdate(ctxMd5, buffer.data(), bytesRead);
        EVP_DigestUpdate(ctxSha1, buffer.data(), bytesRead);
        EVP_DigestUpdate(ctxSha256, buffer.data(), bytesRead);
        EVP_DigestUpdate(ctxSha512, buffer.data(), bytesRead);
    }

    unsigned char md5Buf[EVP_MAX_MD_SIZE];
    unsigned char sha1Buf[EVP_MAX_MD_SIZE];
    unsigned char sha256Buf[EVP_MAX_MD_SIZE];
    unsigned char sha512Buf[EVP_MAX_MD_SIZE];

    unsigned int md5Len = 0, sha1Len = 0, sha256Len = 0, sha512Len = 0;

    EVP_DigestFinal_ex(ctxMd5, md5Buf, &md5Len);
    EVP_DigestFinal_ex(ctxSha1, sha1Buf, &sha1Len);
    EVP_DigestFinal_ex(ctxSha256, sha256Buf, &sha256Len);
    EVP_DigestFinal_ex(ctxSha512, sha512Buf, &sha512Len);

    EVP_MD_CTX_free(ctxMd5);
    EVP_MD_CTX_free(ctxSha1);
    EVP_MD_CTX_free(ctxSha256);
    EVP_MD_CTX_free(ctxSha512);

    result.md5 = toHex(md5Buf, md5Len);
    result.sha1 = toHex(sha1Buf, sha1Len);
    result.sha256 = toHex(sha256Buf, sha256Len);
    result.sha512 = toHex(sha512Buf, sha512Len);

    return result;
}

FileHashes HashUtil::computeAllHashesBytes(const unsigned char* data, size_t length) {
    FileHashes result;

    EVP_MD_CTX* ctxMd5 = EVP_MD_CTX_new();
    EVP_MD_CTX* ctxSha1 = EVP_MD_CTX_new();
    EVP_MD_CTX* ctxSha256 = EVP_MD_CTX_new();
    EVP_MD_CTX* ctxSha512 = EVP_MD_CTX_new();

    if (!ctxMd5 || !ctxSha1 || !ctxSha256 || !ctxSha512) {
        if (ctxMd5) EVP_MD_CTX_free(ctxMd5);
        if (ctxSha1) EVP_MD_CTX_free(ctxSha1);
        if (ctxSha256) EVP_MD_CTX_free(ctxSha256);
        if (ctxSha512) EVP_MD_CTX_free(ctxSha512);
        return result;
    }

    EVP_DigestInit_ex(ctxMd5, EVP_md5(), nullptr);
    EVP_DigestInit_ex(ctxSha1, EVP_sha1(), nullptr);
    EVP_DigestInit_ex(ctxSha256, EVP_sha256(), nullptr);
    EVP_DigestInit_ex(ctxSha512, EVP_sha512(), nullptr);

    EVP_DigestUpdate(ctxMd5, data, length);
    EVP_DigestUpdate(ctxSha1, data, length);
    EVP_DigestUpdate(ctxSha256, data, length);
    EVP_DigestUpdate(ctxSha512, data, length);

    unsigned char md5Buf[EVP_MAX_MD_SIZE];
    unsigned char sha1Buf[EVP_MAX_MD_SIZE];
    unsigned char sha256Buf[EVP_MAX_MD_SIZE];
    unsigned char sha512Buf[EVP_MAX_MD_SIZE];

    unsigned int md5Len = 0, sha1Len = 0, sha256Len = 0, sha512Len = 0;

    EVP_DigestFinal_ex(ctxMd5, md5Buf, &md5Len);
    EVP_DigestFinal_ex(ctxSha1, sha1Buf, &sha1Len);
    EVP_DigestFinal_ex(ctxSha256, sha256Buf, &sha256Len);
    EVP_DigestFinal_ex(ctxSha512, sha512Buf, &sha512Len);

    EVP_MD_CTX_free(ctxMd5);
    EVP_MD_CTX_free(ctxSha1);
    EVP_MD_CTX_free(ctxSha256);
    EVP_MD_CTX_free(ctxSha512);

    result.md5 = toHex(md5Buf, md5Len);
    result.sha1 = toHex(sha1Buf, sha1Len);
    result.sha256 = toHex(sha256Buf, sha256Len);
    result.sha512 = toHex(sha512Buf, sha512Len);

    return result;
}

std::string HashUtil::calculateMD5(const std::filesystem::path& path) {
    return computeAllHashes(path).md5;
}

std::string HashUtil::calculateSHA1(const std::filesystem::path& path) {
    return computeAllHashes(path).sha1;
}

std::string HashUtil::calculateSHA256(const std::filesystem::path& path) {
    return computeAllHashes(path).sha256;
}

std::string HashUtil::calculateSHA512(const std::filesystem::path& path) {
    return computeAllHashes(path).sha512;
}

std::string HashUtil::calculateMD5Bytes(const unsigned char* data, size_t length) {
    return computeAllHashesBytes(data, length).md5;
}

std::string HashUtil::calculateSHA1Bytes(const unsigned char* data, size_t length) {
    return computeAllHashesBytes(data, length).sha1;
}

std::string HashUtil::calculateSHA256Bytes(const unsigned char* data, size_t length) {
    return computeAllHashesBytes(data, length).sha256;
}

std::string HashUtil::calculateSHA512Bytes(const unsigned char* data, size_t length) {
    return computeAllHashesBytes(data, length).sha512;
}

} // namespace kestrel
