#pragma once

#include <string>
#include <optional>
#include <memory>
#include <vector>

namespace kestrel {

struct SignatureRecord {
    std::string hash;
    std::string algorithm; // "md5", "sha1", "sha256", "sha512"
    std::string threatName;
    std::string threatType;
    std::string description;
};

struct StructuralSignature {
    std::string hashType; // "imphash", "symhash", "section"
    std::string hash;
    std::string family;
    std::string description;
};

struct FuzzySignature {
    std::string hashType; // "ssdeep", "tlsh"
    std::string hash;
    std::string family;
    std::string description;
};

class SignatureDatabase {
public:
    SignatureDatabase();
    ~SignatureDatabase();

    bool open(const std::string& dbPath);
    void close();

    // Standard hash lookups
    std::optional<SignatureRecord> lookupHash(const std::string& hash, const std::string& algorithm);
    std::optional<SignatureRecord> lookupHashAny(const std::string& hash);
    bool insertSignature(const SignatureRecord& rec);
    size_t getSignatureCount();

    // Structural signatures (imphash / symhash / section)
    std::optional<StructuralSignature> lookupStructural(const std::string& hashType, const std::string& hash);
    bool insertStructural(const StructuralSignature& sig);

    // Fuzzy signatures (ssdeep / tlsh)
    std::vector<FuzzySignature> getAllFuzzySignatures();
    bool insertFuzzy(const FuzzySignature& sig);

    // ClamAV Imported Signatures
    bool insertClamAvRecord(const std::string& hash, const std::string& algo, const std::string& virusName);

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace kestrel
