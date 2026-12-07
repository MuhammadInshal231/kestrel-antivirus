#pragma once

#include "SignatureDatabase.hpp"
#include <string>
#include <filesystem>

namespace kestrel {

class ClamAvImporter {
public:
    // Imports ClamAV signature files (.hdb, .hsb, .ndb) into the SQLite database.
    // - .hdb: MD5 hash signatures (format: <hash>:<size>:<virus_name>)
    // - .hsb: SHA256 / SHA1 hash signatures (format: <hash>:<size>:<virus_name>)
    // - .ndb: Hex pattern signatures
    static size_t importFile(const std::filesystem::path& sigFilePath, SignatureDatabase& db);
};

} // namespace kestrel
