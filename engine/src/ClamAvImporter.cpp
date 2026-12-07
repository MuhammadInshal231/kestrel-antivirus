#include "ClamAvImporter.hpp"
#include <fstream>
#include <sstream>
#include <iostream>

namespace kestrel {

size_t ClamAvImporter::importFile(const std::filesystem::path& sigFilePath, SignatureDatabase& db) {
    std::ifstream file(sigFilePath);
    if (!file.is_open()) return 0;

    std::string ext = sigFilePath.extension().string();
    size_t imported = 0;
    std::string line;

    while (std::getline(file, line)) {
        if (line.empty() || line[0] == '#') continue;

        // Split by ':'
        std::stringstream ss(line);
        std::string part1, part2, part3;
        std::getline(ss, part1, ':');
        std::getline(ss, part2, ':');
        std::getline(ss, part3, ':');

        if (ext == ".hdb") {
            // MD5: <hash>:<size>:<virus_name>
            std::string hash = part1;
            std::string virusName = part3.empty() ? part2 : part3;
            if (!hash.empty() && !virusName.empty()) {
                if (db.insertClamAvRecord(hash, "md5", virusName)) {
                    imported++;
                }
            }
        } else if (ext == ".hsb") {
            // SHA1 or SHA256
            std::string hash = part1;
            std::string virusName = part3.empty() ? part2 : part3;
            std::string algo = (hash.size() == 64) ? "sha256" : "sha1";
            if (!hash.empty() && !virusName.empty()) {
                if (db.insertClamAvRecord(hash, algo, virusName)) {
                    imported++;
                }
            }
        }
    }

    return imported;
}

} // namespace kestrel
