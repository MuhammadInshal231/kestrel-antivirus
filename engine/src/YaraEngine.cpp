#include "YaraEngine.hpp"
#include "HeuristicConfig.hpp"
#include <iostream>
#include <fstream>
#include <dlfcn.h>
#include <vector>
#include <chrono>
#include <cstring>
#include <cstdint>
#include <map>
#include <sstream>
#include <unordered_set>
#include <fcntl.h>
#include <unistd.h>

namespace kestrel {

typedef struct YR_COMPILER YR_COMPILER;
typedef struct YR_RULES YR_RULES;
typedef struct YR_SCAN_CONTEXT YR_SCAN_CONTEXT;

typedef int (*fn_yr_initialize)(void);
typedef int (*fn_yr_finalize)(void);
typedef int (*fn_yr_compiler_create)(YR_COMPILER** compiler);
typedef void (*fn_yr_compiler_destroy)(YR_COMPILER* compiler);
typedef int (*fn_yr_compiler_add_file)(YR_COMPILER* compiler, void* file, const char* ns, const char* file_name);
typedef int (*fn_yr_compiler_get_rules)(YR_COMPILER* compiler, YR_RULES** rules);
typedef int (*fn_yr_rules_destroy)(YR_RULES* rules);

typedef int (*YR_CALLBACK_FUNC)(YR_SCAN_CONTEXT* context, int message, void* message_data, void* user_data);
typedef int (*fn_yr_rules_scan_mem)(YR_RULES* rules, const uint8_t* buffer, size_t buffer_size, int flags, YR_CALLBACK_FUNC callback, void* user_data, int timeout);
typedef int (*fn_yr_rules_scan_fd)(YR_RULES* rules, int fd, int flags, YR_CALLBACK_FUNC callback, void* user_data, int timeout);

#define CALLBACK_MSG_RULE_MATCHING 1

class YaraEngine::Impl {
public:
    void* libHandle{nullptr};
    YR_RULES* compiledRules{nullptr};
    std::map<std::string, std::map<std::string, std::string>> ruleMetadata;

    fn_yr_initialize init_fn{nullptr};
    fn_yr_finalize finalize_fn{nullptr};
    fn_yr_compiler_create comp_create_fn{nullptr};
    fn_yr_compiler_destroy comp_destroy_fn{nullptr};
    fn_yr_compiler_add_file comp_add_file_fn{nullptr};
    fn_yr_compiler_get_rules comp_get_rules_fn{nullptr};
    fn_yr_rules_destroy rules_destroy_fn{nullptr};
    fn_yr_rules_scan_mem rules_scan_mem_fn{nullptr};
    fn_yr_rules_scan_fd rules_scan_fd_fn{nullptr};

    Impl() {
        libHandle = dlopen("libyara.so.10", RTLD_LAZY);
        if (!libHandle) libHandle = dlopen("libyara.so", RTLD_LAZY);

        if (libHandle) {
            init_fn = (fn_yr_initialize)dlsym(libHandle, "yr_initialize");
            finalize_fn = (fn_yr_finalize)dlsym(libHandle, "yr_finalize");
            comp_create_fn = (fn_yr_compiler_create)dlsym(libHandle, "yr_compiler_create");
            comp_destroy_fn = (fn_yr_compiler_destroy)dlsym(libHandle, "yr_compiler_destroy");
            comp_add_file_fn = (fn_yr_compiler_add_file)dlsym(libHandle, "yr_compiler_add_file");
            comp_get_rules_fn = (fn_yr_compiler_get_rules)dlsym(libHandle, "yr_compiler_get_rules");
            rules_destroy_fn = (fn_yr_rules_destroy)dlsym(libHandle, "yr_rules_destroy");
            rules_scan_mem_fn = (fn_yr_rules_scan_mem)dlsym(libHandle, "yr_rules_scan_mem");
            rules_scan_fd_fn = (fn_yr_rules_scan_fd)dlsym(libHandle, "yr_rules_scan_fd");

            if (init_fn) init_fn();
        }
    }

    ~Impl() {
        if (compiledRules && rules_destroy_fn) {
            rules_destroy_fn(compiledRules);
            compiledRules = nullptr;
        }
        if (finalize_fn) finalize_fn();
        if (libHandle) {
            dlclose(libHandle);
            libHandle = nullptr;
        }
    }
};

YaraEngine::YaraEngine() : impl_(std::make_unique<Impl>()) {
    isLoaded_ = (impl_->libHandle != nullptr && impl_->rules_scan_mem_fn != nullptr);
}

YaraEngine::~YaraEngine() = default;

static int yaraScanCallback(YR_SCAN_CONTEXT* /*context*/, int message, void* message_data, void* user_data) {
    if (message == CALLBACK_MSG_RULE_MATCHING && message_data && user_data) {
        auto* matches = reinterpret_cast<std::vector<YaraMatch>*>(user_data);
        const uint8_t* base = reinterpret_cast<const uint8_t*>(message_data);

        // In YARA 4.x 64-bit on Linux, identifier is at offset 16, tags pointer at offset 24
        const char* identifier = *reinterpret_cast<const char* const*>(base + 16);
        const char* tags = *reinterpret_cast<const char* const*>(base + 24);

        YaraMatch match;
        if (identifier) {
            match.ruleName = identifier;
        }

        if (tags) {
            const char* tag = tags;
            while (*tag) {
                match.tags.push_back(tag);
                tag += strlen(tag) + 1;
            }
        }

        matches->push_back(match);
    }
    return 0; // CALLBACK_CONTINUE
}

static void parseRuleMetadataFile(
    const std::filesystem::path& path,
    std::map<std::string, std::map<std::string, std::string>>& outMeta
) {
    std::ifstream in(path);
    if (!in.is_open()) return;
    std::string line;
    std::string curRule;
    bool inMeta = false;
    while (std::getline(in, line)) {
        size_t p = line.find_first_not_of(" \t\r\n");
        if (p == std::string::npos) continue;
        std::string t = line.substr(p);
        if (t.rfind("rule ", 0) == 0) {
            std::istringstream iss(t.substr(5));
            iss >> curRule;
            size_t brace = curRule.find('{');
            if (brace != std::string::npos) curRule = curRule.substr(0, brace);
            size_t colon = curRule.find(':');
            if (colon != std::string::npos) curRule = curRule.substr(0, colon);
            inMeta = false;
        } else if (!curRule.empty() && t.rfind("meta:", 0) == 0) {
            inMeta = true;
        } else if (inMeta && (t.rfind("strings:", 0) == 0 || t.rfind("condition:", 0) == 0 || t[0] == '}')) {
            inMeta = false;
        } else if (inMeta) {
            size_t eq = t.find('=');
            if (eq != std::string::npos) {
                std::string k = t.substr(0, eq);
                std::string v = t.substr(eq + 1);
                auto trim = [](std::string& s) {
                    size_t a = s.find_first_not_of(" \t\r\n");
                    size_t b = s.find_last_not_of(" \t\r\n");
                    s = (a == std::string::npos) ? "" : s.substr(a, b - a + 1);
                };
                trim(k);
                trim(v);
                if (v.size() >= 2 && v.front() == '"' && v.back() == '"') {
                    v = v.substr(1, v.size() - 2);
                }
                if (!k.empty()) outMeta[curRule][k] = v;
            }
        }
    }
}

bool YaraEngine::initialize(const std::filesystem::path& rulesDir) {
    if (!isLoaded_) return false;

    if (!std::filesystem::exists(rulesDir) || !std::filesystem::is_directory(rulesDir)) {
        return false;
    }

    YR_COMPILER* compiler = nullptr;
    if (impl_->comp_create_fn(&compiler) != 0) {
        return false;
    }

    ruleCount_ = 0;
    impl_->ruleMetadata.clear();
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(rulesDir, ec)) {
        if (entry.is_regular_file(ec)) {
            std::string ext = entry.path().extension().string();
            if (ext == ".yar" || ext == ".yara") {
                parseRuleMetadataFile(entry.path(), impl_->ruleMetadata);
                FILE* f = fopen(entry.path().string().c_str(), "r");
                if (f) {
                    int errs = impl_->comp_add_file_fn(compiler, f, nullptr, entry.path().filename().string().c_str());
                    fclose(f);
                    if (errs == 0) {
                        ruleCount_++;
                    }
                }
            }
        }
    }

    if (impl_->compiledRules && impl_->rules_destroy_fn) {
        impl_->rules_destroy_fn(impl_->compiledRules);
        impl_->compiledRules = nullptr;
    }

    if (impl_->comp_get_rules_fn(compiler, &impl_->compiledRules) != 0) {
        impl_->comp_destroy_fn(compiler);
        return false;
    }

    impl_->comp_destroy_fn(compiler);
    return true;
}

bool YaraEngine::scanBuffer(const unsigned char* data, size_t length, std::vector<YaraMatch>& matches) {
    if (!isLoaded_ || !impl_->compiledRules || !data) return false;

    int flags = 0;
    int timeout = config::YARA_TIMEOUT_SECONDS;
    int res = impl_->rules_scan_mem_fn(
        impl_->compiledRules,
        data,
        length,
        flags,
        yaraScanCallback,
        &matches,
        timeout
    );
    std::unordered_set<std::string> seen;
    std::vector<YaraMatch> deduped;
    deduped.reserve(matches.size());
    for (auto& m : matches) {
        if (!seen.insert(m.ruleName).second) continue;
        auto it = impl_->ruleMetadata.find(m.ruleName);
        if (it != impl_->ruleMetadata.end()) {
            m.metadata = it->second;
        }
        deduped.push_back(std::move(m));
    }
    matches = std::move(deduped);
    return (res == 0);
}

bool YaraEngine::scanFd(int fd, std::vector<YaraMatch>& matches) {
    if (!isLoaded_ || !impl_->compiledRules || fd < 0 || !impl_->rules_scan_fd_fn) return false;
    int flags = 0;
    int timeout = config::YARA_TIMEOUT_SECONDS;
    int res = impl_->rules_scan_fd_fn(
        impl_->compiledRules,
        fd,
        flags,
        yaraScanCallback,
        &matches,
        timeout
    );
    std::unordered_set<std::string> seen;
    std::vector<YaraMatch> deduped;
    deduped.reserve(matches.size());
    for (auto& m : matches) {
        if (!seen.insert(m.ruleName).second) continue;
        auto it = impl_->ruleMetadata.find(m.ruleName);
        if (it != impl_->ruleMetadata.end()) {
            m.metadata = it->second;
        }
        deduped.push_back(std::move(m));
    }
    matches = std::move(deduped);
    return (res == 0);
}

bool YaraEngine::scanFile(const std::filesystem::path& path, std::vector<YaraMatch>& matches) {
    if (!isLoaded_ || !impl_->compiledRules) return false;
    if (impl_->rules_scan_fd_fn) {
        int fd = ::open(path.c_str(), O_RDONLY);
        if (fd >= 0) {
            bool ok = scanFd(fd, matches);
            ::close(fd);
            return ok;
        }
        return false;
    }
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) return false;
    file.seekg(0, std::ios::end);
    size_t size = file.tellg();
    file.seekg(0, std::ios::beg);
    if (size > config::MAX_ANALYSIS_FILE_SIZE) return false;
    std::vector<unsigned char> buffer(size);
    if (size > 0 && !file.read(reinterpret_cast<char*>(buffer.data()), size)) return false;
    return scanBuffer(buffer.data(), buffer.size(), matches);
}

} // namespace kestrel
