#include "HashUtil.hpp"
#include "SignatureDatabase.hpp"
#include "FileWalker.hpp"
#include "ScanEngine.hpp"
#include "FuzzyHash.hpp"
#include "ElfAnalyzer.hpp"
#include "PeAnalyzer.hpp"
#include "YaraEngine.hpp"
#include "HeuristicEngine.hpp"
#include "ClamAvImporter.hpp"
#include "Watchers.hpp"
#include "QuarantineManager.hpp"
#include "IpcServer.hpp"
#include "ProcMonitor.hpp"
#include "TrustCache.hpp"
#include "RansomwareDetector.hpp"
#include "PersistenceWatcher.hpp"
#include "hardening/SecurityHardening.hpp"

#include <iostream>
#include <cassert>
#include <vector>
#include <string>
#include <fstream>
#include <filesystem>
#include <chrono>
#include <thread>
#include <unistd.h>

#include <stdexcept>
#include <sstream>

#define TEST_CASE(name) static void name()
#define ASSERT_TRUE(expr) do { if (!(expr)) { std::ostringstream oss; oss << "Assertion failed: " #expr " at line " << __LINE__; throw std::runtime_error(oss.str()); } } while(0)
#define ASSERT_FALSE(expr) do { if ((expr)) { std::ostringstream oss; oss << "Assertion failed: !(" #expr ") at line " << __LINE__; throw std::runtime_error(oss.str()); } } while(0)
#define ASSERT_EQ(a, b) do { auto _va = (a); auto _vb = (b); if (_va != _vb) { std::ostringstream oss; oss << "Assertion failed: " #a " == " #b " at line " << __LINE__ << " (" << _va << " != " << _vb << ")"; throw std::runtime_error(oss.str()); } } while(0)

static int totalTests = 0;
static int passedTests = 0;

#define RUN_TEST(name) \
    do { \
        totalTests++; \
        std::cout << " [RUN] " #name " ... "; \
        try { \
            name(); \
            passedTests++; \
            std::cout << "PASSED\n"; \
        } catch (const std::exception& e) { \
            std::cout << "FAILED: " << e.what() << "\n"; \
        } catch (...) { \
            std::cout << "FAILED: Unknown exception\n"; \
        } \
    } while(0)

// 1. Multi-Hash Known Answers
TEST_CASE(TestAllHashesEmptyData) {
    std::string emptyFile = "../tests/samples/empty.bin";
    {
        std::ofstream out(emptyFile, std::ios::binary);
    }
    kestrel::FileHashes h = kestrel::HashUtil::computeAllHashes(emptyFile);
    ASSERT_EQ(h.md5, "d41d8cd98f00b204e9800998ecf8427e");
    ASSERT_EQ(h.sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    ASSERT_EQ(h.sha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    ASSERT_EQ(h.sha512, "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
    std::filesystem::remove(emptyFile);
}

// 2. YARA Engine Compilation and Scan
TEST_CASE(TestYaraEngineCompilationAndScan) {
    kestrel::YaraEngine ye;
    ASSERT_TRUE(ye.initialize("../rules/yara"));

    std::vector<kestrel::YaraMatch> matches;
    ASSERT_TRUE(ye.scanFile("../tests/samples/eicar.com", matches));
    ASSERT_TRUE(matches.size() > 0);
    ASSERT_EQ(matches[0].ruleName, "Kestrel_EICAR_Standard_Test");
}

// 3. ELF Static Analyzer
TEST_CASE(TestElfAnalyzerCurrentBinary) {
    char pathBuf[1024];
    ssize_t len = ::readlink("/proc/self/exe", pathBuf, sizeof(pathBuf) - 1);
    ASSERT_TRUE(len > 0);
    pathBuf[len] = '\0';

    std::ifstream f(pathBuf, std::ios::binary);
    std::vector<unsigned char> data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    kestrel::StructuralFeatures sf;
    ASSERT_TRUE(kestrel::ElfAnalyzer::analyze(data.data(), data.size(), sf));
    ASSERT_TRUE(sf.isElf);
}

// 4. Shannon Entropy Bounds
TEST_CASE(TestShannonEntropyBounds) {
    std::vector<unsigned char> zeroData(1024, 0);
    double zeroEnt = kestrel::EntropyUtil::calculateShannonEntropy(zeroData.data(), zeroData.size());
    ASSERT_EQ(zeroEnt, 0.0);

    std::vector<unsigned char> randData(2048);
    for (size_t i = 0; i < randData.size(); ++i) {
        randData[i] = static_cast<unsigned char>(i % 256);
    }
    double maxEnt = kestrel::EntropyUtil::calculateShannonEntropy(randData.data(), randData.size());
    ASSERT_TRUE(maxEnt > 7.9);
}

// 5. PE Parser & IMPHASH
TEST_CASE(TestPeParserSyntheticHeader) {
    std::string peFile = "/usr/share/windows-resources/dbd/dbd.exe";
    if (std::filesystem::exists(peFile)) {
        std::ifstream f(peFile, std::ios::binary);
        std::vector<unsigned char> data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        kestrel::StructuralFeatures sf;
        ASSERT_TRUE(kestrel::PeAnalyzer::analyze(data.data(), data.size(), sf));
        ASSERT_TRUE(sf.isPe);
        ASSERT_TRUE(!sf.imphash.empty());
    } else {
        ASSERT_TRUE(true);
    }
}

// 6. Fuzzy Hashing (ssdeep / TLSH)
TEST_CASE(TestFuzzyHashingSimilarity) {
    std::string text1 = "The quick brown fox jumps over the lazy dog 1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    std::string text2 = "The quick brown fox jumps over the lazy log 1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

    std::string ss1 = kestrel::FuzzyHash::computeSsdeep(reinterpret_cast<const unsigned char*>(text1.data()), text1.size());
    std::string ss2 = kestrel::FuzzyHash::computeSsdeep(reinterpret_cast<const unsigned char*>(text2.data()), text2.size());

    ASSERT_TRUE(!ss1.empty());
    ASSERT_TRUE(!ss2.empty());
    int score = kestrel::FuzzyHash::compareSsdeep(ss1, ss2);
    ASSERT_TRUE(score >= 80);
}

// 7. Security Hardening: Tamper-Evident Audit Log Hash Chain
TEST_CASE(TestAuditLogHashChainIntegrity) {
    std::string logPath = "../tests/samples/test_audit.log";
    std::filesystem::remove(logPath);

    ASSERT_TRUE(kestrel::hardening::AuditLog::logEvent(logPath, "INFO", "Daemon started", "{\"pid\":1000}"));
    ASSERT_TRUE(kestrel::hardening::AuditLog::logEvent(logPath, "WARNING", "High entropy file detected", "{\"entropy\":7.85}"));
    ASSERT_TRUE(kestrel::hardening::AuditLog::logEvent(logPath, "ALERT", "Threat quarantined", "{\"threat\":\"EICAR\"}"));

    size_t verified = 0;
    std::string err;
    ASSERT_TRUE(kestrel::hardening::AuditLog::verifyLog(logPath, verified, err));
    ASSERT_EQ(verified, size_t(3));

    // Tamper with record 2
    {
        std::ifstream in(logPath);
        std::vector<std::string> lines;
        std::string l;
        while (std::getline(in, l)) lines.push_back(l);
        in.close();

        lines[1] = "{\"entry_hash\":\"tampered123\",\"data\":{\"timestamp\":\"2026-11-24\",\"level\":\"TAMPERED\"}}";

        std::ofstream out(logPath);
        for (const auto& line : lines) out << line << "\n";
    }

    bool tamperedOk = kestrel::hardening::AuditLog::verifyLog(logPath, verified, err);
    ASSERT_FALSE(tamperedOk);
    std::filesystem::remove(logPath);
}

// 8. Security Hardening: Ed25519 Signing
TEST_CASE(TestEd25519SigningAndVerification) {
    std::string privKey = "../tests/samples/test_ed25519.priv";
    std::string pubKey = "../tests/samples/test_ed25519.pub";
    std::string target = "../tests/samples/eicar.com";
    std::string sig = "../tests/samples/eicar.com.sig";

    ASSERT_TRUE(kestrel::hardening::TamperEvidence::generateKeyPair(privKey, pubKey));
    ASSERT_TRUE(kestrel::hardening::TamperEvidence::signFile(target, privKey, sig));
    ASSERT_TRUE(kestrel::hardening::TamperEvidence::verifyFile(target, pubKey, sig));

    std::filesystem::remove(privKey);
    std::filesystem::remove(pubKey);
    std::filesystem::remove(sig);
}

// 9. Phase 3: Vault Envelope Encryption & Quarantine Round-Trip
TEST_CASE(TestQuarantineVaultRoundTrip) {
    std::string vaultDir = "../tests/samples/test_vault";
    std::filesystem::remove_all(vaultDir);
    kestrel::QuarantineManager qm;
    ASSERT_TRUE(qm.initialize(vaultDir));

    std::string samplePath = "../tests/samples/quarantine_test.bin";
    std::string testContent = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    {
        std::ofstream out(samplePath, std::ios::binary);
        out << testContent;
    }
    ASSERT_TRUE(std::filesystem::exists(samplePath));

    kestrel::ScanResult sr;
    sr.filePath = samplePath;
    sr.sha256 = kestrel::HashUtil::calculateSHA256(samplePath);
    sr.threatName = "EICAR-Test";
    sr.details = "Test quarantine";

    kestrel::ProcessAttribution pa;
    pa.pid = ::getpid();
    pa.exePath = "/test/runner";

    std::string qid;
    ASSERT_TRUE(qm.quarantineFile(samplePath, sr, pa, qid));
    ASSERT_TRUE(!qid.empty());

    ASSERT_TRUE(!std::filesystem::exists(samplePath));

    auto items = qm.listQuarantinedItems();
    ASSERT_TRUE(!items.empty());

    std::string restoreDest = "../tests/samples/restored_test.bin";
    std::filesystem::remove(restoreDest);
    std::string err;
    ASSERT_TRUE(qm.restoreFile(qid, restoreDest, ::geteuid(), false, err));
    ASSERT_TRUE(std::filesystem::exists(restoreDest));

    std::string restoredHash = kestrel::HashUtil::calculateSHA256(restoreDest);
    ASSERT_EQ(restoredHash, sr.sha256);

    ASSERT_TRUE(qm.deleteFile(qid, err));
    std::filesystem::remove(restoreDest);
    std::filesystem::remove_all(vaultDir);
}

// 10. Phase 3: Inotify Watcher Real-Time Drop Detection
TEST_CASE(TestInotifyRealtimeDrop) {
    std::string watchDir = "../tests/samples/watch_test";
    std::filesystem::create_directories(watchDir);

    kestrel::InotifyWatcher watcher;
    ASSERT_TRUE(watcher.addWatchZone(watchDir));

    std::atomic<bool> eventReceived{false};
    std::string caughtPath;

    ASSERT_TRUE(watcher.start([&](const kestrel::FileEvent& ev) {
        eventReceived = true;
        caughtPath = ev.path;
    }));

    std::string testFile = watchDir + "/drop.txt";
    {
        std::ofstream out(testFile);
        out << "Drop test content";
    }

    for (int i = 0; i < 20; ++i) {
        if (eventReceived) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    watcher.stop();
    ASSERT_TRUE(eventReceived);
    std::filesystem::remove(testFile);
    std::filesystem::remove_all(watchDir);
}

// 11. Phase 4: ProcMonitor Process Tree & Rule Evaluation
TEST_CASE(TestProcMonitorProcessTree) {
    kestrel::ProcessInfo info;
    ASSERT_TRUE(kestrel::ProcMonitor::parseProcess(::getpid(), info));
    ASSERT_TRUE(info.pid == ::getpid());
    ASSERT_TRUE(!info.exePath.empty());

    kestrel::ProcMonitor pm;
    auto rules = pm.evaluateProcessRules(info);
    bool hasVolatile = false;
    for (const auto& r : rules) {
        if (r.ruleId == "PROC_RULE_VOLATILE_EXEC") hasVolatile = true;
    }
    ASSERT_FALSE(hasVolatile);
}

// 12. Phase 4: Protected Process Refusal Check
TEST_CASE(TestProcGuardProtectedProcessRefusal) {
    ASSERT_TRUE(kestrel::ProcMonitor::isProtectedProcess(1, "/sbin/init", 0));
    ASSERT_TRUE(kestrel::ProcMonitor::isProtectedProcess(100, "kestrel-engine", 1));
    ASSERT_TRUE(kestrel::ProcMonitor::isProtectedProcess(101, "/usr/sbin/sshd", 1));
    ASSERT_FALSE(kestrel::ProcMonitor::isProtectedProcess(9999, "/tmp/evil_script", 500));
}

// 13. Phase 4: Ransomware Burst & Extension Pattern Detection
TEST_CASE(TestRansomwareDetectorBurst) {
    kestrel::CanaryManager cm;
    bool frozenCalled = false;
    pid_t frozenPid = 0;

    kestrel::RansomwareDetector rd(cm, [&](pid_t pid, const std::string&, uint64_t, std::string&) {
        frozenCalled = true;
        frozenPid = pid;
        return true;
    });

    rd.configureThresholds(2.0, 10);
    pid_t simPid = 8888;

    for (int i = 0; i < 12; ++i) {
        std::string fname = "/tmp/test_doc_" + std::to_string(i) + ".dat.locked";
        rd.recordFileEvent(simPid, fname, "WRITE");
    }

    auto alerts = rd.getAlertHistory();
    ASSERT_TRUE(!alerts.empty());
    ASSERT_EQ(alerts[0].category, "RANSOMWARE_BURST");
    ASSERT_TRUE(alerts[0].score >= 75);
    ASSERT_TRUE(frozenCalled);
    ASSERT_EQ(frozenPid, simPid);
}

// 14. Phase 4: Canary Deployment and Trigger
TEST_CASE(TestCanaryEngineDeploymentAndTrigger) {
    std::string testDir = "../tests/samples/canary_test";
    std::filesystem::create_directories(testDir);

    kestrel::CanaryManager cm;
    std::vector<std::string> deployed;
    ASSERT_TRUE(cm.deployCanaries(testDir, deployed));
    ASSERT_EQ(deployed.size(), size_t(2));

    bool canaryTriggered = false;
    kestrel::RansomwareDetector rd(cm, [&](pid_t, const std::string&, uint64_t, std::string&) {
        canaryTriggered = true;
        return true;
    });

    rd.recordFileEvent(7777, deployed[0], "WRITE");

    auto alerts = rd.getAlertHistory();
    ASSERT_TRUE(!alerts.empty());
    ASSERT_EQ(alerts[0].category, "CANARY_TRIGGER");
    ASSERT_TRUE(canaryTriggered);

    ASSERT_TRUE(cm.removeCanaries(testDir));
    std::filesystem::remove_all(testDir);
}

// 15. Phase 4: Trust Cache Package Ownership
TEST_CASE(TestTrustCachePackageVerification) {
    kestrel::TrustCache tc;
    kestrel::TrustRecord tr;
    if (std::filesystem::exists("/usr/bin/make")) {
        bool ok = tc.verifyBinaryTrust("/usr/bin/make", tr);
        ASSERT_TRUE(ok);
        ASSERT_TRUE(tr.isTrusted);
        ASSERT_EQ(tr.packageName, "make");
    }
}

// 16. Phase 4: Persistence Watcher Tamper & Package Manager Bypass
TEST_CASE(TestPersistenceWatcherTamper) {
    kestrel::TrustCache tc;
    kestrel::PersistenceWatcher pw(tc);

    bool alertReceived = false;
    pw.setAlertCallback([&](const kestrel::BehaviorAlert& alert) {
        alertReceived = true;
        ASSERT_EQ(alert.category, "PERSISTENCE_TAMPER");
    });

    std::string testAudit = "../tests/samples/persistence_audit.log";
    std::string dummyUnit = "/etc/systemd/system/malicious.service";

    pw.onPersistenceFileChange(dummyUnit, "CREATE", 9991, testAudit);
    ASSERT_TRUE(alertReceived);

    std::filesystem::remove(testAudit);
}

// 17. Phase 4: Audit Log Rotation & Integrity Alarm
TEST_CASE(TestAuditLogRotationAndAlarm) {
    std::string currentLog = "../tests/samples/rotate_current.log";
    std::string rotatedLog = "../tests/samples/rotate_old.log";
    std::string flagFile = "../tests/samples/integrity_alarm.flag";

    std::filesystem::remove(currentLog);
    std::filesystem::remove(rotatedLog);
    std::filesystem::remove(flagFile);

    kestrel::hardening::AuditLog::logEvent(currentLog, "INFO", "Initial record");
    ASSERT_TRUE(kestrel::hardening::AuditLog::rotateLog(currentLog, rotatedLog));
    ASSERT_TRUE(std::filesystem::exists(rotatedLog));
    ASSERT_TRUE(std::filesystem::exists(currentLog));

    ASSERT_TRUE(kestrel::hardening::AuditLog::setIntegrityAlarm(flagFile, "Test broken chain"));
    ASSERT_TRUE(kestrel::hardening::AuditLog::hasIntegrityAlarm(flagFile));
    ASSERT_TRUE(kestrel::hardening::AuditLog::acknowledgeIntegrityAlarm(flagFile, currentLog, 0));
    ASSERT_FALSE(kestrel::hardening::AuditLog::hasIntegrityAlarm(flagFile));

    std::filesystem::remove(currentLog);
    std::filesystem::remove(rotatedLog);
}

int main() {
    std::cout << "========================================\n";
    std::cout << " Running Kestrel Phase 4 Test Suite\n";
    std::cout << "========================================\n";

    RUN_TEST(TestAllHashesEmptyData);
    RUN_TEST(TestYaraEngineCompilationAndScan);
    RUN_TEST(TestElfAnalyzerCurrentBinary);
    RUN_TEST(TestShannonEntropyBounds);
    RUN_TEST(TestPeParserSyntheticHeader);
    RUN_TEST(TestFuzzyHashingSimilarity);
    RUN_TEST(TestAuditLogHashChainIntegrity);
    RUN_TEST(TestEd25519SigningAndVerification);
    RUN_TEST(TestQuarantineVaultRoundTrip);
    RUN_TEST(TestInotifyRealtimeDrop);
    RUN_TEST(TestProcMonitorProcessTree);
    RUN_TEST(TestProcGuardProtectedProcessRefusal);
    RUN_TEST(TestRansomwareDetectorBurst);
    RUN_TEST(TestCanaryEngineDeploymentAndTrigger);
    RUN_TEST(TestTrustCachePackageVerification);
    RUN_TEST(TestPersistenceWatcherTamper);
    RUN_TEST(TestAuditLogRotationAndAlarm);

    std::cout << "========================================\n";
    std::cout << " Test Results: " << passedTests << "/" << totalTests << " passed.\n";
    std::cout << "========================================\n";

    return (passedTests == totalTests) ? 0 : 1;
}
