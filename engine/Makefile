CXX ?= g++
HARDENING_FLAGS = -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -fstack-clash-protection -fcf-protection -Wall -Wextra -Wformat -Wformat-security
TEST_DEF ?= -DKESTREL_TEST_BUILD
CXXFLAGS ?= -std=c++17 -O2 $(HARDENING_FLAGS) $(TEST_DEF) -Iinclude -Iinclude/hardening
LDFLAGS ?= -pie -Wl,-z,relro,-z,now -lcrypto -ldl -lpthread -lz

CORE_SRCS = src/HashUtil.cpp \
            src/SignatureDatabase.cpp \
            src/FileWalker.cpp \
            src/ScanEngine.cpp \
            src/FuzzyHash.cpp \
            src/ElfAnalyzer.cpp \
            src/PeAnalyzer.cpp \
            src/YaraEngine.cpp \
            src/HeuristicEngine.cpp \
            src/ClamAvImporter.cpp \
            src/Watchers.cpp \
            src/QuarantineManager.cpp \
            src/IpcServer.cpp \
            src/ProcMonitor.cpp \
            src/TrustCache.cpp \
            src/RansomwareDetector.cpp \
            src/PersistenceWatcher.cpp \
            src/ProvenanceResolver.cpp \
            src/RealtimePipeline.cpp \
            src/hardening/SecurityHardening.cpp \
            src/docmedia/FormatRouter.cpp \
            src/docmedia/ImageAnalyzer.cpp \
            src/docmedia/PdfAnalyzer.cpp \
            src/docmedia/OfficeAnalyzer.cpp \
            src/docmedia/ArchiveScriptAnalyzer.cpp \
            src/docmedia/DocMediaAnalyzer.cpp

OBJS = $(CORE_SRCS:.cpp=.o)

TARGETS = kestrel-scan test-suite kestrel-sign kestrel-verify-log kestrel-scanworker kestrel-netguard kestrel-procguard kestrel-engine

all: $(TARGETS)

kestrel-scan: $(OBJS) src/main.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

test-suite: $(OBJS) ../tests/cpp/test_main.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

kestrel-sign: $(OBJS) src/hardening/kestrel-sign.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

kestrel-verify-log: $(OBJS) src/hardening/kestrel-verify-log.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

kestrel-scanworker: $(OBJS) src/kestrel-scanworker.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

kestrel-netguard: src/kestrel-netguard.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

kestrel-procguard: $(OBJS) src/kestrel-procguard.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

kestrel-engine: $(OBJS) src/kestrel-engine.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

src/%.o: src/%.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

src/hardening/%.o: src/hardening/%.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

src/docmedia/%.o: src/docmedia/%.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

../tests/cpp/test_main.o: ../tests/cpp/test_main.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

release: clean
	$(MAKE) TEST_DEF= all
	strip kestrel-scan kestrel-sign kestrel-verify-log kestrel-scanworker kestrel-netguard kestrel-procguard kestrel-engine

clean:
	rm -f src/*.o src/hardening/*.o src/docmedia/*.o ../tests/cpp/*.o $(TARGETS)

.PHONY: all clean release
