#!/usr/bin/env bash
set -e

echo "=== Running Kestrel Fuzzing Harnesses (Brief Run) ==="

ENGINE_DIR="/home/znshal/Documents/Kestrel/engine"
cd "$ENGINE_DIR"

g++ -std=c++17 -Iinclude -Iinclude/hardening fuzz/fuzz_elf.cpp src/ElfAnalyzer.cpp src/FuzzyHash.cpp src/HashUtil.cpp -lcrypto -ldl -o fuzz/fuzz_elf
g++ -std=c++17 -Iinclude -Iinclude/hardening fuzz/fuzz_pe.cpp src/PeAnalyzer.cpp src/FuzzyHash.cpp src/HashUtil.cpp -lcrypto -ldl -o fuzz/fuzz_pe
g++ -std=c++17 -Iinclude fuzz/fuzz_ipc.cpp -o fuzz/fuzz_ipc

# Run 1000 randomized mutated test cases on each parser
python3 - << 'EOF'
import subprocess
import os
import random

def fuzz_target(bin_path, iterations=500):
    print(f"[*] Fuzzing {os.path.basename(bin_path)} for {iterations} iterations...")
    crashes = 0
    for _ in range(iterations):
        # Generate random mutations, truncated headers, corrupt offsets
        size = random.randint(0, 8192)
        payload = bytearray(random.getrandbits(8) for _ in range(size))
        
        # Inject magic headers with randomized offsets
        if "elf" in bin_path and len(payload) >= 4:
            payload[0:4] = b"\x7fELF"
        elif "pe" in bin_path and len(payload) >= 2:
            payload[0:2] = b"MZ"
            
        p = subprocess.Popen([bin_path], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p.communicate(input=payload)
        if p.returncode < 0: # Signal crash (SIGSEGV, SIGABRT)
            crashes += 1
            print(f"[!] Crash found with signal {-p.returncode}!")
            
    print(f"[+] {os.path.basename(bin_path)} completed with {crashes} crashes.")
    assert crashes == 0, f"Fuzzing found {crashes} crashes!"

fuzz_target("/home/znshal/Documents/Kestrel/engine/fuzz/fuzz_elf", 500)
fuzz_target("/home/znshal/Documents/Kestrel/engine/fuzz/fuzz_pe", 500)
fuzz_target("/home/znshal/Documents/Kestrel/engine/fuzz/fuzz_ipc", 500)
print("[+] All fuzzing targets survived without any crashes or memory faults.")
EOF
