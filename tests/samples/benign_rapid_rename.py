#!/usr/bin/env python3
import os
import sys
import time
import random

def main():
    target_dir = sys.argv[1] if len(sys.argv) > 1 else "/tmp/kestrel_burst_test"
    os.makedirs(target_dir, exist_ok=True)

    print(f"[rapid_rename] Spawning PID {os.getpid()} to simulate rapid file bursts in {target_dir}...")
    created_files = []

    # 1. Rapidly create 20 dummy files with random encrypted-like data
    for i in range(20):
        fname = os.path.join(target_dir, f"sample_doc_{i}.dat")
        with open(fname, "wb") as f:
            f.write(os.urandom(4096))
        created_files.append(fname)
        time.sleep(0.01)

    # 2. Rapidly rename them with .locked extension
    for fname in created_files:
        locked_name = fname + ".locked"
        try:
            os.rename(fname, locked_name)
        except Exception as e:
            print(f"[rapid_rename] Rename stopped or frozen: {e}")
            break
        time.sleep(0.01)

    print("[rapid_rename] Burst completed.")

if __name__ == "__main__":
    main()
