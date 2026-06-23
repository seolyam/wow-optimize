import os
import shutil
import subprocess
import re

VERSION_H_PATH = os.path.abspath("src/version.h")
BACKUP_PATH = os.path.abspath("src/version.h.bak")
BISECT_DIR = os.path.abspath("bisect_builds")
BUILD_DIR = os.path.abspath("build")

variants = {
    "1_all_enabled_diagnostic": {
        "TEST_DISABLE_RAWGET_INLINE": 0,
        "TEST_DISABLE_RAWGETI_INLINE": 0,
        "TEST_DISABLE_GETSTR_INLINE": 0,
        "TEST_DISABLE_LUA_STACK_FAST": 0,
        "TEST_DISABLE_LUA_NUMCONV_FAST": 0,
    },
    "2_baseline_all_disabled": {
        "TEST_DISABLE_RAWGET_INLINE": 1,
        "TEST_DISABLE_RAWGETI_INLINE": 1,
        "TEST_DISABLE_GETSTR_INLINE": 1,
        "TEST_DISABLE_LUA_STACK_FAST": 1,
        "TEST_DISABLE_LUA_NUMCONV_FAST": 1,
    },
    "3_only_rawget_disabled": {
        "TEST_DISABLE_RAWGET_INLINE": 1,
        "TEST_DISABLE_RAWGETI_INLINE": 0,
        "TEST_DISABLE_GETSTR_INLINE": 0,
        "TEST_DISABLE_LUA_STACK_FAST": 0,
        "TEST_DISABLE_LUA_NUMCONV_FAST": 0,
    },
    "4_only_rawgeti_disabled": {
        "TEST_DISABLE_RAWGET_INLINE": 0,
        "TEST_DISABLE_RAWGETI_INLINE": 1,
        "TEST_DISABLE_GETSTR_INLINE": 0,
        "TEST_DISABLE_LUA_STACK_FAST": 0,
        "TEST_DISABLE_LUA_NUMCONV_FAST": 0,
    },
    "5_only_getstr_disabled": {
        "TEST_DISABLE_RAWGET_INLINE": 0,
        "TEST_DISABLE_RAWGETI_INLINE": 0,
        "TEST_DISABLE_GETSTR_INLINE": 1,
        "TEST_DISABLE_LUA_STACK_FAST": 0,
        "TEST_DISABLE_LUA_NUMCONV_FAST": 0,
    },
    "6_only_stack_fast_disabled": {
        "TEST_DISABLE_RAWGET_INLINE": 0,
        "TEST_DISABLE_RAWGETI_INLINE": 0,
        "TEST_DISABLE_GETSTR_INLINE": 0,
        "TEST_DISABLE_LUA_STACK_FAST": 1,
        "TEST_DISABLE_LUA_NUMCONV_FAST": 0,
    },
    "7_only_numconv_disabled": {
        "TEST_DISABLE_RAWGET_INLINE": 0,
        "TEST_DISABLE_RAWGETI_INLINE": 0,
        "TEST_DISABLE_GETSTR_INLINE": 0,
        "TEST_DISABLE_LUA_STACK_FAST": 0,
        "TEST_DISABLE_LUA_NUMCONV_FAST": 1,
    }
}

def backup_version_h():
    print(f"Creating backup of version.h to {BACKUP_PATH}...")
    shutil.copyfile(VERSION_H_PATH, BACKUP_PATH)

def restore_version_h():
    if os.path.exists(BACKUP_PATH):
        print(f"Restoring version.h from backup...")
        shutil.copyfile(BACKUP_PATH, VERSION_H_PATH)
        os.remove(BACKUP_PATH)

def apply_variant_config(config):
    with open(BACKUP_PATH, "r", encoding="utf-8") as f:
        content = f.read()
    
    for flag, val in config.items():
        pattern = rf"#define\s+{flag}\s+\d+"
        replacement = f"#define {flag}         {val}"
        if re.search(pattern, content):
            content = re.sub(pattern, replacement, content)
        else:
            content += f"\n#define {flag}         {val}\n"
            
    with open(VERSION_H_PATH, "w", encoding="utf-8") as f:
        f.write(content)

def build_project():
    print("Running CMake build...")
    res = subprocess.run(["cmake", "--build", "build", "--config", "Release"], capture_output=True, text=True)
    if res.returncode != 0:
        print("Build failed!")
        print(res.stderr)
        return False
    return True

def copy_binaries(variant_name):
    dest_dir = os.path.join(BISECT_DIR, variant_name)
    os.makedirs(dest_dir, exist_ok=True)
    
    src_dll = os.path.join(BUILD_DIR, "Release", "wow_optimize.dll")
    src_proxy = os.path.join(BUILD_DIR, "Release", "version.dll")
    
    shutil.copy(src_dll, os.path.join(dest_dir, "wow_optimize.dll"))
    shutil.copy(src_proxy, os.path.join(dest_dir, "version.dll"))
    print(f"Copied binaries to {dest_dir}")

def main():
    if not os.path.exists(VERSION_H_PATH):
        print("ERROR: version.h not found. Run from project root.")
        return
        
    backup_version_h()
    
    try:
        if os.path.exists(BISECT_DIR):
            shutil.rmtree(BISECT_DIR)
        os.makedirs(BISECT_DIR, exist_ok=True)
        
        for name, config in variants.items():
            print("\n" + "="*50)
            print(f"Building variant: {name}")
            print("="*50)
            
            apply_variant_config(config)
            if build_project():
                copy_binaries(name)
            else:
                print(f"ERROR: Build failed for variant {name}")
                break
    finally:
        restore_version_h()
        print("\nBisection builds complete!")

if __name__ == "__main__":
    main()
