#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include "MinHook.h"
#include "version.h"
#include "crashfix_fatalcondition.h"

extern "C" void Log(const char* fmt, ...);

// 1. sub_772AA0 - FatalCondition (assertion helper, noreturn)
typedef void (__cdecl *FatalCondition_fn)(const char* fmt, ...);
static FatalCondition_fn orig_FatalCondition = nullptr;

static void __declspec(noreturn) __cdecl Hooked_FatalCondition(const char* fmt, ...) {
    char buf[1024] = {0};
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    Log("[CrashFixFatal] CRITICAL ERROR #134 ASSERTION FIRED: %s", buf);

    // Call the original, which will terminate the process
    orig_FatalCondition("%s", buf);

    // In case original somehow returns, terminate ourselves
    ExitProcess(1);
}

// 2. sub_48B5F0 - FrameLookup
typedef int (__cdecl *FrameLookup_fn)(const char* name, int a2);
static FrameLookup_fn orig_FrameLookup = nullptr;

static int __cdecl Hooked_FrameLookup(const char* name, int a2) {
    int result = orig_FrameLookup(name, a2);
    Log("[FrameResolve] Name=%s, ID=%d -> Result=0x%08X", name, a2, result);
    return result;
}

// 3. sub_5F4C20 - GetFrameXMLVersion
typedef int (__cdecl *GetFrameXMLVersion_fn)();
static GetFrameXMLVersion_fn orig_GetFrameXMLVersion = nullptr;

static int __cdecl Hooked_GetFrameXMLVersion() {
    int res = orig_GetFrameXMLVersion();
    Log("[FrameXMLVersion] Current=%d", res);
    return res;
}

// 4. sub_5F4C10 - GetRequiredFrameXMLVersion
typedef int (__cdecl *GetRequiredFrameXMLVersion_fn)();
static GetRequiredFrameXMLVersion_fn orig_GetRequiredFrameXMLVersion = nullptr;

static int __cdecl Hooked_GetRequiredFrameXMLVersion() {
    int res = orig_GetRequiredFrameXMLVersion();
    Log("[FrameXMLVersion] Required=%d", res);
    return res;
}

// 5. sub_5F95D0 - GetLuaState
typedef void* (__cdecl *GetLuaState_fn)();
static GetLuaState_fn orig_GetLuaState = nullptr;

static void* __cdecl Hooked_GetLuaState() {
    void* res = orig_GetLuaState();
    Log("[FrameScriptGetState] L=0x%08X", (unsigned)(uintptr_t)res);
    return res;
}

bool InstallCrashFix_FatalCondition() {
    int ok = 0;

    // Install FatalCondition log hook
    if (MH_CreateHook((void*)0x00772AA0, (void*)Hooked_FatalCondition, (void**)&orig_FatalCondition) == MH_OK) {
        if (MH_EnableHook((void*)0x00772AA0) == MH_OK) {
            Log("[CrashFixFatal] Hooked FatalCondition @ 0x00772AA0");
            ok++;
        }
    }

    // Install FrameLookup log hook
    if (MH_CreateHook((void*)0x0048B5F0, (void*)Hooked_FrameLookup, (void**)&orig_FrameLookup) == MH_OK) {
        if (MH_EnableHook((void*)0x0048B5F0) == MH_OK) {
            Log("[CrashFixFatal] Hooked FrameLookup @ 0x0048B5F0");
            ok++;
        }
    }

    // Install GetFrameXMLVersion log hook
    if (MH_CreateHook((void*)0x005F4C20, (void*)Hooked_GetFrameXMLVersion, (void**)&orig_GetFrameXMLVersion) == MH_OK) {
        if (MH_EnableHook((void*)0x005F4C20) == MH_OK) {
            Log("[CrashFixFatal] Hooked GetFrameXMLVersion @ 0x005F4C20");
            ok++;
        }
    }

    // Install GetRequiredFrameXMLVersion log hook
    if (MH_CreateHook((void*)0x005F4C10, (void*)Hooked_GetRequiredFrameXMLVersion, (void**)&orig_GetRequiredFrameXMLVersion) == MH_OK) {
        if (MH_EnableHook((void*)0x005F4C10) == MH_OK) {
            Log("[CrashFixFatal] Hooked GetRequiredFrameXMLVersion @ 0x005F4C10");
            ok++;
        }
    }

    // Install GetLuaState log hook
    if (MH_CreateHook((void*)0x005F95D0, (void*)Hooked_GetLuaState, (void**)&orig_GetLuaState) == MH_OK) {
        if (MH_EnableHook((void*)0x005F95D0) == MH_OK) {
            Log("[CrashFixFatal] Hooked GetLuaState @ 0x005F95D0");
            ok++;
        }
    }

    Log("[CrashFixFatal] %d/5 logging and diagnostic hooks installed", ok);
    return ok > 0;
}
