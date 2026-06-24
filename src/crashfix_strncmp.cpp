// ================================================================
// crashfix_strncmp.cpp — NULL guard for sub_76E760 strncmp wrapper
// ================================================================
// Crash: ACCESS_VIOLATION at 0x004180DC in strncmp(Str1, NULL, n).
// sub_76E760 at 0x0076E760 wraps strncmp but doesn't NULL-check
// its string arguments. The Sound_OutputDriverName CVar returns
// NULL for *(cvar+40) during sound init, causing the crash.
//
// Fix: Hook sub_76E760 and add NULL guards before calling strncmp.
// ================================================================

#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "crashfix_strncmp.h"

extern "C" void Log(const char* fmt, ...);

typedef int (__stdcall *StrncmpWrapper_t)(char* Str1, char* Str2, size_t MaxCount);
static StrncmpWrapper_t g_origStrncmpWrap = nullptr;

static int __stdcall Hooked_StrncmpWrapper(char* Str1, char* Str2, size_t MaxCount)
{
    if (!Str1 && !Str2) return 0;
    if (!Str1) return -1;
    if (!Str2) return 1;

    uintptr_t s1 = (uintptr_t)Str1;
    uintptr_t s2 = (uintptr_t)Str2;
    if (s1 < 0x10000 || s1 > 0xBFFF0000) return Str2 ? -1 : 0;
    if (s2 < 0x10000 || s2 > 0xBFFF0000) return Str1 ? 1 : 0;

    return g_origStrncmpWrap(Str1, Str2, MaxCount);
}

bool InstallCrashFix_strncmp()
{
    void* target = (void*)0x0076E760;
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B || p[2] != 0xEC) {
        Log("[CrashFixStrncmp] BAD PROLOGUE (got %02X %02X %02X)", p[0], p[1], p[2]);
        return false;
    }
    if (MH_CreateHook(target, (void*)Hooked_StrncmpWrapper, (void**)&g_origStrncmpWrap) != MH_OK) {
        Log("[CrashFixStrncmp] MH_CreateHook FAILED");
        return false;
    }
    if (MH_EnableHook(target) != MH_OK) {
        Log("[CrashFixStrncmp] MH_EnableHook FAILED");
        return false;
    }
    Log("[CrashFixStrncmp] ACTIVE — NULL guard on sub_76E760 strncmp wrapper");
    return true;
}
