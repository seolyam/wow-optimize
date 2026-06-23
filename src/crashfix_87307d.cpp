// ================================================================
// crashfix_87307d.cpp — Fix NULL deref in sub_873060 at 0x0087307D
// ================================================================
// Crash: ACCESS_VIOLATION at 0x0087307D reading 0x00000030
//
// Root cause: sub_873060 accesses dword_D43024 + a1*4 + 0x2C
// without checking if dword_D43024 is NULL. During early render
// init, the flag dword_D43020 is TRUE (device flagged as ready)
// but dword_D43024 hasn't been set yet (race condition).
//
// Fix: Hook the function and add a NULL guard. If dword_D43024
// is NULL, the function returns immediately (render state setup
// skipped — safe since the device isn't ready yet anyway).
// ================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "crashfix_87307d.h"

extern "C" void Log(const char* fmt, ...);

// Global pointers that sub_873060 reads
static uint32_t* const D43020 = (uint32_t*)0x00D43020; // device-ready flag
static uint32_t* const D43024 = (uint32_t*)0x00D43024; // device state pointer

// Original function
typedef int (__cdecl *Sub873060_t)(int a1, int a2);
static Sub873060_t g_orig873060 = nullptr;

static int __cdecl Hooked_873060(int a1, int a2)
{
    // NULL guard: if dword_D43024 is not initialized yet,
    // skip the render state setup entirely. The device isn't
    // ready, so there's nothing to configure.
    if (!*D43024) {
        return 0; // return value doesn't matter — callers ignore it
    }

    return g_orig873060(a1, a2);
}

bool InstallCrashFix_87307D()
{
    void* target = (void*)0x00873060;
    unsigned char* p = (unsigned char*)target;

    // Verify prologue: push ebp; mov ebp, esp
    if (p[0] != 0x55 || p[1] != 0x8B || p[2] != 0xEC) {
        Log("[CrashFix87307D] BAD PROLOGUE at 0x%08X (got %02X %02X %02X)",
            (uintptr_t)target, p[0], p[1], p[2]);
        return false;
    }

    // Use direct MH_CreateHook (not WO_EnableHook) since this must
    // be active IMMEDIATELY — no batching, no queue delay.
    if (MH_CreateHook(target, (void*)Hooked_873060, (void**)&g_orig873060) != MH_OK) {
        Log("[CrashFix87307D] MH_CreateHook FAILED");
        return false;
    }
    if (MH_EnableHook(target) != MH_OK) {
        Log("[CrashFix87307D] MH_EnableHook FAILED");
        return false;
    }

    Log("[CrashFix87307D] ACTIVE — NULL guard on dword_D43024 at sub_873060");
    return true;
}
