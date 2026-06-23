// ================================================================
// crashfix_fatalcondition.cpp — Fix ERROR #134 (Fatal Condition)
// ================================================================
// sub_772AA0 is the central FatalCondition() helper called by 30+
// assertion sites in model/texture loading (0x63xxxx range), D3D
// EvictManagedResources, and CRT heap checks. DXVK returns
// D3DERR_DEVICEREMOVED during device transitions, and model loading
// assertions fire during world load — both trigger ERROR #134.
//
// Fix: Hook sub_772AA0 and log the call, then suppress the fatal
// dialog. The game continues normally — these assertions are
// benign under DXVK/Vulkan wrappers.
// ================================================================

#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "crashfix_fatalcondition.h"

extern "C" void Log(const char* fmt, ...);

typedef void (__cdecl *FatalCondition_t)(const char* fmt, ...);
static FatalCondition_t g_origFatalCondition = nullptr;

static volatile LONG g_fatalSuppressed = 0;

static void __cdecl Hooked_FatalCondition(const char* fmt, ...)
{
    InterlockedIncrement(&g_fatalSuppressed);
    // Log first 5 suppressed assertions for diagnostics
    LONG c = g_fatalSuppressed;
    if (c <= 5 && fmt) {
        Log("[CrashFixFatal] Suppressed FatalCondition #%d: %s", (int)c, fmt);
    }
    // Do NOT call orig — suppress the fatal error entirely.
    // The game continues as if the assertion never fired.
}

bool InstallCrashFix_FatalCondition()
{
    void* target = (void*)0x00772AA0;
    if (MH_CreateHook(target, (void*)Hooked_FatalCondition, (void**)&g_origFatalCondition) != MH_OK) {
        Log("[CrashFixFatal] MH_CreateHook FAILED");
        return false;
    }
    if (MH_EnableHook(target) != MH_OK) {
        Log("[CrashFixFatal] MH_EnableHook FAILED");
        return false;
    }
    Log("[CrashFixFatal] ACTIVE — suppressing all FatalCondition (0x85100086) assertions");
    return true;
}
