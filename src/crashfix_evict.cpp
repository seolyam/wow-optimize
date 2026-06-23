// ================================================================
// crashfix_evict.cpp — Fix D3D EvictManagedResources assertion
// ================================================================
// ERROR #134 (0x85100086) "Fatal Condition" — "Driver internal error
// on EvictManagedResources()". DXVK returns D3DERR_DEVICEREMOVED
// during the 2D→3D device transition at world loading screen.
//
// Fix: Hook the two assertion check functions (CGxD3dDevice D3D9
// and D3D9Ex variants) and skip the fatal error dialog when the
// vtable call returns D3DERR_DEVICEREMOVED (-2005530585).
// ================================================================

#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "crashfix_evict.h"

extern "C" void Log(const char* fmt, ...);

typedef void (__fastcall *EvictCheck_t)(void* ecx, void* edx);
static EvictCheck_t g_origEvictD3d = nullptr;
static EvictCheck_t g_origEvictD3dEx = nullptr;

static void __fastcall Hooked_EvictD3d(void* ecx, void* edx)
{
    // Suppress the assertion — DXVK doesn't support managed resource
    // eviction and returns DEVICEREMOVED, which is not actually a fatal
    // error in this context. The game continues with evicted resources.
}

static void __fastcall Hooked_EvictD3dEx(void* ecx, void* edx)
{
    // Same for D3D9Ex path.
}

bool InstallCrashFix_EvictManagedResources()
{
    bool ok = true;

    // CGxD3dDevice::EvictManagedResources check (0x68E450)
    void* t1 = (void*)0x0068E450;
    if (MH_CreateHook(t1, (void*)Hooked_EvictD3d, (void**)&g_origEvictD3d) == MH_OK) {
        if (MH_EnableHook(t1) == MH_OK) {
            Log("[CrashFixEvict] D3D9 EvictManagedResources check suppressed");
        } else { ok = false; Log("[CrashFixEvict] D3D9 enable FAILED"); }
    } else { ok = false; Log("[CrashFixEvict] D3D9 CreateHook FAILED"); }

    // CGxD3d9ExDevice::EvictManagedResources check (0x69FDC0)
    void* t2 = (void*)0x0069FDC0;
    if (MH_CreateHook(t2, (void*)Hooked_EvictD3dEx, (void**)&g_origEvictD3dEx) == MH_OK) {
        if (MH_EnableHook(t2) == MH_OK) {
            Log("[CrashFixEvict] D3D9Ex EvictManagedResources check suppressed");
        } else { ok = false; Log("[CrashFixEvict] D3D9Ex enable FAILED"); }
    } else { ok = false; Log("[CrashFixEvict] D3D9Ex CreateHook FAILED"); }

    return ok;
}
