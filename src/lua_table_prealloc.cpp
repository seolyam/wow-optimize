#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "crash_dumper.h"

extern "C" void Log(const char* fmt, ...);

// lua_createtable at 0x84E6E0 — creates tables with narr array slots
// and nrec hash slots. Most tables from {} start at (0,0) and grow
// through 7+ rehashes (0→1→2→4→8→16→32→64...). Pre-allocating
// nrec=8 skips the first 3 rehashes. Called millions of times.
// $/rl: each lua_State swap invalidates nothing (stateless hook).

typedef int (__cdecl *create_fn)(uintptr_t L, int narr, int nrec);
static create_fn orig_create = nullptr;
static volatile long g_boosted = 0;

static int __cdecl hook(uintptr_t L, int narr, int nrec)
{
    if (nrec < 4 && narr < 8) {
        narr = narr > 0 ? narr : 0;
        nrec = 8;
        _InterlockedIncrement(&g_boosted);
    }
    return orig_create(L, narr, nrec);
}

bool InstallLuaTablePrealloc()
{
    void* t = (void*)0x0084E6E0;
    if (MH_CreateHook(t, hook, (void**)&orig_create) != MH_OK) return false;
    MH_EnableHook(t);
    Log("[TablePrealloc] ACTIVE — boost nrec to 8 for small-table creation");
    CrashDumper::RegisterFeature("TablePrealloc");
    CrashDumper::FeatureSetActive("TablePrealloc", true);
    return true;
}
