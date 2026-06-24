#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "crash_dumper.h"
#include "lua_optimize.h"

extern "C" void Log(const char* fmt, ...);

// lua_createtable at 0x84E6E0 (IDA-verified):
//   int __cdecl lua_createtable(L, narr, nrec)
//   arg_0(L)=ebp+0x10, arg_4(narr)=ebp+0x14, arg_8(nrec)=ebp+0x18
// Boosts (0,0) tables to nrec=8 to skip 3 rehashes.
// Skips during loading screens (IsLoadingMode) to avoid GC pressure
// from bytecode pre-compiler and addon init temporary tables.

typedef int (__cdecl *create_fn)(uintptr_t L, int narr, int nrec);
static create_fn orig_create = nullptr;
static volatile long g_boosted = 0;

static int __cdecl hook(uintptr_t L, int narr, int nrec)
{
    if (nrec == 0 && narr == 0 && !LuaOpt::IsLoadingMode()) {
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
    Log("[TablePrealloc] ACTIVE — boost (0,0) to nrec=8 (skips during loading)");
    CrashDumper::RegisterFeature("TablePrealloc");
    CrashDumper::FeatureSetActive("TablePrealloc", true);
    return true;
}
