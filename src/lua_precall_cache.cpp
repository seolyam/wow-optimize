#include <windows.h>
#include <intrin.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "crash_dumper.h"

extern "C" void Log(const char* fmt, ...);

#define CACHE_SIZE  1024
#define CACHE_MASK  (CACHE_SIZE - 1)
#define TAINT_CELL   0x00D4139C

struct Entry { uintptr_t closure; int nups; uint64_t hits; };
static Entry g_cache[CACHE_SIZE];
static volatile long g_hits = 0;
static volatile long g_misses = 0;

typedef int(__cdecl *precall_t)(uintptr_t,uintptr_t,int,uint64_t,uint64_t*);
static precall_t orig = nullptr;

void PrecallCache_Invalidate() { memset(g_cache, 0, sizeof(g_cache)); }

static int __cdecl hook(uintptr_t L, uintptr_t tv, int nres, uint64_t tin, uint64_t* tout)
{
    uintptr_t obj = *(uintptr_t*)(tv + 0);
    if (*(int*)(tv + 8) != 6 || obj < 0x10000) return orig(L,tv,nres,tin,tout);
    if (*(unsigned char*)(obj + 10) & 1) return orig(L,tv,nres,tin,tout);

    uint32_t s = ((uint32_t)(obj >> 4) * 2654435761u) & CACHE_MASK;

    if (g_cache[s].closure == obj) {
        _InterlockedIncrement(&g_hits);
        g_cache[s].hits++;
        int nups = g_cache[s].nups;

        // Inline frame setup — replicates luaD_precall C-function path
        uintptr_t base = tv + 16;
        uintptr_t newtop = base + 16 * nups;

        if (*(uintptr_t*)(L + 0x20) <= newtop)
            return orig(L,tv,nres,tin,tout);  // stack grow: fallback

        for (uintptr_t p = *(uintptr_t*)(L + 0x0C); p < newtop; p += 16) {
            *(uint32_t*)(p + 8) = 0;
            *(uint32_t*)(p + 12) = *(uint32_t*)TAINT_CELL;
        }

        uintptr_t ci = *(uintptr_t*)(L + 0x18);
        uintptr_t eci = *(uintptr_t*)(L + 0x28);
        if (ci == eci) return orig(L,tv,nres,tin,tout);
        ci += 24;
        *(uintptr_t*)(L + 0x18) = ci;

        *(uintptr_t*)(ci + 0) = base;
        *(uintptr_t*)(ci + 4) = tv;
        *(uintptr_t*)(ci + 8) = newtop;
        *(uintptr_t*)(ci + 12) = *(uintptr_t*)(L + 0x1C);
        *(uint32_t*)(ci + 16) = nres;
        *(uint32_t*)(ci + 20) = 0;

        *(uintptr_t*)(L + 0x10) = base;
        *(uintptr_t*)(L + 0x0C) = newtop;
        return 0;  // C function: caller calls it
    }

    _InterlockedIncrement(&g_misses);
    g_cache[s].closure = obj;
    g_cache[s].nups = *(unsigned char*)(*(uintptr_t*)(obj + 24) + 79);
    g_cache[s].hits = 1;
    return orig(L,tv,nres,tin,tout);
}

bool InstallLuaPrecallCache() {
    void* t = (void*)0x00856550;
    if (MH_CreateHook(t, hook, (void**)&orig) != MH_OK) return false;
    MH_EnableHook(t);
    Log("[PrecallCache] ACTIVE — inline C dispatch cache (1024 entries)");
    CrashDumper::RegisterFeature("PrecallCache");
    CrashDumper::FeatureSetActive("PrecallCache", true);
    return true;
}
