#include "lua_objlen_inline.h"
#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "crash_dumper.h"

extern "C" void Log(const char* fmt, ...);

static volatile long g_objlenCalls = 0;
static volatile long g_objlenFast  = 0;

static const uint32_t TAINT_CELL = 0x00D4139C;

#define LUA_TNUMBER           3
#define LUA_TSTRING           4
#define LUA_TTABLE            5
#define LUA_TUSERDATA         7

#define NIL_OBJECT 0x00A46F78

static inline bool IsTeardownState() {
    uintptr_t gL = *(uintptr_t*)0x00D3F78C;
    return (gL < 0x10000);
}

static __forceinline bool IsValidPtr(uintptr_t p) {
    return p > 0x10000;  // /3GB compatible: no upper bound
}

static __forceinline uintptr_t ResolveTValue(uintptr_t L, int idx, bool* deferToOrig) {
    *deferToOrig = false;
    if (idx > 0) {
        uintptr_t base = *(uintptr_t*)(L + 0x10);
        if (!IsValidPtr(base)) return 0;
        uintptr_t tv = base + (uintptr_t)(idx - 1) * 16;
        uintptr_t top = *(uintptr_t*)(L + 0x0C);
        if (tv >= top) return 0;
        return tv;
    }
    if (idx > -10000) {
        uintptr_t top = *(uintptr_t*)(L + 0x0C);
        if (!IsValidPtr(top)) return 0;
        uintptr_t tv = top + (uintptr_t)idx * 16;
        uintptr_t base = *(uintptr_t*)(L + 0x10);
        if (tv < base) return 0;
        return tv;
    }
    *deferToOrig = true;
    return 0;
}

typedef int (__cdecl *lua_objlen_fn)(uintptr_t L, int idx);
static lua_objlen_fn orig_objlen = nullptr;

// Real lua_objlen at 0x0084E150 (verified in IDA).
// Returns length/size of table, string, or userdata directly in EAX.
// Does NOT push to the Lua stack!
static int __cdecl Hooked_ObjLen(uintptr_t L, int idx) {
    ++g_objlenCalls;
    __try {
        if (IsTeardownState()) goto fallback;

        bool defer = false;
        uintptr_t tv = ResolveTValue(L, idx, &defer);
        if (!defer && tv && tv != NIL_OBJECT) {
            int tt = *(int*)(tv + 8);
            if (tt == LUA_TNUMBER) {
                if (IsValidPtr(L)) {
                    typedef int (__cdecl *luaV_tostring_fn)(uintptr_t, uintptr_t);
                    int ok = ((luaV_tostring_fn)0x00856EA0)(L, tv);
                    if (ok) {
                        uintptr_t gc = *(uintptr_t*)(tv + 0);
                        if (IsValidPtr(gc)) {
                            ++g_objlenFast;
                            return (int)*(uint32_t*)(gc + 16);
                        }
                    }
                    // Conversion failed - return 0 like the engine
                    ++g_objlenFast;
                    return 0;
                }
            } else if (tt == LUA_TSTRING) {
                uintptr_t gc = *(uintptr_t*)(tv + 0);
                if (IsValidPtr(gc)) {
                    ++g_objlenFast;
                    return (int)*(uint32_t*)(gc + 16);
                }
            } else if (tt == LUA_TUSERDATA) {
                uintptr_t gc = *(uintptr_t*)(tv + 0);
                if (IsValidPtr(gc)) {
                    ++g_objlenFast;
                    return (int)*(uint32_t*)(gc + 20);
                }
            } else if (tt == LUA_TTABLE) {
                uintptr_t gc = *(uintptr_t*)(tv + 0);
                if (IsValidPtr(gc)) {
                    ++g_objlenFast;
                    // Call luaH_getn directly (0x0085C690)
                    typedef unsigned int (__cdecl *luaH_getn_fn)(uintptr_t);
                    return (int)((luaH_getn_fn)0x0085C690)(gc);
                }
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}

fallback:
    return orig_objlen(L, idx);
}

bool InstallLuaObjLenInline() {
    void* target = (void*)0x0084E150;
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B) {
        Log("[LuaObjLen] BAD PROLOGUE at 0x%08X", (uintptr_t)target);
        return false;
    }
    if (MH_CreateHook(target, (void*)Hooked_ObjLen, (void**)&orig_objlen) != MH_OK) {
        Log("[LuaObjLen] MH_CreateHook FAILED");
        return false;
    }
    if (MH_EnableHook(target) != MH_OK) {
        Log("[LuaObjLen] MH_EnableHook FAILED");
        return false;
    }
    Log("[LuaObjLen] ACTIVE: inline lua_objlen (0x84E150)");
    CrashDumper::RegisterFeature("LuaObjLen");
    CrashDumper::FeatureSetActive("LuaObjLen", true);
    return true;
}

void UninstallLuaObjLenInline() {
    MH_DisableHook((void*)0x0084E150);
    MH_RemoveHook((void*)0x0084E150);
    CrashDumper::FeatureSetActive("LuaObjLen", false);
    LONG64 total = g_objlenCalls;
    LONG64 fast  = g_objlenFast;
    if (total > 0) {
        Log("[LuaObjLen] Stats: %lld calls, %lld inline (%.1f%%)",
            (long long)total, (long long)fast,
            100.0 * (double)fast / (double)total);
    }
}