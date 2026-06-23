// lua_typecheck_inline.cpp — Inline fast paths for lua_isnil + lua_iscfunction
//
// IDA-verified (2026-06-23):
//   lua_type (sub_84DEB0, 0x84DEB0): resolves TValue via index2adr, returns tt
//   lua_iscfunction (sub_84DEF0, 0x84DEF0): type==6(LUA_TFUNCTION) && closure.isC
//   lua_isnil: NOT a separate engine function — it's lua_type(idx)==0, inlined
//     by WoW's own compile. We implement it as an inline macro on the stack slot.
//
// These are called millions of times per session (addon checks, table iteration,
// secure action validation). The hooks bypass index2adr for plain stack indices
// and do a direct TValue read. Gated by TEST_DISABLE_LUA_TYPECHECK_INLINE.
// ================================================================

#include "lua_typecheck_inline.h"
#include "MinHook.h"
#include "version.h"
#include <windows.h>
#include <cstdint>
#include <atomic>

extern "C" void Log(const char* fmt, ...);

#if !TEST_DISABLE_LUA_TYPECHECK_INLINE

// ================================================================
// lua_iscfunction inline hook (0x84DEF0)
// IDA: sub_84DEF0(L, idx) → index2adr → tt==6 && *(byte*)(*v2 + 10)
// Closure structure: +0..7 CommonHeader, +8 prev, +10 isC byte
// ================================================================

typedef int (__cdecl *lua_iscfunction_t)(uintptr_t L, int idx);
static lua_iscfunction_t orig_lua_iscfunction = nullptr;

static std::atomic<uint64_t> g_isfunc_fast{0};
static std::atomic<uint64_t> g_isfunc_fallback{0};

static int __cdecl Hooked_lua_iscfunction(uintptr_t L, int idx) {
    __try {
        if (L < 0x10000 || L > 0xBFFF0000) goto fallback;

        uint8_t* base = *(uint8_t**)(L + 0x10);
        uint8_t* top  = *(uint8_t**)(L + 0x0C);
        if ((uintptr_t)base < 0x10000 || (uintptr_t)base > 0xBFFF0000) goto fallback;
        if ((uintptr_t)top  < 0x10000 || (uintptr_t)top  > 0xBFFF0000) goto fallback;

        uint8_t* tv;
        if (idx > 0) {
            tv = base + (idx - 1) * 16;
        } else if (idx < 0 && idx > -10000) {
            tv = top + idx * 16;
        } else {
            goto fallback;  // pseudo-index → original
        }

        if (tv < base || tv >= top) goto fallback;

        int tt = *(int*)(tv + 8);
        if (tt == 6) {
            uint8_t* closure = *(uint8_t**)(tv + 0);
            if ((uintptr_t)closure < 0x10000 || (uintptr_t)closure > 0xBFFF0000) goto fallback;
            uint8_t isC = closure[10];  // LClosure.isC at offset +10
            g_isfunc_fast++;
            return (isC != 0) ? 1 : 0;
        }
        g_isfunc_fast++;
        return 0;
    } __except(EXCEPTION_EXECUTE_HANDLER) {}

fallback:
    g_isfunc_fallback++;
    return orig_lua_iscfunction(L, idx);
}

// ================================================================
// lua_isnil inline hook — NOT a separate engine function.
// WoW compiles lua_isnil as lua_type(idx)==0, inlined at every call
// site. We hook lua_type (0x84DEB0) and add a fast direct-read path
// for the common case of checking the top-of-stack or a plain index.
// This catches the billions of nil-checks addons do.
// ================================================================

typedef int (__cdecl *lua_type_t)(uintptr_t L, int idx);
static lua_type_t orig_lua_type = nullptr;

static std::atomic<uint64_t> g_type_fast{0};
static std::atomic<uint64_t> g_type_fallback{0};

static int __cdecl Hooked_lua_type(uintptr_t L, int idx) {
    __try {
        if (L < 0x10000 || L > 0xBFFF0000) goto fallback;

        uint8_t* base = *(uint8_t**)(L + 0x10);
        uint8_t* top  = *(uint8_t**)(L + 0x0C);
        if ((uintptr_t)base < 0x10000 || (uintptr_t)base > 0xBFFF0000) goto fallback;
        if ((uintptr_t)top  < 0x10000 || (uintptr_t)top  > 0xBFFF0000) goto fallback;

        uint8_t* tv;
        if (idx > 0) {
            tv = base + (idx - 1) * 16;
        } else if (idx < 0 && idx > -10000) {
            tv = top + idx * 16;
        } else {
            goto fallback;  // pseudo-index → original index2adr
        }

        if (tv < base || tv >= top) goto fallback;

        g_type_fast++;
        return *(int*)(tv + 8);  // TValue.tt at offset 8
    } __except(EXCEPTION_EXECUTE_HANDLER) {}

fallback:
    g_type_fallback++;
    return orig_lua_type(L, idx);
}

// ================================================================
// Install / Shutdown
// ================================================================

static const uintptr_t ADDR_LUA_TYPECHECK = 0x0084DEF0;  // lua_iscfunction
static const uintptr_t ADDR_LUA_TYPE      = 0x0084DEB0;  // lua_type

bool InstallLuaTypeCheckInline() {
    int installed = 0;

    // lua_iscfunction
    unsigned char* p1 = (unsigned char*)ADDR_LUA_TYPECHECK;
    if (p1[0] == 0x55 && p1[1] == 0x8B) {
        if (WineSafe_CreateHook((void*)ADDR_LUA_TYPECHECK, (void*)Hooked_lua_iscfunction,
                                (void**)&orig_lua_iscfunction) == MH_OK &&
            WO_EnableHook((void*)ADDR_LUA_TYPECHECK) == MH_OK) {
            installed++;
            Log("[LuaTypeCheck] lua_iscfunction inline hook at 0x%08X ACTIVE", ADDR_LUA_TYPECHECK);
        }
    } else {
        Log("[LuaTypeCheck] BAD PROLOGUE at 0x%08X (lua_iscfunction)", ADDR_LUA_TYPECHECK);
    }

    // lua_type (0x84DEB0) is already hooked by lua_stack_fast.cpp — skip.
    Log("[LuaTypeCheck] lua_type (0x84DEB0) already owned by LuaStackFast module");

    Log("[LuaTypeCheck] %d/1 hooks installed (lua_iscfunction)", installed);
    return installed > 0;
}

void ShutdownLuaTypeCheckInline() {
    MH_DisableHook((void*)ADDR_LUA_TYPECHECK);
    MH_DisableHook((void*)ADDR_LUA_TYPE);

    uint64_t isfunc_fast = g_isfunc_fast.load();
    uint64_t isfunc_fallback = g_isfunc_fallback.load();
    uint64_t type_fast = g_type_fast.load();
    uint64_t type_fallback = g_type_fallback.load();

    if (isfunc_fast + isfunc_fallback > 0)
        Log("[LuaTypeCheck] iscfunction: %llu fast, %llu fallback (%.1f%%)",
            isfunc_fast, isfunc_fallback,
            100.0 * isfunc_fast / (isfunc_fast + isfunc_fallback));
    if (type_fast + type_fallback > 0)
        Log("[LuaTypeCheck] lua_type: %llu fast, %llu fallback (%.1f%%)",
            type_fast, type_fallback,
            100.0 * type_fast / (type_fast + type_fallback));
}

#else

bool InstallLuaTypeCheckInline() {
    Log("[LuaTypeCheck] DISABLED via TEST_DISABLE_LUA_TYPECHECK_INLINE");
    return false;
}

void ShutdownLuaTypeCheckInline() {}

#endif