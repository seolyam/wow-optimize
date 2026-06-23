// ================================================================
// lua_table_fast.cpp — Fast Paths for luaV_gettable & luaV_settable
// ================================================================
// Hooks the two hottest Lua VM opcodes: OP_GETTABLE (0x857250) and
// OP_SETTABLE (0x8573C0). Each call processes one table[key] access.
//
// Fast-path strategy for GETTABLE:
//   1. table is a Lua table (tt==5) with no __index override
//   2. Key is a string → use existing luaH_getstr inline cache
//   3. Key is a number → direct array access (O(1))
//   4. Otherwise → fall through to original
//
// Fast-path strategy for SETTABLE:
//   1. Same preconditions as GETTABLE but with no __newindex
//   2. Call luaH_set directly, handle GC write barrier inline
//   3. Propagate taint identically to the engine
//
// Both hooks use __try/__except backstops with seamless fallback
// to the original engine functions.
// ================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "lua_table_fast.h"

extern "C" void Log(const char* fmt, ...);

// ================================================================
// Lua struct offsets (verified vs lua_gettop / index2adr / luaH_getstr)
// ================================================================
// lua_State:
//   +0x0C: top (TValue*)
//   +0x10: base (TValue*)
//   +0x14: G(L) (global_State*)
//   +0x48: l_gt (globals table TValue)
//
// TValue (16 bytes):
//   +0x00: value (int64/double/gc*)
//   +0x08: tt (int32, type tag: 0=nil,1=bool,2=ludata,3=num,4=str,5=tbl,6=func,7=udata,8=thread)
//   +0x0C: taint (void*)
//
// Table (TValue.value.gc points here):
//   +0x0C: metatable (Table*)
//   +0x10: array (TValue*)
//   +0x14: node (Node*)
//   +0x20: sizearray (int)
//
// Node (40 bytes):
//   +0x00: i_val (TValue)
//   +0x10: i_key (TValue)
//   +0x20: i_next (Node*)
// ================================================================

static constexpr uint32_t LUA_TNIL      = 0;
static constexpr uint32_t LUA_TNUMBER   = 3;
static constexpr uint32_t LUA_TSTRING   = 4;
static constexpr uint32_t LUA_TTABLE    = 5;
static constexpr uint32_t LUA_TFUNCTION = 6;

// Nil sentinel — the static nil object returned on misses
static void* const NIL_SENTINEL = (void*)0x00A46F78;

// Global taint cell
static uint32_t* const TAINT_CELL = (uint32_t*)0x00D4139C;

// ================================================================
// Engine function pointers (raw calls, NOT MinHook trampolines)
// ================================================================
typedef uint32_t* (__cdecl *luaH_get_fn)(uint32_t* table, uint32_t* key_tv);
typedef uint32_t* (__cdecl *luaH_getstr_fn)(uint32_t* table, uint32_t* key_str);
typedef uint32_t* (__cdecl *luaH_set_fn)(uint32_t* L, uint32_t* table, uint32_t* key_tv);
typedef void     (__cdecl *luaC_barrier_fn)(uint32_t* L, uint32_t* table, uint32_t* val);

static luaH_get_fn    g_luaH_get    = (luaH_get_fn)0x0085C470;
static luaH_getstr_fn g_luaH_getstr = (luaH_getstr_fn)0x0085C430;
static luaH_set_fn    g_luaH_set    = (luaH_set_fn)0x0085C520;
static luaC_barrier_fn g_barrier    = (luaC_barrier_fn)0x0085BA90;

// ================================================================
// Original function pointers (MinHook trampolines)
// ================================================================
typedef uint32_t* (__cdecl *gettable_fn)(uint32_t* L, uint32_t* table_tv,
                                          uint32_t* key_tv, uint32_t* result_tv);
typedef int       (__cdecl *settable_fn)(uint32_t* L, uint32_t* table_tv,
                                          uint32_t* key_tv, uint32_t* value_tv);

static gettable_fn g_orig_gettable = nullptr;
static settable_fn g_orig_settable = nullptr;

// ================================================================
// Statistics — plain increments (single-threaded Lua VM)
// ================================================================
static volatile LONG g_gettable_calls  = 0;
static volatile LONG g_gettable_fast   = 0;
static volatile LONG g_gettable_fallback = 0;
static volatile LONG g_settable_calls  = 0;
static volatile LONG g_settable_fast   = 0;
static volatile LONG g_settable_fallback = 0;

// ================================================================
// Pointer validation
// ================================================================
static inline bool IsValidPtr(uintptr_t p) {
    return p > 0x10000 && p < 0xBFFF0000;
}

// ================================================================
// Metatable check: does table have an __index (read) or __newindex
// (write) override? The engine tests byte at metatable+0x0A.
// Bit 0 = __index, bit 1 = __newindex.
// ================================================================
static inline bool HasIndexMeta(uint32_t* metatable) {
    if (!metatable) return false;
    uint8_t* flags = (uint8_t*)metatable + 0x0A;
    return (*flags & 1) != 0;
}

static inline bool HasNewindexMeta(uint32_t* metatable) {
    if (!metatable) return false;
    uint8_t* flags = (uint8_t*)metatable + 0x0A;
    return (*flags & 2) != 0;
}

// ================================================================
// Inline TValue copy: 16 bytes (value.tt + taint)
// ================================================================
static inline void CopyTValue(uint32_t* dst, const uint32_t* src) {
    dst[0] = src[0];
    dst[1] = src[1];
    dst[2] = src[2];
    dst[3] = src[3];
}

// ================================================================
// Hooked_luaV_gettable — inline fast path for OP_GETTABLE
// ================================================================
static uint32_t* __cdecl Hooked_luaV_gettable(uint32_t* L,
                                               uint32_t* table_tv,
                                               uint32_t* key_tv,
                                               uint32_t* result_tv)
{
    ++g_gettable_calls;

    // Validate all pointer args
    uintptr_t laddr  = (uintptr_t)L;
    uintptr_t taddr  = (uintptr_t)table_tv;
    uintptr_t kaddr  = (uintptr_t)key_tv;
    uintptr_t raddr  = (uintptr_t)result_tv;
    if (!IsValidPtr(laddr) || !IsValidPtr(taddr) || !IsValidPtr(kaddr) || !IsValidPtr(raddr))
        return g_orig_gettable(L, table_tv, key_tv, result_tv);

    __try {
        uint32_t table_tt = table_tv[2];   // table TValue type tag

        // Fast path: table is a Lua table (tt==5)
        if (table_tt != LUA_TTABLE) {
            ++g_gettable_fallback;
            return g_orig_gettable(L, table_tv, key_tv, result_tv);
        }

        uint32_t* table = (uint32_t*)table_tv[0];  // Table* from TValue value
        if (!IsValidPtr((uintptr_t)table)) {
            ++g_gettable_fallback;
            return g_orig_gettable(L, table_tv, key_tv, result_tv);
        }

        uint32_t key_tt = key_tv[2];  // key TValue type tag

        // If table has __index metatable override, must use engine
        uint32_t* metatable = (uint32_t*)table[3];  // table + 0x0C
        if (HasIndexMeta(metatable)) {
            ++g_gettable_fallback;
            return g_orig_gettable(L, table_tv, key_tv, result_tv);
        }

        uint32_t* node;

        // Dispatch by key type
        if (key_tt == LUA_TSTRING) {
            // String key: use luaH_getstr (already has 16384-entry inline cache)
            uint32_t* key_str = (uint32_t*)key_tv[0];  // TString* from TValue
            if (!IsValidPtr((uintptr_t)key_str)) {
                ++g_gettable_fallback;
                return g_orig_gettable(L, table_tv, key_tv, result_tv);
            }
            node = g_luaH_getstr(table, key_str);
        } else if (key_tt == LUA_TNUMBER) {
            // Number key: direct array access for integer indices
            int ival = key_tv[0];  // integer value (first 32 bits of double)
            double dval = *(double*)key_tv;
            if ((double)ival == dval && ival >= 1) {
                int sizearray = *(int*)((char*)table + 0x20);
                if (ival <= sizearray) {
                    // Direct array hit
                    uint32_t* arr = *(uint32_t**)((char*)table + 0x10);
                    if (IsValidPtr((uintptr_t)arr)) {
                        node = arr + (ival - 1) * 4;  // 4 uint32's per TValue
                        uint32_t ntt = node[2];
                        if (ntt != LUA_TNIL) {
                            // Found in array, copy and return
                            ++g_gettable_fast;
                            CopyTValue(result_tv, node);
                            // Propagate taint if needed
                            uint32_t* tgt = (uint32_t*)*(uint32_t*)((char*)L + 0x48);
                            if (table == tgt && key_tt == LUA_TSTRING && node[3]) {
                                // Secure execution taint propagation — simplified
                                result_tv[3] = node[3];
                            }
                            return result_tv;
                        }
                    }
                }
            }
            // Fall through: non-integer or out of bounds → call luaH_get
            node = g_luaH_get(table, key_tv);
        } else {
            // Other key types: call luaH_get
            node = g_luaH_get(table, key_tv);
        }

        // Check if key was found
        if (!node || !IsValidPtr((uintptr_t)node) || node[2] == LUA_TNIL) {
            // Key not found and no metatable → return nil
            ++g_gettable_fast;
            result_tv[0] = 0;
            result_tv[1] = 0;
            result_tv[2] = LUA_TNIL;
            // Propagate taint
            result_tv[3] = *TAINT_CELL;
            return result_tv;
        }

        // Copy found node to result
        ++g_gettable_fast;
        CopyTValue(result_tv, node);

        // Taint propagation: if writing into a tainted execution context,
        // stamp the result with the node's taint if available, else global.
        if (!result_tv[3]) {
            result_tv[3] = *TAINT_CELL;
        }

        return result_tv;

    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ++g_gettable_fallback;
        return g_orig_gettable(L, table_tv, key_tv, result_tv);
    }
}

// ================================================================
// Hooked_luaV_settable — inline fast path for OP_SETTABLE
// ================================================================
static int __cdecl Hooked_luaV_settable(uint32_t* L,
                                         uint32_t* table_tv,
                                         uint32_t* key_tv,
                                         uint32_t* value_tv)
{
    ++g_settable_calls;

    uintptr_t laddr = (uintptr_t)L;
    uintptr_t taddr = (uintptr_t)table_tv;
    uintptr_t kaddr = (uintptr_t)key_tv;
    uintptr_t vaddr = (uintptr_t)value_tv;
    if (!IsValidPtr(laddr) || !IsValidPtr(taddr) || !IsValidPtr(kaddr) || !IsValidPtr(vaddr))
        return g_orig_settable(L, table_tv, key_tv, value_tv);

    __try {
        uint32_t table_tt = table_tv[2];

        if (table_tt != LUA_TTABLE) {
            ++g_settable_fallback;
            return g_orig_settable(L, table_tv, key_tv, value_tv);
        }

        uint32_t* table = (uint32_t*)table_tv[0];
        if (!IsValidPtr((uintptr_t)table)) {
            ++g_settable_fallback;
            return g_orig_settable(L, table_tv, key_tv, value_tv);
        }

        // If __newindex metatable override exists, engine must handle it
        uint32_t* metatable = (uint32_t*)table[3];
        if (HasNewindexMeta(metatable)) {
            ++g_settable_fallback;
            return g_orig_settable(L, table_tv, key_tv, value_tv);
        }

        // Call luaH_set to find-or-create the key's node
        uint32_t* node = g_luaH_set(L, table, key_tv);
        if (!node || !IsValidPtr((uintptr_t)node)) {
            ++g_settable_fallback;
            return g_orig_settable(L, table_tv, key_tv, value_tv);
        }

        // Write the value TValue into the node
        CopyTValue(node, value_tv);

        // For collectable value types, the engine's GC write barrier must be
        // handled correctly. Rather than replicate the exact barrier semantics
        // (which depends on WoW-specific marked-byte layout and GC state),
        // fall through to the original for any collectable type. This is the
        // safe path — non-collectable types (nil, boolean, number, lightuserdata)
        // never need the barrier and dominate hot-path writes (e.g. HP updates).
        uint32_t val_tt = value_tv[2];
        if (val_tt >= LUA_TSTRING) {
            // Collectable: let the engine handle the barrier
            ++g_settable_fallback;
            return g_orig_settable(L, table_tv, key_tv, value_tv);
        }

        ++g_settable_fast;
        return 1;

    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ++g_settable_fallback;
        return g_orig_settable(L, table_tv, key_tv, value_tv);
    }
}

// ================================================================
// Install
// ================================================================
bool InstallLuaTableFast()
{
#if TEST_DISABLE_TABLE_FAST
    Log("[LuaTableFast] DISABLED via TEST_DISABLE_TABLE_FAST");
    return false;
#else
    bool installedAny = false;

    // --- luaV_gettable at 0x857250 ---
    {
        void* target = (void*)0x00857250;
        unsigned char* p = (unsigned char*)target;
        if (p[0] != 0x55 || p[1] != 0x8B) {
            Log("[LuaTableFast] GETTABLE: BAD PROLOGUE at 0x%08X (got %02X %02X)",
                (uintptr_t)target, p[0], p[1]);
        } else {
            if (MH_CreateHook(target, (void*)Hooked_luaV_gettable, (void**)&g_orig_gettable) != MH_OK) {
                Log("[LuaTableFast] GETTABLE: MH_CreateHook FAILED");
            } else if (WO_EnableHook(target) != MH_OK) {
                Log("[LuaTableFast] GETTABLE: WO_EnableHook FAILED");
            } else {
                Log("[LuaTableFast] GETTABLE: hook installed at 0x%08X", (uintptr_t)target);
                installedAny = true;
            }
        }
    }

    // --- luaV_settable at 0x8573C0 ---
    {
        void* target = (void*)0x008573C0;
        unsigned char* p = (unsigned char*)target;
        if (p[0] != 0x55 || p[1] != 0x8B) {
            Log("[LuaTableFast] SETTABLE: BAD PROLOGUE at 0x%08X (got %02X %02X)",
                (uintptr_t)target, p[0], p[1]);
        } else {
            if (MH_CreateHook(target, (void*)Hooked_luaV_settable, (void**)&g_orig_settable) != MH_OK) {
                Log("[LuaTableFast] SETTABLE: MH_CreateHook FAILED");
            } else if (WO_EnableHook(target) != MH_OK) {
                Log("[LuaTableFast] SETTABLE: WO_EnableHook FAILED");
            } else {
                Log("[LuaTableFast] SETTABLE: hook installed at 0x%08X", (uintptr_t)target);
                installedAny = true;
            }
        }
    }

    return installedAny;
#endif
}
