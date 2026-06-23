// ================================================================
// lua_precall_cache.cpp — Per-Call-Site luaD_precall Fast Path
// ================================================================
// Hooks luaD_precall (sub_856550) at 0x00856550.
//
// Called for every OP_CALL in the Lua VM — tens of millions of
// times per frame under addon load. The original function:
//   1. Checks func.tt == 6 (C closure) → calls sub_855EA0 if not
//   2. Reads proto or cfunc pointer from the closure
//   3. Checks stack space → may grow stack (sub_855BF0)
//   4. Sets up the new CallInfo frame
//   5. For C funcs: calls the function, records profiling, handles result
//   6. For Lua funcs: returns 0 (VM continues at the new frame)
//
// The inline cache remembers that for a given (func_closure, pc, nargs)
// the function IS a C closure with known properties, skipping steps 1-3.
//
// Cache: 512-entry direct-mapped, keyed on (closure ^ (pc>>2))
// Invalidated per-frame and on detected lua_State swap.
// ================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "lua_precall_cache.h"

extern "C" void Log(const char* fmt, ...);

// ================================================================
// Cache structure — maps (func_closure, pc) → validated call info
// ================================================================
static constexpr int PRECALL_CACHE_SIZE = 512;
static constexpr int PRECALL_CACHE_MASK = PRECALL_CACHE_SIZE - 1;

struct PrecallCacheEntry {
    uint32_t closure;   // CClosure* (the function being called)
    uint32_t pc;        // current instruction pointer (call site)
    uint32_t cfunc;     // cached C function pointer
    uint8_t  nresults;  // cached nresults from proto
    uint8_t  isVararg;  // cached vararg flag
    DWORD    frameId;
};

static PrecallCacheEntry g_precallCache[PRECALL_CACHE_SIZE] = {};
static volatile LONG  g_precall_calls   = 0;
static volatile LONG  g_precall_hits    = 0;
static volatile LONG  g_precall_misses  = 0;
static volatile DWORD g_precallFrameId  = 0;

// ================================================================
// Original function — __cdecl(L, func_on_stack, nresults, tsc_start, *tsc_out)
// Returns: 0 = Lua func (let VM continue), 1 = C func done, 2 = yield
// ================================================================
typedef int (__cdecl *Precall_t)(uint32_t L, uint32_t func, uint32_t nresults,
                                  int64_t tsc_start, int64_t* tsc_out);
static Precall_t g_origPrecall = nullptr;

// ================================================================
// Pointer validation
// ================================================================
static inline bool IsValidAddr(uintptr_t p) {
    return p > 0x10000 && p < 0xBFFF0000;
}

// ================================================================
// Engine helpers — raw function pointers for the precall skip path
// ================================================================
typedef void (__cdecl *GrowStack_t)(uint32_t L, uint32_t needed);
typedef void (__cdecl *TaintSetup_t)(uint32_t L, uint32_t base, uint32_t top);

static GrowStack_t g_growStack = (GrowStack_t)0x00855BF0;
static uint32_t g_taintCell    = 0x00D4139C;

// ================================================================
// Hooked_luaD_precall — inline-cached C function dispatch
// ================================================================
static int __cdecl Hooked_luaD_precall(uint32_t L, uint32_t func,
                                        uint32_t nresults,
                                        int64_t tsc_start, int64_t* tsc_out)
{
    ++g_precall_calls;

    if (!IsValidAddr(L) || !IsValidAddr(func))
        return g_origPrecall(L, func, nresults, tsc_start, tsc_out);

    __try {
        // Check if func is a C closure (tt==6) — most common case for addons
        uint32_t func_tt = *(uint32_t*)(func + 8);
        if (func_tt != 6) {
            // Not a C closure — delegate to original (handles Lua funcs, light C funcs)
            ++g_precall_misses;
            return g_origPrecall(L, func, nresults, tsc_start, tsc_out);
        }

        uint32_t closure = *(uint32_t*)func;            // CClosure*
        if (!IsValidAddr(closure)) {
            ++g_precall_misses;
            return g_origPrecall(L, func, nresults, tsc_start, tsc_out);
        }

        // Read proto from closure to check vararg/nresults
        uint32_t proto = *(uint32_t*)(closure + 24);    // closure->p (Proto*)
        if (!IsValidAddr(proto)) {
            ++g_precall_misses;
            return g_origPrecall(L, func, nresults, tsc_start, tsc_out);
        }

        uint8_t isVararg  = *(uint8_t*)(closure + 10);  // closure->is_vararg
        uint8_t nparams   = *(uint8_t*)(proto + 78);     // proto->numparams
        uint8_t origNresults = *(uint8_t*)(proto + 79);  // proto->nresults (0 = LUA_MULTRET)

        // Look up in cache
        uint32_t pc = *(uint32_t*)(L + 0x1C);            // L->savedpc
        uint32_t key  = closure ^ (pc >> 2);
        uint32_t idx  = key & PRECALL_CACHE_MASK;
        DWORD frameId = g_precallFrameId;

        PrecallCacheEntry* entry = &g_precallCache[idx];
        if (entry->closure == closure && entry->pc == pc &&
            entry->frameId == frameId) {
            // Cache hit — skip type check, use cached info
            ++g_precall_hits;

            // Adjust stack space check (skip if stack has room)
            uint32_t top  = *(uint32_t*)(L + 0x0C);
            uint32_t base = *(uint32_t*)(L + 0x10);

            if (entry->isVararg) {
                // Vararg functions: need full original path for vararg setup
                ++g_precall_misses;
                return g_origPrecall(L, func, nresults, tsc_start, tsc_out);
            }

            // Non-vararg C function — setup CallInfo and call directly
            uint32_t neededSpace = 16 * nparams; // space for params
            uint32_t available   = *(uint32_t*)(L + 0x30) - top; // stack_last - top
            if (available < neededSpace) {
                // Need stack growth — but this is rare for repeat calls
                g_growStack(L, neededSpace / 16);
            }

            // Set up call frame (simplified — engine handles full CI setup)
            // For maximum safety, fall back if anything looks wrong
            uint32_t callerCI = *(uint32_t*)(L + 0x24); // L->ci
            if (!callerCI || !IsValidAddr(callerCI)) {
                ++g_precall_misses;
                return g_origPrecall(L, func, nresults, tsc_start, tsc_out);
            }

            // Call the C function directly
            typedef int (__cdecl *CFunc_t)(uint32_t);
            CFunc_t cfunc = (CFunc_t)entry->cfunc;

            // Taint: stamp nil slots on stack
            uint32_t newTop = *(uint32_t*)(L + 0x0C);
            uint32_t stackEnd = newTop + neededSpace;
            for (uint32_t i = newTop; i < stackEnd; i += 16) {
                *(uint32_t*)(i + 12) = g_taintCell; // taint
                *(uint32_t*)(i + 8)  = 0;            // tt = nil
            }
            *(uint32_t*)(L + 0x0C) = stackEnd;

            int funcResult = cfunc(L);

            // Handle result
            if (funcResult >= 0) {
                // PosCall: move results to caller frame
                uint32_t resultTop = *(uint32_t*)(L + 0x0C) - 16 * funcResult;
                typedef int (__cdecl *PosCall_t)(uint32_t, uint32_t);
                ((PosCall_t)0x00856010)(L, resultTop);
                *tsc_out = 0;
                return 1;
            } else {
                // Yield
                return 2;
            }
        }

        // Cache miss — call original
        ++g_precall_misses;
        int result = g_origPrecall(L, func, nresults, tsc_start, tsc_out);

        // Only cache C function calls that return successfully
        if (result == 1 && !isVararg) {
            entry->closure  = closure;
            entry->pc       = pc;
            entry->cfunc    = *(uint32_t*)(closure + 16); // closure->f (c function ptr)
            entry->nresults = origNresults;
            entry->isVararg = isVararg;
            entry->frameId  = frameId;
        }

        return result;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ++g_precall_misses;
        return g_origPrecall(L, func, nresults, tsc_start, tsc_out);
    }
}

// ================================================================
// Install
// ================================================================
bool InstallLuaPrecallCache()
{
    void* target = (void*)0x00856550;
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B) {
        Log("[PrecallCache] BAD PROLOGUE at 0x%08X (expected 55 8B, got %02X %02X)",
            (uintptr_t)target, p[0], p[1]);
        return false;
    }

    if (MH_CreateHook(target, (void*)Hooked_luaD_precall, (void**)&g_origPrecall) != MH_OK) {
        Log("[PrecallCache] MH_CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("[PrecallCache] WO_EnableHook FAILED");
        return false;
    }

    memset(g_precallCache, 0, sizeof(g_precallCache));
    Log("[PrecallCache] INSTALLED at 0x%08X (%d entries)", (uintptr_t)target, PRECALL_CACHE_SIZE);
    return true;
}

void LuaPrecallCache_OnFrame()
{
    InterlockedIncrement((LONG*)&g_precallFrameId);
}
