#define WOW_OPTIMIZE_VERSION_MAJOR  3
#define WOW_OPTIMIZE_VERSION_MINOR  11
#define WOW_OPTIMIZE_VERSION_PATCH  0
#define WOW_OPTIMIZE_VERSION_BUILD  0

#define WOW_OPTIMIZE_VERSION_STR    "3.11.0"
#define WOW_OPTIMIZE_AUTHOR         "SUPREMATIST"

#ifndef CRASH_TEST_DISABLE_PHASE2
#define CRASH_TEST_DISABLE_PHASE2   0
#endif

// ================================================================
// FLAG CONVENTION:
//   0 = ENABLED (feature is active)
//   1 = DISABLED (feature is skipped at runtime)
//
// Every flag is a TEST_DISABLE_* name.
// Setting a flag to 1 surgically removes one feature for
// bisection builds - see build_test_variants.sh.
// ================================================================

// ================================================================
// PRODUCTION FLAGS - stable configuration
// ================================================================

// GetItemInfo cache - breaks Aux / WCollections / ElvUI
// GetSpellInfo hook also disabled below.
#define TEST_DISABLE_ALL_APICACHE       1

// Phase 2 Lua fast paths
#define TEST_DISABLE_ALL_PHASE2         0

// Lua VM GC optimizer + mimalloc allocator replacement
#define TEST_DISABLE_LUA_VM_OPT         0   // Direct-threaded Lua VM interpreter
#define TEST_DISABLE_LUAS_NEWLSTR_SSE2  0   // SSE2 inline luaS_newlstr
#define TEST_DISABLE_PUSHNUMBER_FAST    0   // lua_pushnumber direct stack write

// luaH_newkey (sub_85CAB0) SEH guard -- survives the 0x85CB43 ACCESS_VIOLATION
// that fires when the engine walks a desynced table hash chain on login/exit.
#define TEST_DISABLE_LUA_NEWKEY_SAFETY  0

// Sampling Profiler -- background thread samples main-thread EIP every ~1ms
// via SuspendThread/GetThreadContext/ResumeThread, buckets by nearest known
// function, dumps top-50 hot functions on shutdown. Read-only, no WoW hooks.
// Fixes the xrefs!=runtime-frequency blind spot. Set to 1 to disable.
#define TEST_DISABLE_SAMPLING_PROFILER  0

// Fast UIFrame accessor hooks (IsShown at 0x48C610, IsVisible at 0x48C5B0, GetAlpha at 0x48C4C0, GetScale at 0x49F7D0).
// Direct access to C++ object fields from Lua table index 0 with type-checking validation.
// Reduces FrameScript_GetObject overhead on UI updates. Set to 1 to disable.
#define TEST_DISABLE_UI_ACCESSOR_FAST 0

// Fast FontString metrics hooks (GetStringWidth at 0x0048DE90, GetStringHeight at 0x0048DF00).
// Directly queries internal C++ metrics structures bypassing full stack setup and type checking.
// Set to 1 to disable.
#define TEST_DISABLE_FONT_METRICS_FAST 0

// ================================================================
// NEW COLOSSAL HOOKS (commit 670012c) -- IDA-verified + gated
// ================================================================
//
// SIMD geometry hooks (hooks_simd.cpp):
//  Vec3Cross 0x5FEC70, IsSphereVisible 0x983D20, FromAngleAxis 0x982400,
//  QuatSlerp 0x982460. IsSphereVisible + FromAngleAxis had __fastcall->__thiscall
//  calling-convention bugs fixed (IDA-verified). Default ENABLED.
#define TEST_DISABLE_VEC3_CROSS_SSE2       0
#define TEST_DISABLE_SPHERE_VISIBLE_SSE2   0
#define TEST_DISABLE_FROM_ANGLE_AXIS_SSE2  0
#define TEST_DISABLE_QUAT_SLERP_SSE2       0
//
// UI Frame XML accessor hooks (ui_accessor_fast.cpp):
//  Frame_IsShown 0x49FE90, Frame_IsVisible 0x49FE30, Frame_GetAlpha 0x49F980,
//  Frame_GetFrameLevel 0x49E980. IDA-verified __cdecl(L) with correct field offsets.
//  Default ENABLED.
#define TEST_DISABLE_FRAME_ACCESSOR_FAST   0
//
// UI Layout accessors (ui_accessor_fast.cpp):
//  GetWidth 0x49D3B0, GetHeight 0x49D550.
//  IDA decompile marked these __usercall, but full disassembly review shows
//  standard __cdecl prologue (push ebp; mov ebp, esp) with one stack parameter
//  (L = Lua state). IDA defaulted to __usercall because it saw callee-saved
//  register use (ebx/esi/edi), not because of a non-standard convention.
//  MinHook is safe. Default ENABLED.
#define TEST_DISABLE_LAYOUT_ACCESSOR_FAST  0


// ================================================================
// Wine detection - ntdll exports wine_get_version only under Wine.
// Used by crash_dumper (text vs minidump), GetProcAddress cache
// (security-module bypass), and thread affinity (skip on Wine/Rosetta).
// ================================================================
#ifndef WOWOPT_ISWINE_DEFINED
#define WOWOPT_ISWINE_DEFINED
#include <windows.h>
static inline bool IsWine() {
    static int cached = -1;
    if (cached < 0) {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        cached = (ntdll && GetProcAddress(ntdll, "wine_get_version")) ? 1 : 0;
    }
    return cached == 1;
}
#endif

// ================================================================
// Rosetta detection - x86 process running on ARM64 CPU (macOS Rosetta 2)
// Detected via GetNativeSystemInfo returning ARM64 architecture.
// Rosetta JIT translation is incompatible with MinHook inline patches.
// ================================================================
#ifndef WOWOPT_ISROSETTA_DEFINED
#define WOWOPT_ISROSETTA_DEFINED
static inline bool IsRosetta() {
    static int cached = -1;
    if (cached < 0) {
        SYSTEM_INFO si;
        GetNativeSystemInfo(&si);
        // ARM64 = 12, x86 = 0, AMD64 = 9
        // If we're x86 process but native CPU is ARM64, we're under Rosetta
        cached = (si.wProcessorArchitecture == 12) ? 1 : 0;
    }
    return cached == 1;
}
#endif

// ================================================================
// Wine/Rosetta safe hook wrapper
// MinHook patching WoW .text section (0x00400000-0x00FFFFFF) may
// invalidate JIT translations. System DLL hooks are safe (separate modules).
// Only available in TUs that include MinHook.h before version.h.
#if defined(MH_ALL_HOOKS) || defined(MH_OK)
#ifndef WOWOPT_WINESAFE_HOOK_DEFINED
#define WOWOPT_WINESAFE_HOOK_DEFINED

#define ALLOW_WOW_INTERNAL_HOOKS_ON_WINE 0

static inline MH_STATUS WineSafe_CreateHook(void* target, void* detour, void** original) {
#if ALLOW_WOW_INTERNAL_HOOKS_ON_WINE == 0
    // Block WoW .text hooks on Rosetta (WoWSilicon) unless ROSETTA_X87_DISABLE_CACHE=1 is set
    // Regular Wine (Linux) works fine with inline hooks
    bool isRosetta = IsRosetta();

    if (isRosetta) {
        uintptr_t addr = (uintptr_t)target;
        if (addr >= 0x00400000 && addr <= 0x00FFFFFF) {
            // Check if ROSETTA_X87_DISABLE_CACHE=1 is set
            char val[2] = {0};
            DWORD len = GetEnvironmentVariableA("ROSETTA_X87_DISABLE_CACHE", val, sizeof(val));
            if (len == 0 || val[0] != '1') {
                // JIT cache still active - hooks will crash
                return MH_ERROR_UNSUPPORTED_FUNCTION;
            }
        }
    }
#endif
    return MH_CreateHook(target, detour, original);
}

// Hook-enable batching shared across modules. Each MH_EnableHook freezes every
// process thread (~20ms via a system-wide thread snapshot). During MainThread's
// synchronous install sequence g_hookBatchMode is 1, so enables routed through
// WO_EnableHook are queued and applied in a single MH_ApplyQueued freeze at the
// end of init. Outside that window (and for crash guards that call MH_EnableHook
// directly) enables apply immediately. Defined in dllmain.cpp.
extern volatile long g_hookBatchMode;
static inline MH_STATUS WO_EnableHook(void* target) {
#if defined(TEST_DISABLE_HOOK_BATCHING) && TEST_DISABLE_HOOK_BATCHING
    return MH_EnableHook(target);
#else
    if (g_hookBatchMode) return MH_QueueEnableHook(target);
    return MH_EnableHook(target);
#endif
}
#endif
#endif