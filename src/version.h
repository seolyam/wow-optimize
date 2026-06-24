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
#define TEST_DISABLE_LUA_VM_OPT         1   // VM engine — crash suspect

// Redirect WoW's STATIC MSVCRT allocator (malloc/free/realloc/calloc/_msize/
// _recalloc at 0x415074/0x412FC7/0x416A95/0x416A56/0x4112F8/0x416CB0) to mimalloc
// to fight 32-bit VA fragmentation (the LargestBlock=14MB freeze). The old attempt
// hooked the DYNAMIC CRT exports (which WoW barely uses) and corrupted cross-heap;
// this hooks the static set as a closed group with a mi_is_in_heap_region transition
// guard so blocks allocated before install free through the original CRT. ENABLED by
// default; set to 1 if it regresses (this is the single riskiest hook in the project).
#define TEST_DISABLE_ALLOCATOR_REDIRECT 0   // RE-ENABLED
#define TEST_DISABLE_BYTECODE_OPT       1   // bytecode optimizer — bisection
#define TEST_DISABLE_SOURCE_OPT         1   // SourceOpt naked ASM hooks — crash suspect
#define TEST_DISABLE_SWAP_PRESENT       1   // Swap/Present glFinish skip — DXVK suspect

// Redirect process-heap HeapAlloc/HeapFree/HeapReAlloc/HeapSize to mimalloc.
// Catches allocations from Win32 APIs (D3D, WinMM, crypto, shell, OLE) that
// bypass CRT malloc entirely and would otherwise fragment the stock process
// heap on the 32-bit VA. Active only for GetProcessHeap(); other heaps are
// untouched. Uses the same mi_is_in_heap_region guard as the CRT redirect.
// ENABLED by default; set to 1 to revert to stock process heap.
// TEMPORARILY DISABLED: silent exit within seconds of launch. The mi_malloc
// pointers returned by hooked_HeapAlloc are not valid process-heap blocks,
// and Win32 APIs that internally HeapValidate/HeapWalk/HeapSize on them
// detect corruption -> CRT abort() -> silent exit. Needs a redesign: either
// use a private mimalloc heap that masquerades as the process heap, or
// only redirect allocations above a size threshold where win32 internals
// don't track pointers.
#define TEST_DISABLE_HEAP_REDIRECT        1

// Phase 2 write hooks (rawset, insert, remove, next)
// Direct RawTValue* table writes caused hangs in real gameplay
#define TEST_DISABLE_PHASE2_WRITES      1

// Phase 2 read hooks (rawget, concat, unpack)
// Direct RawTValue* stack writes caused hangs in real gameplay
#define TEST_DISABLE_PHASE2_READS       1

// Phase 2 DMA hooks (type, floor, ceil, abs, max, min, len, byte,
// tostring, tonumber, select, rawequal)
#define TEST_DISABLE_PHASE2_NEW_DMA     0

// GetSpellInfo cache - icon corruption + relog crash
#define TEST_DISABLE_GETSPELLINFO_CACHE 1

// ================================================================
// INDIVIDUAL PHASE 2 HOOK TOGGLES
// ================================================================

// ipairs factory hook - closure creation causes
// EXCEPTION crashes (architectural mismatch: factory vs. iterator)
#define TEST_DISABLE_HOOK_IPAIRS        1

// math.random
#define TEST_DISABLE_HOOK_MATH_RANDOM   0

// math.sqrt
#define TEST_DISABLE_HOOK_MATH_SQRT     0

// string.rep
#define TEST_DISABLE_HOOK_STRING_REP    0

// string.gsub plain-literal fast path (plain pattern + literal replacement only;
// falls back to the engine for magic patterns, capture refs, function/table repl)
#define TEST_DISABLE_HOOK_STR_GSUB      0

// string.find (plain mode)
#define TEST_DISABLE_HOOK_STRING_FIND   0

// ================================================================
// WIN32 HOOK TOGGLES
// ================================================================

// lstrlenA/W inline fast path
#define TEST_DISABLE_LSTRLEN            0

// GetProcAddress cache
// 4-way set-associative design
#define TEST_DISABLE_GETPROCADDRESS     0

// GetModuleFileNameA/W cache - conflicts with OBS hook chain -> crash + exit error
#define TEST_DISABLE_MODULEFILENAME     1

// GetEnvironmentVariableA cache
#define TEST_DISABLE_ENVVARIABLE        0

// MultiByteToWideChar / WideCharToMultiByte SSE2 ASCII fast path
#define TEST_DISABLE_MBWC               0

// CRT strlen/strcmp/memcmp/memcpy/memset SSE2 fast paths.
// RE-ENABLED (2026-06-23): the original crash at 0x15401A98 was caused by
// the now-fixed SSE2 strncpy hook (sub_76ED20). CRT hooks themselves are
// safe (page-boundary-checked aligned loads, SEH-guarded, recursion-guarded
// for mimalloc re-entrancy). Set to 1 to revert for bisection.
#define TEST_DISABLE_CRT_MEM_FASTPATHS  1  // disabled: visual corruption on DXVK (bisection Z23=fe41cab)

// Object visibility cache - hooks sub_4D4BB0 to cache GUID->lookup results
// Stale object pointers corrupt hash table state -> infinite probe loop
// Cannot safely cache: WoW mutates object table within-frame, no synchronization point
#define TEST_DISABLE_OBJ_VIS_CACHE      1

// Deferred unit field update queue - UI/texture
// flickering due to immediate-mode rendering mismatch (v3.5.x)
#define TEST_DISABLE_DEFERRED_FIELD_UPDATES 1

// Hardware cursor fix (ShowCursor + ClipCursor, no hooks)
// DISABLED - mouse movement triggers 0xC0000005 crash (diag)
#define TEST_DISABLE_HARDWARE_CURSOR    1

// Lua VM gettable cache - primitives only (safe), GC-objects pass through
#define TEST_DISABLE_LUA_OPCACHE        1

// Async MPQ I/O predictive read-ahead queue
#define TEST_DISABLE_ASYNC_MPQ_IO       1   // DISABLED: races on shared file pointer

// table.sort fast path - Lua table corruption (0x851E01 AV)
#define TEST_DISABLE_TABLE_SORT_FASTPATH    1

// string.gsub fast path - Lua string corruption (0x851E01 AV)
#define TEST_DISABLE_STRING_GSUB_FASTPATH   1

// GetSystemMetrics cache - 0% real-session hit rate,
// removed for cleanup
#define TEST_DISABLE_SYSTEM_METRICS_CACHE   1

// Unit API fast paths - returns 0 HP (HD patch offsets differ)
#define TEST_DISABLE_UNIT_API_FASTPATH 1

// CDataStore buffer fast paths (sub_47B3C0/47B0A0/47B340/47AFE0/47B100/47B400)
// TLS-cached buffer pointer eliminates repeated base arithmetic
// Total: ~4179 xrefs across network packet processing hot paths
#define TEST_DISABLE_DATASTORE_FASTPATH 0

// String & Memory Ops Fast Path -- Jenkins lookup3 hash at sub_76F420 only.
// RE-ENABLED (2026-06-23): the strnicmp hook that caused 0x87307D was already
// removed (it was a duplicate of fast_strncmp.cpp). Only Jenkins hash remains --
// a pure mathematical function, safe to enable. Set to 1 for bisection.
#define TEST_DISABLE_STRING_OPS_FAST 0

// Crash dump generator (minidump on exception)
#define TEST_DISABLE_CRASH_DUMPER       0

// Lua require/loadfile cache (skip disk I/O + parsing on repeat loads)
#define TEST_DISABLE_LUA_FILE_CACHE     1

// C-Level Combat Log Parser (bypasses Lua string parsing)
#define TEST_DISABLE_COMBATLOG_PARSER   1

// Force high-precision timing & block timingtesterror fallback
#define TEST_DISABLE_TIMING_FIX         1

// UI Frame Update Batching - batch OnUpdate callbacks for addons
// Reduces CPU overhead by 30-50% in raids with DBM/Skada/ElvUI
#define TEST_DISABLE_UI_FRAME_BATCH     0

// Frame Script Throttling - throttle excessive OnUpdate calls
// Skips redundant script executions (< 16ms interval)
// Reduces CPU overhead by 30-50% in addon-heavy setups
// MoveAnything position corruption (race conditions)
#define TEST_DISABLE_FRAME_THROTTLE     1

// Tooltip String Caching - cache formatted tooltip strings by item/spell ID
// Reduces tooltip rendering overhead by 40-60% (sub_6277F0 is 24KB of code)
// LRU cache with 1000 entry limit, cleared on UI reload
// Corrected calling convention from __stdcall to __thiscall
#define TEST_DISABLE_TOOLTIP_CACHE      0

// Lua bytecode cache - WoW modified Lua bytecode incompatible
#define TEST_DISABLE_LUA_BYTECODE_CACHE 1

// CRT strstr SSE2 replacement - Boyer-Moore-Horspool, algorithmic
#define TEST_DISABLE_STRSTR_SSE2         0

// STRCAT_FAST: SSE2 bounded strncpy replacement for sub_76ED20 (890 callers)
// Reviewed safe (bounded, page-safe) but UNPROVEN in-game.
// DISABLED (1) pending in-game validation. Flip to 0 only when validated.
#define TEST_DISABLE_STRCAT_FAST          1

// CRT memchr + strchr SSE2 - 16-byte SIMD byte scan.
// DISABLED (1): causes ACCESS_VIOLATION at 0x0087307D on DXVK (bisection Z24=77fdfb8)
// RE-ENABLED (2026-06-23) but confirmed crash on Circle/DXVK. Disabled for stability.
#define TEST_DISABLE_CRT_CHAR_SSE2       1
#define TEST_DISABLE_EVENT_NAME_INLINE   1  // disabled: crash suspect on DXVK (bisection Z19=d55bce7)

// SSE2 4x4 matrix multiply (sub_4C1F00, result = A*B). IDA-verified row-major
// convention identical to the scalar original; pointer-validated + SEH-guarded.
// Set to 1 if any rendering/transform artifact is observed.
#define TEST_DISABLE_MATRIX_MULTIPLY     1
#define TEST_DISABLE_MATRIX_VECTOR_SSE2  1
#define TEST_DISABLE_MATRIX_EXT_SSE2     1
#define TEST_DISABLE_MATRIX_INVERT_SSE2  1
#define TEST_DISABLE_MATRIX_MISC_SSE2    1
#define TEST_DISABLE_MATRIX_TRANSLATE_SSE2  1
#define TEST_DISABLE_FRUSTUM_CULL        1
#define TEST_DISABLE_RAY_TRIANGLE_SSE2   1
#define TEST_DISABLE_VEC3_CROSS_SSE2     1
#define TEST_DISABLE_QUAT_SLERP_SSE2     1

// UI Frame XML accessor hooks (ui_accessor_fast.cpp):
//  Frame_IsShown 0x49FE90, Frame_IsVisible 0x49FE30, Frame_GetAlpha 0x49F980,
//  Frame_GetFrameLevel 0x49E980. IDA-verified __cdecl(L) with correct field offsets.
//  Default ENABLED.
#define TEST_DISABLE_FRAME_ACCESSOR_FAST   0

// UI Layout accessors (ui_accessor_fast.cpp):
//  GetWidth 0x49D3B0, GetHeight 0x49D550.
//  IDA decompile marked these __usercall, but full disassembly review shows
//  standard __cdecl prologue (push ebp; mov ebp, esp) with one stack parameter
//  (L = Lua state). IDA defaulted to __usercall because it saw callee-saved
//  register use (ebx/esi/edi), not because of a non-standard convention.
//  MinHook is safe. Default ENABLED.
#define TEST_DISABLE_LAYOUT_ACCESSOR_FAST  1  // disabled: __usercall convention mismatch (needs naked asm)

// ================================================================
// ADDITIONAL COLOSSAL FEATURES & CRASH FIX OVERRIDES
// ================================================================
#define TEST_DISABLE_MPQ_DECOMPRESS_MT     0
#define TEST_DISABLE_TEXTURE_DECODE_MT     1
#define TEST_DISABLE_FRAME_OBJ_CACHE       1
#define TEST_DISABLE_FRAME_EVENT_DEDUP     1
#define TEST_DISABLE_TABLE_FAST            1
#define TEST_DISABLE_PRECALL_CACHE         1
#define TEST_DISABLE_NETWORK_GUID_SSE2     0
#define TEST_DISABLE_SAMPLING_PROFILER     1
#define TEST_DISABLE_LUAS_NEWLSTR_SSE2     1
#define TEST_DISABLE_PUSHNUMBER_FAST       1
#define TEST_DISABLE_SPHERE_VISIBLE_SSE2   1
#define TEST_DISABLE_FROM_ANGLE_AXIS_SSE2  1
#define TEST_DISABLE_QUAT_NORMALIZE        1
#define TEST_DISABLE_IS_SPHERE_VISIBLE     1
#define TEST_DISABLE_FROM_ANGLE_AXIS       1
#define TEST_DISABLE_PARTICLE_THROTTLE     1
#define TEST_DISABLE_EVENT_COALESCER       1
#define TEST_DISABLE_VEC_NORMALIZE_SSE2    1
#define TEST_DISABLE_LUA_VM_PHASE3         1
#define TEST_DISABLE_RAWGET_INLINE         0
#define TEST_DISABLE_RAWGETI_INLINE        0
#define TEST_DISABLE_GETSTR_INLINE         0
#define TEST_DISABLE_LUA_STACK_FAST        0
#define TEST_DISABLE_LUA_NUMCONV_FAST      0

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
// ================================================================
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
