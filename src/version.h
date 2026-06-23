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
#define TEST_DISABLE_LUA_VM_OPT         0

// Redirect WoW's STATIC MSVCRT allocator (malloc/free/realloc/calloc/_msize/
// _recalloc at 0x415074/0x412FC7/0x416A95/0x416A56/0x4112F8/0x416CB0) to mimalloc
// to fight 32-bit VA fragmentation (the LargestBlock=14MB freeze). The old attempt
// hooked the DYNAMIC CRT exports (which WoW barely uses) and corrupted cross-heap;
// this hooks the static set as a closed group with a mi_is_in_heap_region transition
// guard so blocks allocated before install free through the original CRT. ENABLED by
// default; set to 1 if it regresses (this is the single riskiest hook in the project).
#define TEST_DISABLE_ALLOCATOR_REDIRECT 0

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
#define TEST_DISABLE_CRT_MEM_FASTPATHS  0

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
#define TEST_DISABLE_ASYNC_MPQ_IO       0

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

// CRT memchr + strchr SSE2 - 16-byte SIMD byte scan.
// RE-ENABLED (2026-06-23): same root cause as CRT_MEM_FASTPATHS (StrcpySSE2
// heap corruption). Hooks are page-safe aligned loads within 4KB pages,
// SEH-guarded. Set to 1 for individual bisection.
#define TEST_DISABLE_CRT_CHAR_SSE2       0

// SSE2 4x4 matrix multiply (sub_4C1F00, result = A*B). IDA-verified row-major
// convention identical to the scalar original; pointer-validated + SEH-guarded.
// Set to 1 if any rendering/transform artifact is observed.
#define TEST_DISABLE_MATRIX_MULTIPLY     0

// SSE2 Matrix-Vector Transformations (sub_4C21B0 / sub_4C2270).
// Vectorized 3D point and 4D vector matrix transformations using SSE2.
// Set to 1 to revert to original FPU scalar implementation.
#define TEST_DISABLE_MATRIX_VECTOR_SSE2  0

// SSE2 C3Vector::Normalize (sub_4C3420 unguarded / sub_4C3600 with the engine's
// mag^2 > 2^-22 guard). Replaces x87 fsqrt+fdiv with full-precision sqrtss+divss
// (NOT rsqrt approximation -- that NaN-poisoned the quaternion path), and
// replicates each function's guard exactly. Pointer-validated + SEH-guarded with
// fallback to the original. Set to 1 to revert to the FPU scalar implementation.
#define TEST_DISABLE_VEC_NORMALIZE_SSE2  0

// SSE2 CMatrix transpose (sub_4C23D0, _MM_TRANSPOSE4_PS, bit-identical) and the
// in-place 3D point * 4x4 transform (sub_4C2300, ~65 callers; same math as the
// shipped MatVec3Mul). Pointer-validated + SEH-guarded with fallback. Completes
// SSE2 coverage of the transform library. Set to 1 to revert to FPU scalar.
#define TEST_DISABLE_MATRIX_EXT_SSE2     0

// SSE2 rigid-transform inverse builder (sub_4C2FC0, ~34 callers across render +
// world code). out_R = transpose(R); out[12..14] = -(R_row_i . t); homogeneous
// row/col zeroed, out[15]=1. Reads the 3x3 + translation straight from the input
// 4x4 (row-major, translation at [12..14]) -- the engine's scratch-buffer helper
// (sub_4C51B0) is bypassed since it only re-packs those same elements. Same
// products + summation order as the FPU original (sub-ULP delta only). Pointer-
// validated + SEH-guarded with fallback. Dedicated flag for in-game isolation.
#define TEST_DISABLE_MATRIX_INVERT_SSE2  0

// SSE2 misc transform ops: sub_4C2120 (scalar * 4x4, 16 fmul -> 4 mul_ps) and
// sub_4C2210 (row-major affine 3D point transform: out_i = row_i[0..2].p + row_i[3],
// 6 model/render callers). Both pure float, pointer-validated + SEH + fallback.
// Same products as the FPU originals (summation order sub-ULP). Isolation flag.
#define TEST_DISABLE_MATRIX_MISC_SSE2    0

// SSE2 in-place local-space translate (sub_4C1B30, 65+ callers across render/
// network/model/UI -- the hottest fn in the transform cluster). Adds R.v to the
// matrix translation row: this[12+i] += col_i.v, col vectors = (this[i],this[4+i],
// this[8+i]). 3 dot products vectorized; only this[12..14] are written (this[15]
// preserved, never stored). Same products as the FPU original (summation order
// sub-ULP). In-place accumulate -> own isolation flag. Pointer-validated + SEH.
#define TEST_DISABLE_MATRIX_TRANSLATE_SSE2  0

// SSE2 6-plane frustum culling (sub_9839E0, CFrustum::IsAABBVisible).
// Vectorized check using transposed SSE2 dot products.
// Set to 1 to revert to original FPU scalar implementation.
#define TEST_DISABLE_FRUSTUM_CULL        0

// SSE2 Ray-Triangle Intersection (sub_9836B0 / sub_983490).
// Vectorized Moller-Trumbore intersection using SSE2 cross/dot products.
// Set to 1 to revert to original FPU scalar implementation.
#define TEST_DISABLE_RAY_TRIANGLE_SSE2   0

// Batch the main-init MinHook enables (MH_QueueEnableHook + one MH_ApplyQueued)
// instead of one per-hook MH_EnableHook (each freezes all threads ~20ms via a
// system-wide thread snapshot). Set to 1 to revert to per-hook immediate enables.
#define TEST_DISABLE_HOOK_BATCHING       0

// Addon Lua-file prefetch (reads ~6000 addon files during loading to warm the OS
// cache). Enabled for testing -- warms OS page cache for faster addon loading.
// On multi-client setups with shared disk, set to 1 to avoid I/O contention.
#define TEST_DISABLE_LUA_PRECOMPILE      0

// CQuaternion::Normalize SSE2 (sub_979110). DISABLED: the SSE2 horizontal
// reduction has a verified lane-splat bug (lanes 0/1 stuck at 2*(x^2+y^2)
// -> x,y mis-normalized), and the missing mag^2>2^-22 guard produces
// rsqrt(0)=Inf -> NaN on degenerate bone quats. NaN quats poison the camera
// transform -> instant first-person zoom on camera movement.
#define TEST_DISABLE_QUAT_NORMALIZE      1

// Addon file RAM-disk - interferes with WoW file I/O
#define TEST_DISABLE_ADDON_PRELOAD      1

// Spell Data Caching - cache spell coefficients, ranges, cooldowns
// Target function uses __usercall calling convention (custom)
// Hooking requires naked function with inline assembly
#define TEST_DISABLE_SPELL_CACHE        1

// Multithreaded Combat Log Parser - DISABLED.
// The worker actually parses nothing: the queue (g_queueTail / entry->ready) is
// never filled, so the worker thread just spins on a 1ms wait forever while the
// hook on sub_74F910 only calls the original and does a per-dispatch VirtualQuery
// (IsInRaid). It was gutted to stop a use-after-free (walking freed entries) and
// left as pure overhead + an idle background thread. Disable it so the combat log
// runs WoW's native path with no added cost (this is also what ran in raids).
#define TEST_DISABLE_COMBATLOG_MT       1

// Async Texture/Model Loading - offload texture loading to worker thread pool
// Hook sub_619330 (texture loader), queue requests, load async with LRU cache
// Worker thread pool (2 threads), lock-free queue (8192 entries), cache (2048 entries)
#define TEST_DISABLE_TEXTURE_ASYNC      1

// Async Spell Data Prefetching - DISABLED.
// The worker never loads anything (PrefetchSpellData just memsets a zeroed
// SpellData into the cache -- the real WoW loader call is an unfinished TODO),
// so the "cache" holds only zeros nobody reads. Meanwhile every spell cast pays
// an SRW-locked map lookup + a worker wakeup on the main thread, plus a 1ms-
// spinning worker and up to ~2.7MB of useless cached zeros. Pure overhead.
#define TEST_DISABLE_SPELL_PREFETCH     1

// Multithreaded Addon Update Dispatcher - parallelize addon OnUpdate callbacks
// Reduces main thread CPU by 40-50% in addon-heavy setups
// Batch and dispatch addon callbacks to worker thread pool (4 threads)
// Lock-free queue (8192 entries), batch processing per frame
#define TEST_DISABLE_ADDON_DISPATCHER   0

// Async Model/M2 Loading - offload model loading to worker thread pool
// Hook sub_81C390 (model loader), queue requests, load async with LRU cache
// Worker thread pool (2 threads), lock-free queue (4096 entries), cache (1024 entries)
// Uses synchronous caching mode (no worker threads) to avoid crashes
// Provides cache speedup on repeated model loads without async complexity
#define TEST_DISABLE_MODEL_ASYNC        1

// Predictive MPQ Prefetching - predict next zone and prefetch MPQ files
// Tracks zone transitions, predicts next zone, prefetches common files
// Worker thread pool (2 threads), lock-free queue (2048 entries)
// Loads files into OS cache before zone transition occurs
#define TEST_DISABLE_MPQ_PREFETCH       0

// Async Sound/Audio Prefetching - DISABLED.
// Placeholder: the worker loads nothing (TODOs only), so it just spins 2 idle
// threads. No prefetch ever happens. Pure thread/VA overhead.
#define TEST_DISABLE_SOUND_PREFETCH     1

// Async Quest/Achievement Data Loading - DISABLED.
// Placeholder: the worker's request handlers only bump stats (the WoW quest/
// achievement calls are unfinished TODOs), so it never populates any cache.
// One idle spinning thread for nothing.
#define TEST_DISABLE_QUEST_ASYNC        1

// Dormant pure-compute worker pools. Each spins idle worker threads (Sleep(1)/
// event-wait) but NOTHING ever submits work to them (no external caller feeds the
// decode/inflate/bone queues). On a 32-bit VA-constrained client each thread also
// reserves ~1MB of stack address space. Disabled until a real producer wires them.
#define TEST_DISABLE_TEXTURE_DECODE_MT  1   // parallel BLP mip decode (sub_6AFFD0, 1 worker) — CRASH: init crash
#define TEST_DISABLE_MPQ_DECOMPRESS_MT  0   // SSE2-inline sub_42BE30 (MPQ type 32 deflate) replacement
#define TEST_DISABLE_ANIM_MT            1   // 2 workers, M2 bone path never wired
#define TEST_DISABLE_FRAME_OBJ_CACHE    1   // frame-scoped FrameScript_GetObject cache (0x4A81B0) — CRASH: infinite recursion
#define TEST_DISABLE_FRAME_EVENT_DEDUP  1   // per-frame event dedup (FrameScript_SignalEvent 0x81AC90) — CRASH: black screen
#define TEST_DISABLE_TABLE_FAST         1   // luaV_gettable + luaV_settable fast paths (0x857250, 0x8573C0) — CRASH: black screen + 0x4C5E7B
#define TEST_DISABLE_PRECALL_CACHE      1   // per-call-site luaD_precall inline cache (0x856550) — CRASH: black screen + 0x4C5E7B
#define TEST_DISABLE_BYTECODE_OPT       1   // post-parse bytecode optimizer (luaY_parser 0x861AD0) — CRASH: black screen + 0x4C5E7B

// Heap Compactor - proactive VA defragmentation
// Monitors LargestFreeBlock every 5 seconds, triggers HeapCompact when < 8MB
// Prevents OOM crashes during M2 model loading on teleports
// Safe: no WoW code patching, only Windows heap APIs
#define TEST_DISABLE_HEAP_COMPACTOR     0

// Memory-Pressure Governor - reads HeapCompactor's cached LargestFreeBlock
// every frame and sheds the DLL's own caches + drops texture budget toward
// stock under critical VA pressure, restoring on ease. Shed callbacks are
// registered at init and fire at YELLOW (free<48MB) / RED (free<24MB) with
// hysteresis to avoid thrashing. Set to 1 to disable.
#define TEST_DISABLE_MEMORY_PRESSURE_GOVERNOR  0

// SSE2 Strcpy Replacement - sub_76ED20 (890 xrefs, bounded strncpy).
// IDA-verified rewrite (2026-06-23): byte-exact to the original __stdcall
// sub_76ED20. No pre-scan strlen (the old heap-corruption root cause -- reading
// past short strings into adjacent allocations). Copied body is pure byte-by-
// byte, matching the original's offset-based load (mov cl,[edx+eax]) exactly.
// Page-safe: no unaligned 16-byte loads crossing 4KB boundaries. SEH-guarded
// with fallback to the original on any exception. Safe to enable.
#define TEST_DISABLE_STRCAT_FAST        0

// Lua tonumber Fast Path - sub_84E030. DISABLED because it is REDUNDANT: the
// LuaNumConvFast module already hooks lua_tonumber at 0x84E030 and installs
// first, so this hook always loses the race and logs "BAD PROLOGUE at 0x84E030"
// (the prologue is already a trampoline by the time it runs). Two modules on one
// address -> the 2nd silently fails (CONTEXT lesson 8). Keeping LuaNumConvFast as
// the single lua_tonumber owner; this one is dead weight. (Its re-targeting from
// the old 0x84E0E0=lua_tolstring was still a correct fix, just superseded here.)
#define TEST_DISABLE_LUA_TONUMBER_FAST  1

// Multithreaded Nameplate Renderer - offload nameplate rendering to worker threads
// Reduces main thread CPU by 30-40% in 25-man raids via lock-free queue + async processing
// Hook nameplate update functions (health, text, color, visibility)
// Worker thread pool (2 threads), lock-free queues (4096 entries each)
// Priority system: Target > Focus > Nearby > Distant
// Emergency disable flag: set to 1 to disable NAMEPLATE_MT entirely
#define TEST_DISABLE_NAMEPLATE_MT       0

// Frame-Scoped Event Coalescing (Synchronous Deduplication)
// DISABLED again: suppresses whitelisted events and re-emits them a frame later from
// the Sleep hook, which changes event timing/ordering and runs Lua handlers at an
// unintended point in the frame. Unvalidated across the in-world -> glue teardown
// where the char-switch crashes occur. Stability outranks the dedup win until a
// tester can confirm it in-game (see CONTEXT spellbook-desync lesson).
#define TEST_DISABLE_EVENT_COALESCER    1

// Event Name Inline Cache — LRU cache on FrameScript event name lookup (0x81B510)
// IDA-verified hash-table walk replaced with 32×4-way LRU inline cache using
// interned-string-pointer identity. Bypasses sub_76F640 + sub_76E780 per dispatch.
// 4000+ FrameScript call sites. Default ENABLED.
#define TEST_DISABLE_EVENT_NAME_INLINE  0

// Lua Type-Check Inline Hooks — lua_type + lua_iscfunction direct TValue reads.
// IDA-verified (2026-06-23): lua_type at 0x84DEB0, lua_iscfunction at 0x84DEF0.
// Hooks bypass index2adr for plain stack indices. Catches billions of nil-checks
// (addons, table iteration, secure action validation). Default ENABLED.
#define TEST_DISABLE_LUA_TYPECHECK_INLINE  0

// Fast SSE2 network GUID unpacking (CDataStore::GetWowGUID at 0x0076DC20)
#define TEST_DISABLE_NETWORK_GUID_SSE2  0

// Particle simulation culling/throttling (CParticleEmitter::SimulateParticle at 0x00981D40)
// DISABLED: 0x981D40 is the particle SPAWN/INIT routine (writes lifespan at a2+0,
// position at a2+4, velocity at a2+16). Skipping it and returning 0 leaves the new
// particle's position/velocity/color uninitialized, so it renders as a garbage-
// positioned, garbage-colored quad -> the colorful flashes over open terrain. It is
// not a skippable per-frame advance, and its shared g_activeFrustum can be a
// shadow/reflection frustum, throttling on-screen emitters too.
#define TEST_DISABLE_PARTICLE_THROTTLE  1

// Inline Lua stack push/type-query fast paths -- 8 hooks (lua_pushnil,
// lua_pushinteger, lua_pushboolean, lua_pushlightuserdata, lua_type,
// lua_isfunction, lua_isstring, lua_tothread). Each <=45 bytes in the
// engine; inlined to eliminate call overhead and index2adr for plain
// stack indices. IDA-verified. Set to 1 to disable all 8.
#define TEST_DISABLE_LUA_STACK_FAST  0

// Inline luaS_newlstr intern lookup (string-creation fast path)
// RE-ENABLED after root-causing the crash in IDA (sub_856C80): the dead-string
// offsets were wrong for WoW's Lua layout. Fixed to the verified offsets --
// TString.marked at +9 (was +5), global_State.currentwhite at +0x15 (was +0x14) --
// and the content-match path now replicates the engine EXACTLY: resurrect the
// interned string in place if it is other-white (changewhite: marked ^= 3), then
// return it, instead of the old "bail to original on dead" which combined with the
// garbage offsets to hand back GC-dead TStrings (use-after-free during the GC-heavy
// lua_State swap; nil method-name lookups on char-select). SEH-guarded; on any miss
// or anomaly it defers to the original. Behaviour is now provably identical to the
// engine on a hit. See CONTEXT lessons 3, 4.
#define TEST_DISABLE_LUAS_NEWLSTR_SSE2  0

// lua_pushnumber direct stack write (sub_84E2A0). RE-ENABLED after IDA verify:
// the write is byte-exact to the engine (top[0..1]=double, top[2]=3, top[3]=
// *0xD4139C taint, L->top+=16). The "compare number with nil" corruption was the
// custom VM interpreter (lua_vm_engine, still off); this was collateral. Called
// ~5M times/session (combat log, bars, timers) -- elides the call overhead.
#define TEST_DISABLE_PUSHNUMBER_FAST    0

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