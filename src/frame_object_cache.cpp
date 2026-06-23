// ================================================================
// frame_object_cache.cpp — Frame-Scoped FrameScript_GetObject Cache
// ================================================================
// Hooks FrameScript_GetObject (sub_4A81B0, __usercall, esi=L) at
// 0x004A81B0. This function is the entry point for every C-side UI
// frame method call (SetWidth, SetHeight, SetPoint, GetAlpha, etc.)
// — called by 300+ callers per frame.
//
// It resolves (frame_table, type_id) → C++ object* by:
//   1. lua_rawgeti(L, 1, 0) → push table's index-0 value
//   2. lua_touserdata(L, -1) → extract C++ pointer
//   3. lua_settop(L, -2)       → restore stack
//   4. vtable[4](this, type)   → type validation
//
// Cache strategy:
//   - Key: (frame_table_ptr ^ type_id) — frame_table is the Table*
//     stored at L->base[1] (the 'self' parameter in frame:method())
//   - Value: C++ object* (returned in eax)
//   - Direct-mapped, 512 entries, per-frame invalidation
//   - On hit: skip lua_rawgeti + touserdata + settop + vtable check
//   - On miss: call original function, cache the result
//
// Calling convention: __usercall, L in esi, type_id on stack
// Trampoline: __declspec(naked) asm wrapper → __cdecl C handler
// ================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "frame_object_cache.h"

extern "C" void Log(const char* fmt, ...);

// ================================================================
// Cache structure
// ================================================================
static constexpr int CACHE_SIZE = 512;
static constexpr int CACHE_MASK = CACHE_SIZE - 1;

struct FrameObjCacheEntry {
    uint32_t  key;       // frame_table_ptr ^ type_id
    uint32_t  objectPtr; // C++ object*
    uint32_t  frameId;   // frame index for invalidation
};

static FrameObjCacheEntry g_frameObjCache[CACHE_SIZE] = {};
static volatile LONG      g_foc_calls    = 0;
static volatile LONG      g_foc_hits     = 0;
static volatile LONG      g_foc_misses   = 0;
static volatile DWORD     g_foc_frameId  = 0;

// ================================================================
// Original function — patched via direct 5-byte jmp (not MinHook).
// Calling convention: esi = L (set by caller), type_id on stack.
// We must NOT call the patched address directly (infinite recursion).
// Instead, we use a trampoline: original 5 bytes + jmp to original+5.
// ================================================================
static uint8_t g_fsoTrampoline[10] = {};  // 5 orig bytes + E9 xx xx xx xx (jmp)

static int CallOrigFSO(void* L, int type_id) {
    // g_fsoTrampoline: [orig_bytes][0xE9][rel32 to original+5]
    // Call the trampoline which executes the original prologue then continues at original+5
    typedef int (__fastcall *TrampFn)(int type_id);  // esi = L, ecx = type_id (type_id passed via push)
    // Actually, type_id is pushed, so __stdcall with 1 arg works
    typedef int (__stdcall *TrampFn_t)(int type_id);
    int result;
    __asm {
        mov  esi, L
        push type_id
        lea  eax, g_fsoTrampoline
        call eax
        mov  result, eax
    }
    return result;
}

// ================================================================
// C handler called from the naked asm trampoline
// L in esi (passed as param), type_id passed as param (from stack)
// Returns: C++ object* in eax (return value)
// ================================================================
static int __cdecl FSO_CachedHandler(void* L, int type_id) {
    LONG c = InterlockedIncrement(&g_foc_calls);

    // Read frame_table_ptr from L->base[1]
    // L->base at L+0x10, base[1] = second TValue (self table)
    // frame_table +0x00 = value.gc → the Table*
    __try {
        uint32_t base = *(uint32_t*)((char*)L + 0x10);
        if (!base || base < 0x10000 || base > 0xBFFF0000) {
            return CallOrigFSO(L, type_id);
        }

        uint32_t tablePtr = *(uint32_t*)((char*)base + 16); // base[1].value
        if (!tablePtr || tablePtr < 0x10000 || tablePtr > 0xBFFF0000) {
            return CallOrigFSO(L, type_id);
        }

        uint32_t key    = tablePtr ^ (uint32_t)type_id;
        uint32_t idx    = key & CACHE_MASK;
        DWORD    frameId = g_foc_frameId;

        // Check cache
        if (g_frameObjCache[idx].key == key &&
            g_frameObjCache[idx].frameId == frameId) {
            InterlockedIncrement(&g_foc_hits);
            return (int)g_frameObjCache[idx].objectPtr;
        }

        // Cache miss — call original
        InterlockedIncrement(&g_foc_misses);
        int result = CallOrigFSO(L, type_id);

        // Store in cache
        if (result) {
            g_frameObjCache[idx].key       = key;
            g_frameObjCache[idx].objectPtr = (uint32_t)result;
            g_frameObjCache[idx].frameId   = frameId;
        }

        return result;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return CallOrigFSO(L, type_id);
    }
}

// ================================================================
// Naked assembly trampoline
// Engine passes: esi = L, [esp+4] = type_id
// We extract type_id from stack, call C handler, return eax
// ================================================================
__declspec(naked) static void FSO_Trampoline() {
    __asm {
        pushfd
        pushad
        mov  eax, [esp + 0x28]  // type_id is at [original_esp + 4]
        push eax                 // param2: type_id
        push esi                 // param1: L
        call FSO_CachedHandler
        add  esp, 8
        mov  [esp + 0x1C], eax   // store return value in pushad's eax slot
        popad
        popfd
        ret  4
    }
}

// ================================================================
// Install — patch the entry point with a jmp to our trampoline
// We use a manual 5-byte jmp patch rather than MinHook because
// __usercall conventions don't fit MinHook's 12-byte trampoline model.
// ================================================================
static uint8_t g_origBytes[5] = {0};
static volatile bool g_focInstalled = false;

bool InstallFrameObjectCache()
{
    uint8_t* target = (uint8_t*)0x004A81B0;

    // Verify prologue: push ebp or push esi (both are valid)
    if (target[0] != 0x55 && target[0] != 0x56) {
        Log("[FrameObjCache] BAD PROLOGUE at 0x004A81B0 (expected 56, got %02X)",
            target[0]);
        return false;
    }

    // Save original bytes
    memcpy(g_origBytes, target, 5);

    // Build trampoline: orig_5_bytes + JMP to target+5
    memcpy(g_fsoTrampoline, g_origBytes, 5);
    g_fsoTrampoline[5] = 0xE9;  // JMP rel32
    *(uint32_t*)(g_fsoTrampoline + 6) = (uint32_t)(target + 5) - (uint32_t)(g_fsoTrampoline + 5) - 5;

    // Patch with jmp to trampoline
    DWORD oldProtect;
    if (!VirtualProtect(target, 5, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        Log("[FrameObjCache] VirtualProtect FAILED");
        return false;
    }

    // jmp rel32: E9 [offset]
    target[0] = 0xE9;
    *(DWORD*)(target + 1) = (DWORD)((uint8_t*)FSO_Trampoline - (target + 5));

    VirtualProtect(target, 5, oldProtect, &oldProtect);

    g_focInstalled = true;
    Log("[FrameObjCache] INSTALLED at 0x004A81B0 (%d entries, frame-scoped)",
        CACHE_SIZE);
    return true;
}

void FrameObjectCache_OnFrame()
{
    if (!g_focInstalled) return;
    // Advance frame ID — invalidates all previous entries
    InterlockedIncrement((LONG*)&g_foc_frameId);
}
