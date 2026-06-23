// strcat_fast.cpp — IDA-verified byte-exact sub_76ED20 replacement (890 xrefs)
// 
// sub_76ED20 is NOT strcat — it's a bounded string copy:
//   int __stdcall sub_76ED20(char* dst, const char* src, int maxlen)
//   - NULL check → SetLastError(0x57), ret 0
//   - maxlen == 0x7FFFFFFF: unbounded copy until '\0'
//   - maxlen != 0x7FFFFFFF: bounded, copies at most (maxlen-1) bytes
//   - Always null-terminates, returns length copied (excluding terminator)
//
// Full disassembly verified against the live IDB (2026-06-23).
// This is a PURE byte-by-byte replica — no pre-scan, no SSE2.
// The old SSE2 strlen pre-scan was the root cause of heap corruption
// (read past short strings into decommitted mimalloc pages).

#include "strcat_fast.h"
#include <windows.h>
#include "MinHook.h"
#include "version.h"
#include <cstdint>
#include <atomic>

extern "C" void Log(const char* fmt, ...);

#if TEST_DISABLE_STRCAT_FAST == 0

static std::atomic<uint64_t> g_fast_paths{0};
static std::atomic<uint64_t> g_fallback_paths{0};

typedef int (__stdcall *Strncpy_t)(char* dst, const char* src, int maxlen);
static Strncpy_t orig_Sub76ED20 = nullptr;

// RE-ENABLED after full IDA disassembly rewrite (2026-06-23).
// Exact replication of sub_76ED20 with SEH guard — byte-for-byte identical
// to the engine. No pre-scan, no SSE2 loads, no page-boundary crossings.
static int __stdcall Hooked_Sub76ED20(char* dst, const char* src, int maxlen) {
    __try {
        // NULL check: original at 0x76ED27-0x76ED30
        if (!dst || !src) {
            SetLastError(0x57u);
            return 0;
        }

        // 0x76ED40-0x76ED49: dispatch to bounded vs unbounded
        if (maxlen != 0x7FFFFFFF) {
            // BOUNDED PATH (0x76ED4B-0x76ED72)
            // Empty source: *src == 0 (0x76ED4B, jz 76ED8D)
            if (*src == '\0') {
                *dst = '\0';
                g_fast_paths++;
                return 0;
            }

            // 0x76ED4E: lea edi, [esi+eax-1] → dst_limit = dst + maxlen - 1
            // 0x76ED56: sub edx, esi → src_offset = src - dst
            char* dst_limit = dst + maxlen - 1;
            ptrdiff_t src_offset = src - dst;
            char* cur = dst;

            // 0x76ED58-0x76ED68: byte loop with offset-based load
            while (cur < dst_limit) {
                // 0x76ED5C-0x76ED5F: mov cl, [edx+eax]; mov [eax], cl
                char c = *(cur + src_offset);
                *cur++ = c;
                // 0x76ED64: cmp byte ptr [edx+eax], 0; jnz 76ED58
                if (*(cur + src_offset) == '\0') {
                    // 0x76ED6A: mov byte ptr [eax], 0
                    *cur = '\0';
                    g_fast_paths++;
                    return (int)(cur - dst);
                }
            }
            // 0x76ED8D: hit limit — null-terminate
            *cur = '\0';
            g_fast_paths++;
            return (int)(cur - dst);

        } else {
            // UNBOUNDED PATH (0x76ED75-0x76ED8B)
            // 0x76ED75-0x76ED7D: mov cl, [edx]; test cl, cl; sub edx, esi
            char c = *src;
            ptrdiff_t src_offset = src - dst;
            char* cur = dst;

            // 0x76ED80-0x76ED8B: unbounded copy loop
            while (c != '\0') {
                *cur++ = c;
                c = *(cur + src_offset);

            }
            // 0x76ED8D: null-terminate
            *cur = '\0';
            g_fast_paths++;
            return (int)(cur - dst);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        g_fallback_paths++;
        return orig_Sub76ED20(dst, src, maxlen);
    }
}

bool InstallStrcatFast() {
    void* target = (void*)0x0076ED20;

    if (WineSafe_CreateHook(target, (void*)Hooked_Sub76ED20, (void**)&orig_Sub76ED20) != MH_OK) {
        Log("[StrcpyFast] MH_CreateHook FAILED at 0x%08X", (uintptr_t)target);
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("[StrcpyFast] WO_EnableHook FAILED at 0x%08X", (uintptr_t)target);
        return false;
    }

    Log("[StrcpyFast] ACTIVE: IDA-verified replacement at 0x%08X (890 xrefs)", (uintptr_t)target);
    return true;
}

void StrcpyFast_GetStats(uint64_t* fast, uint64_t* fallback) {
    if (fast) *fast = g_fast_paths.load();
    if (fallback) *fallback = g_fallback_paths.load();
}

#else // TEST_DISABLE_STRCAT_FAST

bool InstallStrcatFast() {
    Log("[StrcpyFast] DISABLED (test toggle)");
    return false;
}

void StrcpyFast_GetStats(uint64_t* fast, uint64_t* fallback) {
    if (fast) *fast = 0;
    if (fallback) *fallback = 0;
}

#endif // TEST_DISABLE_STRCAT_FAST