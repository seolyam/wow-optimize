/*
 * _strnicmp replacement
 * Target: 0x0076E780 (1013 callers)
 * int __stdcall(char*, char*, size_t) -> _strnicmp wrapper
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cstdint>
#include <atomic>
#include <cctype>
#include <emmintrin.h>   // SSE2
#include "MinHook.h"
#include "fast_strncmp.h"

extern "C" void Log(const char* fmt, ...);

typedef int (__stdcall *strnicmp_t)(const char*, const char*, size_t);
static strnicmp_t g_orig = nullptr;

typedef int (__cdecl *strcmp_t)(const char*, const char*);
static strcmp_t g_orig_strcmp = nullptr;

static inline unsigned char to_lower_ascii(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return c + 32;
    }
    return c;
}

int __stdcall Hooked_strnicmp(const char* s1, const char* s2, size_t n) {
    if (!s1 && !s2) return 0;
    if (!s1) return -1;
    if (!s2) return 1;
    if (n == 0) return 0;
    if (s1 == s2) return 0;

    const unsigned char* p1 = (const unsigned char*)s1;
    const unsigned char* p2 = (const unsigned char*)s2;

    // SSE2 fast skip: advance over equal (case-insensitive) 16-byte runs while
    // both pointers are >=16 bytes from a 4 KiB page boundary, so the unaligned
    // loads can never read into an unmapped page. The scalar loop below resolves
    // the exact result from the first chunk that differs or holds a terminator.
    {
        const __m128i zero   = _mm_setzero_si128();
        const __m128i loA    = _mm_set1_epi8(0x40);  // 'A' - 1
        const __m128i hiZ    = _mm_set1_epi8(0x5B);  // 'Z' + 1
        const __m128i mask20 = _mm_set1_epi8(0x20);
        while (n >= 16 &&
               ((((uintptr_t)p1 | (uintptr_t)p2) & 0xFFF) <= (0x1000u - 16))) {
            __m128i a = _mm_loadu_si128((const __m128i*)p1);
            __m128i b = _mm_loadu_si128((const __m128i*)p2);
            __m128i la = _mm_add_epi8(a, _mm_and_si128(
                _mm_and_si128(_mm_cmpgt_epi8(a, loA), _mm_cmplt_epi8(a, hiZ)), mask20));
            __m128i lb = _mm_add_epi8(b, _mm_and_si128(
                _mm_and_si128(_mm_cmpgt_epi8(b, loA), _mm_cmplt_epi8(b, hiZ)), mask20));
            int ne  = _mm_movemask_epi8(_mm_cmpeq_epi8(la, lb)) ^ 0xFFFF; // differing bytes
            int nul = _mm_movemask_epi8(_mm_cmpeq_epi8(a, zero));         // terminator in a
            if (ne || nul) break;   // scalar loop produces the exact comparison result
            p1 += 16; p2 += 16; n -= 16;
        }
    }

    while (n--) {
        unsigned char c1 = *p1;
        unsigned char c2 = *p2;

        if (c1 == c2) {
            if (c1 == 0) return 0;
            p1++; p2++;
            continue;
        }

        unsigned char lc1 = to_lower_ascii(c1);
        unsigned char lc2 = to_lower_ascii(c2);
        if (lc1 != lc2) {
            return (lc1 < lc2) ? -1 : 1;
        }

        if (c1 == 0) return 0;
        p1++; p2++;
    }
    return 0;
}

int __cdecl Hooked_strcmp(const char* s1, const char* s2) {
    if (s1 == s2) return 0;
    if (!s1 || !s2) return s1 ? 1 : -1;

    const unsigned char* p1 = (const unsigned char*)s1;
    const unsigned char* p2 = (const unsigned char*)s2;

    while ((((uintptr_t)p1 | (uintptr_t)p2) & 0xFFF) <= (0x1000u - 16)) {
        __m128i a = _mm_loadu_si128((const __m128i*)p1);
        __m128i b = _mm_loadu_si128((const __m128i*)p2);

        __m128i diff = _mm_cmpeq_epi8(a, b);
        int diffMask = _mm_movemask_epi8(diff) ^ 0xFFFF;
        
        __m128i zero = _mm_cmpeq_epi8(a, _mm_setzero_si128());
        int zeroMask = _mm_movemask_epi8(zero);

        if (diffMask || zeroMask) {
            unsigned long idx;
            _BitScanForward(&idx, diffMask | zeroMask);
            return p1[idx] - p2[idx];
        }

        p1 += 16;
        p2 += 16;
    }

    while (*p1 && (*p1 == *p2)) {
        p1++; p2++;
    }
    return *p1 - *p2;
}

bool InstallFastStrncmp() {
    void* target = (void*)0x0076E780;

    if (MH_CreateHook(target, (void*)Hooked_strnicmp, (void**)&g_orig) != MH_OK) {
        Log("[FastStrnicmp] Failed to create hook at 0x0076E780");
        return false;
    }

    if (MH_EnableHook(target) != MH_OK) {
        Log("[FastStrnicmp] Failed to enable hook");
        MH_RemoveHook(target);
        return false;
    }

    void* targetStrcmp = (void*)0x0040f9d0;
    if (MH_CreateHook(targetStrcmp, (void*)Hooked_strcmp, (void**)&g_orig_strcmp) == MH_OK) {
        MH_EnableHook(targetStrcmp);
        Log("[FastStrcmp] Installed: _strcmp replacement at 0x%p", targetStrcmp);
    }

    Log("[FastStrnicmp] Installed: _strnicmp replacement (1013 callers)");
    return true;
}

void UninstallFastStrncmp() {
    MH_DisableHook((void*)0x0076E780);
    MH_RemoveHook((void*)0x0076E780);
    MH_DisableHook((void*)0x0040f9d0);
    MH_RemoveHook((void*)0x0040f9d0);
}

void GetFastStrncmpStats(uint64_t* calls) {
    if (calls) *calls = 0;
}
