#include <windows.h>
#include <MinHook.h>
#include <cstdint>
#include <emmintrin.h>
#include "version.h"
#include "mpq_decompress_mt.h"

extern "C" void Log(const char* fmt, ...);

// ================================================================
// SSE2-accelerated MPQ Type 32 deflate decompressor
// Replaces sub_42BE30 at 0x0042BE30
//
// Original: __cdecl(dst, outSize, src, srcSize)
//   Reads 4-byte big-endian output size header, then processes opcodes:
//     bit 7=1: COPY  (op&0x7F)+1 bytes from src to dst
//     bit 7=0: ZERO  (op&0x7F)+3 bytes of zeros to dst
//   Clamps each run to remaining totalSize to prevent overflow.
//   Returns 1 on success, 0 if srcSize < 5.
//
// The SSE2 version inlines memcpy/memset with 16-byte vector ops.
// ================================================================

typedef char (__cdecl *MpqDeflate_t)(char* dst, unsigned int* outSize, unsigned char* src, unsigned int srcSize);
static MpqDeflate_t g_origMpqDeflate = nullptr;
static volatile LONG g_deflate32_calls = 0;

static char __cdecl HookedMpqDeflate(char* dst, unsigned int* outSize,
                                       unsigned char* src, unsigned int srcSize)
{
    ++g_deflate32_calls;

    if (srcSize < 5) return 0;

    // Validate pointers
    uintptr_t d = (uintptr_t)dst;
    uintptr_t s = (uintptr_t)src;
    uintptr_t o = (uintptr_t)outSize;
    if (d < 0x10000 || d > 0xBFFF0000) return g_origMpqDeflate(dst, outSize, src, srcSize);
    if (s < 0x10000 || s > 0xBFFF0000) return g_origMpqDeflate(dst, outSize, src, srcSize);
    if (o < 0x10000 || o > 0xBFFF0000) return g_origMpqDeflate(dst, outSize, src, srcSize);

    // Read big-endian output size from header
    unsigned int totalSize = ((unsigned int)src[0] << 24) |
                             ((unsigned int)src[1] << 16) |
                             ((unsigned int)src[2] <<  8) |
                              (unsigned int)src[3];
    *outSize = totalSize;
    if (totalSize == 0) return 1;

    unsigned char* pos = src + 4;
    const unsigned char* end = src + srcSize;

    __try {
        while (pos < end) {
            unsigned char op = *pos++;

            unsigned int len;
            if (op & 0x80) {
                // ---- COPY: bit 7 = 1, length = (op & 0x7F) + 1 (1..128) ----
                len = (op & 0x7F) + 1;
                if (len > totalSize) len = totalSize;
                if (len > (unsigned int)(end - pos)) len = (unsigned int)(end - pos);

                // SSE2 copy for >= 16 bytes
                unsigned int len16 = len & ~15u;
                if (len16) {
                    const unsigned char* src16 = pos;
                    char* dst16 = dst;
                    for (unsigned int i = 0; i < len16; i += 16) {
                        __m128i v = _mm_loadu_si128((const __m128i*)(src16 + i));
                        _mm_storeu_si128((__m128i*)(dst16 + i), v);
                    }
                    pos   += len16;
                    dst   += len16;
                    len   -= len16;
                }
                // Scalar tail
                if (len) {
                    for (unsigned int i = 0; i < len; ++i)
                        dst[i] = pos[i];
                    pos += len;
                    dst += len;
                }
                totalSize -= (len16 + len);
            } else {
                // ---- ZERO FILL: bit 7 = 0, length = (op & 0x7F) + 3 (3..130) ----
                len = (op & 0x7F) + 3;
                if (len > totalSize) len = totalSize;

                // SSE2 zero fill for >= 16 bytes
                unsigned int len16 = len & ~15u;
                if (len16) {
                    const __m128i z = _mm_setzero_si128();
                    char* dst16 = dst;
                    for (unsigned int i = 0; i < len16; i += 16) {
                        _mm_storeu_si128((__m128i*)(dst16 + i), z);
                    }
                    dst += len16;
                    len -= len16;
                }
                // Scalar tail
                if (len) {
                    for (unsigned int i = 0; i < len; ++i)
                        dst[i] = 0;
                    dst += len;
                }
                totalSize -= (len16 + len);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return g_origMpqDeflate(dst, outSize, src, srcSize);
    }

    return 1;
}

bool InstallMpqDeflateSSE2()
{
#if TEST_DISABLE_MPQ_DECOMPRESS_MT
    Log("[MPQDeflateSSE2] DISABLED via TEST_DISABLE_MPQ_DECOMPRESS_MT");
    return false;
#else
    void* target = (void*)0x0042BE30;
    if (MH_CreateHook(target, (void*)HookedMpqDeflate, (void**)&g_origMpqDeflate) != MH_OK) {
        Log("[MPQDeflateSSE2] MH_CreateHook FAILED at 0x%08X", (uintptr_t)target);
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("[MPQDeflateSSE2] WO_EnableHook FAILED at 0x%08X", (uintptr_t)target);
        return false;
    }
    Log("[MPQDeflateSSE2] Hook installed at 0x%08X", (uintptr_t)target);
    return true;
#endif
}
