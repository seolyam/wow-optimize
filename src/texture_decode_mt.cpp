// ================================================================
// texture_decode_mt.cpp — Parallel BLP Mip-Level Decompression
// ================================================================
// Hooks sub_6AFFD0 (BLP::decompress) at 0x006AFFD0.
//
// During texture loading, sub_6AFFD0 iterates through mip levels
// calling sub_6AFCE0 for each. Mip decodes are INDEPENDENT —
// each writes to a disjoint region of the output buffer.
//
// When numMips >= 4, the hook parallelizes: half on main thread,
// half on a dedicated worker. The worker calls sub_6AFCE0 directly
// for its assigned mips.
//
// Uses a simple event-based sync: main thread signals worker,
// worker completes and signals back.
// ================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cstdint>
#include <intrin.h>
#include "MinHook.h"
#include "version.h"
#include "texture_decode_mt.h"

extern "C" void Log(const char* fmt, ...);

// ================================================================
// Original function pointer
// ================================================================
typedef int (__fastcall *BmpDecompress_t)(void* self, void* edx, int a2, int a3, int* a4, unsigned int a5, int a6);
static BmpDecompress_t g_origDecompress = nullptr;

// Per-mip decoder — raw function pointer for worker thread
// The engine expects __thiscall (this in ecx); we call via inline asm
static inline int CallMipDecode(void* self, int a2, int a3, unsigned int mipLevel, void* outBuf, int a6) {
    int result;
    __asm {
        mov  ecx, self
        push a6
        push outBuf
        push mipLevel
        push a3
        push a2
        mov  eax, 0x006AFCE0
        call eax
        mov  result, eax
    }
    return result;
}

// ================================================================
// Worker thread state
// ================================================================
struct DecodeWorkItem {
    void*        self;           // BLP object (this pointer)
    int          a2;             // format param
    int          a3;             // pixel format
    unsigned int startMip;       // first mip for this worker
    unsigned int endMip;         // exclusive end
    int*         outputBufs;     // base of output buffer array
    int          a6;             // flag param
    HANDLE       doneEvent;      // signaled when complete
    volatile LONG result;        // 0 = not started, 1 = success, -1 = failed
};

static DecodeWorkItem g_workItem = {};
static HANDLE         g_workerThread = NULL;
static HANDLE         g_workerReady  = NULL;
static HANDLE         g_workAvailable = NULL;
static volatile bool  g_workerShutdown = false;
static bool           g_mtInit = false;

static volatile LONG g_blp_calls     = 0;
static volatile LONG g_blp_parallel  = 0;
static volatile LONG g_blp_serial    = 0;

// ================================================================
// Worker thread — waits for work, decodes assigned mips
// ================================================================
static DWORD WINAPI DecodeWorkerProc(LPVOID) {
    while (!g_workerShutdown) {
        WaitForSingleObject(g_workAvailable, INFINITE);
        if (g_workerShutdown) break;

        DecodeWorkItem* item = &g_workItem;
        int success = 1;

        __try {
            for (unsigned int mip = item->startMip; mip < item->endMip; ++mip) {
                void* outBuf = (void*)*(item->outputBufs + mip);
                if (!CallMipDecode(item->self, item->a2, item->a3, mip, outBuf, item->a6)) {
                    success = 0;
                    break;
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            success = 0;
        }

        item->result = success;
        SetEvent(item->doneEvent);
    }
    return 0;
}

// ================================================================
// Hooked BLP decompress
// __fastcall: ecx = this (matches __thiscall via MinHook)
// ================================================================
static int __fastcall Hooked_BLPDecompress(void* self, void* edx, int a2, int a3,
                                             int* a4, unsigned int a5, int a6)
{
    ++g_blp_calls;

    // Get total mip count from BLP object
    unsigned int totalMips = *(unsigned int*)((char*)self + 0x4A0); // this+1184

    // For small textures or single mips, use original
    if (totalMips < 4 || !g_mtInit) {
        ++g_blp_serial;
        return g_origDecompress(self, 0, a2, a3, a4, a5, a6);
    }

    // Split mips: main handles 0..mid, worker handles mid..total
    unsigned int mid = totalMips / 2;

    __try {
        // Prepare work item
        DecodeWorkItem* item = &g_workItem;
        item->self       = self;
        item->a2         = a2;
        item->a3         = a3;
        item->startMip   = mid;
        item->endMip     = totalMips;
        item->outputBufs = a4;
        item->a6         = a6;
        item->result     = 0;   // not yet started
        ResetEvent(item->doneEvent);

        // Signal worker
        SetEvent(g_workAvailable);

        // Main thread decodes mips 0..mid
        int mainResult = 1;
        for (unsigned int mip = 0; mip < mid; ++mip) {
            void* outBuf = (void*)*(a4 + mip);
            if (!CallMipDecode(self, a2, a3, mip, outBuf, a6)) {
                mainResult = 0;
                break;
            }
        }

        // Wait for worker (max 5 seconds — if worker hangs, we would block forever)
        DWORD waitResult = WaitForSingleObject(item->doneEvent, 5000);
        int workerResult = (waitResult == WAIT_OBJECT_0) ? item->result : 0;

        if (mainResult && workerResult) {
            ++g_blp_parallel;
            return 1;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // Worker might have been signaled — reset
    }

    // Fallback: if parallel failed, run original for remaining mips
    ++g_blp_serial;
    return g_origDecompress(self, 0, a2, a3, a4, a5, a6);
}

// ================================================================
// Install
// ================================================================
bool InstallTextureDecodeMT()
{
#if TEST_DISABLE_TEXTURE_DECODE_MT
    Log("[TextureDecodeMT] DISABLED via TEST_DISABLE_TEXTURE_DECODE_MT");
    return false;
#else
    // Create sync objects
    g_workItem.doneEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_workAvailable      = CreateEventA(NULL, FALSE, FALSE, NULL);

    if (!g_workItem.doneEvent || !g_workAvailable) {
        Log("[TextureDecodeMT] Failed to create sync objects");
        return false;
    }

    // Spawn worker thread
    g_workerThread = CreateThread(NULL, 0, DecodeWorkerProc, NULL, 0, NULL);
    if (!g_workerThread) {
        Log("[TextureDecodeMT] Failed to create worker thread");
        CloseHandle(g_workItem.doneEvent);
        CloseHandle(g_workAvailable);
        return false;
    }

    // Hook BLP decompress
    void* target = (void*)0x006AFFD0;
    unsigned char* p = (unsigned char*)target;
    // Verify prologue: push ebp (standard), push esi (__thiscall saves this)
    if (p[0] != 0x55 && p[0] != 0x56) {
        Log("[TextureDecodeMT] BAD PROLOGUE at 0x%08X (got %02X)",
            (uintptr_t)target, p[0]);
        return false;
    }

    if (MH_CreateHook(target, (void*)Hooked_BLPDecompress, (void**)&g_origDecompress) != MH_OK) {
        Log("[TextureDecodeMT] MH_CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("[TextureDecodeMT] WO_EnableHook FAILED");
        return false;
    }

    g_mtInit = true;
    Log("[TextureDecodeMT] INSTALLED at 0x%08X (1 worker, %u mip threshold)",
        (uintptr_t)target, 4u);
    return true;
#endif
}
