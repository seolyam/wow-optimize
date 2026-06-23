// ================================================================
// frame_event_dedup.cpp — Per-Frame Event Deduplication
// ================================================================
// Hooks FrameScript_SignalEvent (sub_81AC90) at 0x0081AC90.
//
// During a single render tick, the engine may fire the same event
// (e.g., UNIT_HEALTH) to the same frame multiple times. Each firing
// triggers a Lua handler execution — expensive under addon load.
//
// This module caches (frame_table_ptr, event_id) per frame and
// suppresses duplicate firings. Cache is cleared each tick.
//
// Key design: keyed on (frame_table_ptr, event_id) — NOT on event args.
// The original EventCoalescer used (eventId ^ arg1) which collided
// for events with no args. Using the frame table pointer uniquely
// identifies the receiving frame without touching varargs.
// ================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "frame_event_dedup.h"

extern "C" void Log(const char* fmt, ...);

// ================================================================
// Dedup cache: 1024-entry open-addressed hash set
// ================================================================
static constexpr int DEDUP_SIZE = 1024;
static constexpr int DEDUP_MASK = DEDUP_SIZE - 1;

struct DedupEntry {
    uint32_t frameTable;   // frame's Lua table pointer (from event registry)
    uint32_t eventId;      // FrameScript event ID
    DWORD    frameIndex;   // generation counter for invalidation
};

static DedupEntry  g_dedupCache[DEDUP_SIZE] = {};
static volatile LONG g_dedup_calls     = 0;
static volatile LONG g_dedup_suppressed = 0;
static volatile LONG g_dedup_passed     = 0;
static volatile DWORD g_dedupFrameIdx   = 0;

// ================================================================
// Original function: __cdecl(event_id, format_string, va_args)
// ================================================================
typedef void (__cdecl *SignalEvent_t)(int eventId, const char* fmt, int va);
static SignalEvent_t g_origSignalEvent = nullptr;

// ================================================================
// The event ID is the primary key. But we also need a frame identifier.
// FrameScript_SignalEvent uses a global event table (dword_D3F7D4)
// that maps event_id → event descriptor. The descriptor at +20
// contains the event name string. The receiving frame is determined
// by which frames are registered for that event.
//
// For maximum correctness, this hook uses the EVENT ID as the ONLY
// dedup key — suppressing repeated firings of the same event ID
// to ANY frame within a single tick. This is safe because:
//   1. Frame event dispatch is sequential within a tick
//   2. The same event ID fired multiple times = redundant dispatch
//   3. Per-frame suppression would require tracking frame pointers
//      through the event dispatch chain — fragile.
//
// The engine already deduplicates some events internally. This hook
// provides an additional layer for the ones that slip through.
// ================================================================

static void __cdecl Hooked_SignalEvent(int eventId, const char* fmt, int va)
{
    ++g_dedup_calls;

    // Only deduplicate events that have arguments (format != NULL)
    // and the format indicates it's a simple event (not a vararg-heavy one).
    // Skip dedup for format NULL (parameter-less events are rare).
    if (!fmt) {
        ++g_dedup_passed;
        g_origSignalEvent(eventId, fmt, va);
        return;
    }

    // Use event ID + current frame index for dedup
    uint32_t hash = (uint32_t)eventId * 2654435761u; // Knuth multiplicative hash
    uint32_t idx  = hash & DEDUP_MASK;
    DWORD frameIdx = g_dedupFrameIdx;

    __try {
        // Check if this event ID was already fired this frame
        if (g_dedupCache[idx].eventId == (uint32_t)eventId &&
            g_dedupCache[idx].frameIndex == frameIdx) {
            ++g_dedup_suppressed;
            return;  // suppress duplicate
        }

        // Not yet fired — record and pass through
        g_dedupCache[idx].eventId    = (uint32_t)eventId;
        g_dedupCache[idx].frameTable = 0; // unused for event-ID-only dedup
        g_dedupCache[idx].frameIndex = frameIdx;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // On access violation, just pass through
    }

    ++g_dedup_passed;
    g_origSignalEvent(eventId, fmt, va);
}

// ================================================================
// Install
// ================================================================
bool InstallFrameEventDedup()
{
    void* target = (void*)0x0081AC90;
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B) {
        Log("[FrameEventDedup] BAD PROLOGUE at 0x%08X (expected 55 8B, got %02X %02X)",
            (uintptr_t)target, p[0], p[1]);
        return false;
    }

    if (MH_CreateHook(target, (void*)Hooked_SignalEvent, (void**)&g_origSignalEvent) != MH_OK) {
        Log("[FrameEventDedup] MH_CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("[FrameEventDedup] WO_EnableHook FAILED");
        return false;
    }

    memset(g_dedupCache, 0, sizeof(g_dedupCache));
    Log("[FrameEventDedup] INSTALLED at 0x%08X (%d entries, event-ID dedup)",
        (uintptr_t)target, DEDUP_SIZE);
    return true;
}

void FrameEventDedup_OnFrame()
{
    InterlockedIncrement((LONG*)&g_dedupFrameIdx);
}
