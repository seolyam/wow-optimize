// event_name_inline.cpp — Inline LRU cache for FrameScript event name lookups
//
// IDA-verified: sub_81B510 (14 instructions) calls sub_4BC410 (hash-table walk
//     → sub_76F640 [hash] → sub_76E780 [strnicmp per bucket]).
// This is called on EVERY FrameScript event dispatch (4000+ call sites).
//
// The inline cache bypasses the entire hash-table walk: FNV-1a of the event name
// → 4-slot LRU → direct pointer return. On miss, calls the original and fills
// the cache. String-identity checked (pointer compare for the common case where
// addons re-use the same interned event-name TString).
//
// Gated by TEST_DISABLE_EVENT_NAME_INLINE (default 0).

#include "event_name_inline.h"
#include "MinHook.h"
#include "version.h"
#include <windows.h>
#include <cstdint>
#include <atomic>

extern "C" void Log(const char* fmt, ...);

#if !TEST_DISABLE_EVENT_NAME_INLINE

// Statistics
static std::atomic<uint64_t> g_hits{0};
static std::atomic<uint64_t> g_misses{0};

// Original: int __cdecl sub_81B510(const char* eventName)
// Returns the event info pointer (eventName + 0x18 from the hash entry)
typedef int (__cdecl *EventNameLookup_t)(const char* eventName);
static EventNameLookup_t orig_EventNameLookup = nullptr;

// Inline LRU cache: 32 slots, single-set 4-way. FNV-1a hash, string-pointer
// identity check. FrameScript event names are interned TStrings, so pointer
// equality catches the dominant case without strcmp overhead.
static constexpr int EV_CACHE_SLOTS = 32;
static constexpr int EV_CACHE_WAYS  = 4;
static constexpr int EV_CACHE_MASK  = EV_CACHE_SLOTS - 1;

struct EvCacheEntry {
    const char* name;   // interned string pointer (identity check)
    int         result; // cached event info pointer
    uint8_t     lru;    // 0-3, higher = more recent
    bool        valid;
};

static EvCacheEntry g_evCache[EV_CACHE_SLOTS][EV_CACHE_WAYS] = {};

// FNV-1a hash of the event name string
static inline uint32_t EvHash(const char* s) {
    uint32_t h = 0x811C9DC5u;
    while (*s) { h ^= (uint8_t)*s++; h *= 0x01000193u; }
    return h;
}

static int __cdecl Hooked_EventNameLookup(const char* eventName) {
    if (!eventName || (uintptr_t)eventName < 0x10000 || (uintptr_t)eventName > 0xBFFF0000)
        return orig_EventNameLookup(eventName);

    // Cache lookup: FNV-1a hash → 4-way set
    uint32_t h = EvHash(eventName);
    int slot = (int)(h & EV_CACHE_MASK);
    EvCacheEntry* set = g_evCache[slot];

    __try {
        // Check all 4 ways — string-pointer identity is sufficient because
        // FrameScript event names are interned TStrings (same pointer = same string).
        for (int way = 0; way < EV_CACHE_WAYS; way++) {
            if (set[way].valid && set[way].name == eventName) {
                // Cache hit — promote LRU
                set[way].lru = 3;
                for (int i = 0; i < EV_CACHE_WAYS; i++)
                    if (i != way && set[i].lru > 0) set[i].lru--;
                g_hits++;
                return set[way].result;
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}

    // Cache miss — call original hash-table walk
    int result = orig_EventNameLookup(eventName);

    // Fill cache: find LRU=0 or invalid slot
    if (result > 0) {
        int victim = -1;
        for (int way = 0; way < EV_CACHE_WAYS; way++) {
            if (!set[way].valid) { victim = way; break; }
        }
        if (victim == -1) {
            for (int way = 0; way < EV_CACHE_WAYS; way++) {
                if (set[way].lru == 0) { victim = way; break; }
            }
        }
        if (victim == -1) victim = 0;

        set[victim].name   = eventName;
        set[victim].result = result;
        set[victim].lru    = 3;
        set[victim].valid  = true;
        for (int i = 0; i < EV_CACHE_WAYS; i++)
            if (i != victim && set[i].lru > 0) set[i].lru--;
    }

    g_misses++;
    return result;
}

bool InstallEventNameInline() {
    void* target = (void*)0x0081B510;

    // Verify prologue: push ebp; mov ebp, esp
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B) {
        Log("[EventNameInline] BAD PROLOGUE at 0x%08X — skipping", (uintptr_t)target);
        return false;
    }

    if (WineSafe_CreateHook(target, (void*)Hooked_EventNameLookup, (void**)&orig_EventNameLookup) != MH_OK) {
        Log("[EventNameInline] CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("[EventNameInline] Enable FAILED");
        return false;
    }

    memset(g_evCache, 0, sizeof(g_evCache));
    Log("[EventNameInline] ACTIVE: 32×4 LRU inline cache at 0x81B510 (4000+ FrameScript xrefs)");
    return true;
}

void ShutdownEventNameInline() {
    MH_DisableHook((void*)0x0081B510);
    uint64_t h = g_hits.load(), m = g_misses.load();
    if (h + m > 0)
        Log("[EventNameInline] Stats: %llu hits, %llu misses (%.1f%% hit rate)",
            h, m, 100.0 * h / (h + m));
}

#else

bool InstallEventNameInline() {
    Log("[EventNameInline] DISABLED (test toggle)");
    return false;
}
void ShutdownEventNameInline() {}

#endif