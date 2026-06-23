#include "network_guid_sse2.h"
#include <emmintrin.h>
#include <windows.h>
#include <MinHook.h>
#include "version.h"

extern "C" void Log(const char* fmt, ...);

struct CDataStore {
    void**   vtable;         // +0x00: vtable pointer
    uint8_t* buffer;         // +0x04: data buffer base
    uint32_t base_offset;    // +0x08: subtracted from buffer ptr for effective addr
    uint32_t allocated_size; // +0x0C: allocated capacity in bytes
    uint32_t write_pos;      // +0x10: absolute write position
    uint32_t read_pos;       // +0x14: absolute read position
};

static uint8_t g_popcntLut[256];
static bool g_guidTablesInit = false;

typedef CDataStore* (__cdecl* GetWowGUID_t)(CDataStore*, uint64_t*);
static GetWowGUID_t pOrigGetWowGUID = nullptr;

typedef CDataStore* (__thiscall* PutWowGUID_t)(const uint64_t*, CDataStore*);
static PutWowGUID_t pOrigPutWowGUID = nullptr;

void InitNetworkGuidSSE2() {
    if (g_guidTablesInit) return;
    
    for (int i = 0; i < 256; ++i) {
        uint8_t count = 0;
        for (int b = 0; b < 8; ++b) {
            if (i & (1 << b)) count++;
        }
        g_popcntLut[i] = count;
    }
    g_guidTablesInit = true;
}

uint32_t FastUnpackGuidSSE2(const uint8_t* buffer, uint32_t remaining, uint64_t* out_guid) {
    if (remaining == 0) {
        *out_guid = 0;
        return 0;
    }
    
    uint8_t mask = buffer[0];
    if (mask == 0) {
        *out_guid = 0;
        return 1;
    }
    
    uint8_t count = g_popcntLut[mask];
    if (remaining < 1u + count) {
        *out_guid = 0;
        return 0; // Error, buffer underflow
    }
    
    // Fast unrolled branchless deposit.
    // Extremely fast on modern pipelines without relying on SSSE3 (pshufb) or BMI2 (pdep)
    uint64_t guid = 0;
    uint32_t pos = 1;
    
    if (mask & 1) guid |= ((uint64_t)buffer[pos++]) << 0;
    if (mask & 2) guid |= ((uint64_t)buffer[pos++]) << 8;
    if (mask & 4) guid |= ((uint64_t)buffer[pos++]) << 16;
    if (mask & 8) guid |= ((uint64_t)buffer[pos++]) << 24;
    if (mask & 16) guid |= ((uint64_t)buffer[pos++]) << 32;
    if (mask & 32) guid |= ((uint64_t)buffer[pos++]) << 40;
    if (mask & 64) guid |= ((uint64_t)buffer[pos++]) << 48;
    if (mask & 128) guid |= ((uint64_t)buffer[pos++]) << 56;
    
    *out_guid = guid;
    return 1 + count;
}

CDataStore* __cdecl Hooked_GetWowGUID(CDataStore* self, uint64_t* outGuid) {
    __try {
        if (self && outGuid && (uintptr_t)self >= 0x10000 && (uintptr_t)self < 0xBFFF0000 &&
            (uintptr_t)outGuid >= 0x10000 && (uintptr_t)outGuid < 0xBFFF0000) {
            
            uint8_t* effective_base = self->buffer - self->base_offset;
            uint32_t rp = self->read_pos;
            uint32_t wp = self->write_pos;
            if (rp < wp) {
                uint32_t remaining = wp - rp;
                uint32_t bytesRead = FastUnpackGuidSSE2(effective_base + rp, remaining, outGuid);
                if (bytesRead > 0) {
                    self->read_pos = rp + bytesRead;
                    return self;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // Fall back to original on any exception
    }
    return pOrigGetWowGUID(self, outGuid);
}

CDataStore* __fastcall Hooked_PutWowGUID(const uint64_t* guidPtr, void*, CDataStore* self) {
    __try {
        if (guidPtr && self && (uintptr_t)guidPtr >= 0x10000 && (uintptr_t)guidPtr < 0xBFFF0000 &&
            (uintptr_t)self >= 0x10000 && (uintptr_t)self < 0xBFFF0000) {
            
            uint64_t guid = *guidPtr;
            if (guid == 0) {
                uint32_t wp = self->write_pos;
                uint32_t end = self->base_offset + self->allocated_size;
                if (wp + 1 <= end) {
                    uint8_t* effective_base = self->buffer - self->base_offset;
                    effective_base[wp] = 0;
                    self->write_pos = wp + 1;
                    return self;
                }
            } else {
                uint8_t mask = 0;
                uint8_t bytes[8];
                int count = 0;
                
                for (int i = 0; i < 8; i++) {
                    uint8_t b = (uint8_t)(guid >> (i * 8));
                    if (b != 0) {
                        mask |= (1 << i);
                        bytes[count++] = b;
                    }
                }
                
                uint32_t wp = self->write_pos;
                uint32_t end = self->base_offset + self->allocated_size;
                if (wp + 1 + count <= end) {
                    uint8_t* effective_base = self->buffer - self->base_offset;
                    effective_base[wp] = mask;
                    memcpy(effective_base + wp + 1, bytes, count);
                    self->write_pos = wp + 1 + count;
                    return self;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // Fall back to original on any exception
    }
    return pOrigPutWowGUID(guidPtr, self);
}

bool InstallNetworkGuidSSE2Hooks() {
    InitNetworkGuidSSE2();
    
#if !TEST_DISABLE_NETWORK_GUID_SSE2
    Log("[NetworkGuid] Hooking CDataStore::GetWowGUID at 0x0076DC20");
    if (WineSafe_CreateHook((void*)0x0076DC20, (void*)Hooked_GetWowGUID, (void**)&pOrigGetWowGUID) != MH_OK) {
        Log("[NetworkGuid] Failed to create hook for GetWowGUID");
        return false;
    }
    if (WO_EnableHook((void*)0x0076DC20) != MH_OK) {
        Log("[NetworkGuid] Failed to enable hook for GetWowGUID");
        return false;
    }
    Log("[NetworkGuid] SSE2 GUID unpacking hook ACTIVE");

    Log("[NetworkGuid] Hooking CDataStore::PutWowGUID at 0x0076DC80");
    if (WineSafe_CreateHook((void*)0x0076DC80, (void*)Hooked_PutWowGUID, (void**)&pOrigPutWowGUID) != MH_OK) {
        Log("[NetworkGuid] Failed to create hook for PutWowGUID");
        return false;
    }
    if (WO_EnableHook((void*)0x0076DC80) != MH_OK) {
        Log("[NetworkGuid] Failed to enable hook for PutWowGUID");
        return false;
    }
    Log("[NetworkGuid] SSE2 GUID packing hook ACTIVE");
#endif

    return true;
}

void ShutdownNetworkGuidSSE2Hooks() {
#if !TEST_DISABLE_NETWORK_GUID_SSE2
    MH_DisableHook((void*)0x0076DC20);
    MH_DisableHook((void*)0x0076DC80);
#endif
}
