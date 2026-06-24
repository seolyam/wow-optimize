#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "version.h"
#include "cvar_null_guard.h"

extern "C" void Log(const char* fmt, ...);

// Guard 1: sub_7668C0 CVar::Set NULL this check
typedef char (__fastcall *Sub7668C0_t)(void* ecx, void* edx, char* Str1, char a3, char a4, char a5, char a6);
static Sub7668C0_t g_orig7668C0 = nullptr;

static char __fastcall Hooked_7668C0(void* ecx, void* edx, char* Str1, char a3, char a4, char a5, char a6)
{
    if ((uintptr_t)ecx < 0x10000) return 1;
    return g_orig7668C0(ecx, edx, Str1, a3, a4, a5, a6);
}

// Guard 2: sub_4C5DC0 NULL CVar dereference at dword_B4A3A4 + 0x30
// dword_B4A3A4 = CVar "Sound_EnableSoundWhenGameIsInBG" may not exist
typedef int (__cdecl *Sub4C5DC0_t)(void* a1);
static Sub4C5DC0_t g_orig4C5DC0 = nullptr;

static int __cdecl Hooked_4C5DC0(void* a1)
{
    // Check if dword_B4A3A4 CVar is registered
    uintptr_t* cvar = (uintptr_t*)0x00B4A3A4;
    if (*cvar < 0x10000) return 1;  // CVar not registered, return safely
    return g_orig4C5DC0(a1);
}

bool InstallCvarNullGuard()
{
    void* t1 = (void*)0x007668C0;
    if (WineSafe_CreateHook(t1, (void*)Hooked_7668C0, (void**)&g_orig7668C0) == MH_OK)
        MH_EnableHook(t1);

    void* t2 = (void*)0x004C5DC0;
    if (WineSafe_CreateHook(t2, (void*)Hooked_4C5DC0, (void**)&g_orig4C5DC0) == MH_OK)
        MH_EnableHook(t2);

    Log("[CvarGuard] ACTIVE -- sub_7668C0 and sub_4C5DC0 NULL guards");
    return true;
}
