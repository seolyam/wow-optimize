#pragma once

// Per-call-site inline cache for luaD_precall (0x856550).
// Caches (closure*, nargs) → validated call info, skipping
// the type check and stack setup on repeated calls to the
// same C function from the same call site.
bool InstallLuaPrecallCache();
void LuaPrecallCache_OnFrame();
