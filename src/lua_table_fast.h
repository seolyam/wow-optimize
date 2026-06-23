#pragma once

// Hooks luaV_gettable (0x857250) and luaV_settable (0x8573C0)
// with inline fast paths that skip the metatable resolution loop
// and the hash computation for common key types.
bool InstallLuaTableFast();
