#pragma once

// Post-parse Lua bytecode optimizer.
// Hooks luaY_parser (sub_861AD0 at 0x861AD0) to intercept
// compiled Proto after parsing and apply peephole optimizations:
//   1. Constant folding: LOADK + arithmetic → precomputed LOADK
//   2. Dead store elimination: consecutive stores to same register
bool InstallLuaBytecodeOpt();
