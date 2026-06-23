#pragma once

// Hooks sub_42BE30 (MPQ Type 32 deflate decompressor) with an SSE2-accelerated
// inline replacement. The original calls memcpy/memset per opcode byte;
// the SSE2 version processes 16 bytes at a time, eliminating call overhead.
bool InstallMpqDeflateSSE2();
