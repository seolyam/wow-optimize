#pragma once

// Parallel BLP mip-level decompression via dedicated worker pool.
// Hooks sub_6AFFD0 (BLP::decompress, per-mip loop) at 0x6AFFD0.
// When a texture has >= 4 mip levels, splits decoding across workers.
bool InstallTextureDecodeMT();
