#pragma once

// Frame-scoped cache for FrameScript_GetObject (0x4A81B0).
// Called by 300+ UI methods per frame to resolve (frame_table, type_id)
// into a C++ object pointer. Cache entries are invalidated each frame.
bool InstallFrameObjectCache();
void FrameObjectCache_OnFrame();
