#pragma once

// Frame-scoped event deduplication for FrameScript_SignalEvent (0x81AC90).
// Suppresses duplicate (frame_ptr, event_id) firings within a single frame.
// Invalidation occurs at frame boundary via OnFrame().
bool InstallFrameEventDedup();
void FrameEventDedup_OnFrame();
