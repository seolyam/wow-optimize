#pragma once

// Crash fix for sub_7668C0 at 0x007668C0.
// Called with NULL this during login screen cinematic rendering.
bool InstallCrashFix_7668D2();
