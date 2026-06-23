#pragma once

// Crash fix for sub_873060 at 0x00873060.
// dword_D43024 is dereferenced without NULL check during early render init.
// Adds a NULL guard at the hook level.
bool InstallCrashFix_87307D();
