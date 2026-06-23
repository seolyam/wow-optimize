#pragma once

// Fixes ERROR #134: "Driver internal error on EvictManagedResources()"
// DXVK returns D3DERR_DEVICEREMOVED during world loading screen transition.
// Hooks CGxD3dDevice::EvictManagedResources assert checks at 0x68E450 + 0x69FDC0.
bool InstallCrashFix_EvictManagedResources();
