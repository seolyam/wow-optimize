#pragma once

// Hooks sub_772AA0 (central FatalCondition assertion helper) to
// suppress all ERROR #134 (0x85100086) dialogs. 30+ callers in
// model/texture loading, D3D, and CRT heap checks.
bool InstallCrashFix_FatalCondition();
