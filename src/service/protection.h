#pragma once
#include "engine.h"
namespace fg {
// Only called from the installed SYSTEM service; never from the desktop UI.
void applyProtection(bool hardMode);
void releaseProtection();
Json verifyInstalledIntegrity();
}
