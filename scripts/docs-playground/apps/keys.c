#include "doomkeys.h"

// Linux evdev key codes, indexed by their stable numeric values to avoid
// collisions between the two sets of KEY_* names.
unsigned char translate(unsigned code) {
    static const unsigned char keys[] = {
        [1] = KEY_ESCAPE, [2] = '1', [3] = '2', [4] = '3', [5] = '4',
        [6] = '5', [7] = '6', [8] = '7', [9] = '8', [10] = '9', [11] = '0',
        [12] = KEY_MINUS, [13] = KEY_EQUALS, [14] = KEY_BACKSPACE, [15] = KEY_TAB,
        [17] = KEY_UPARROW, [18] = KEY_USE, [21] = 'y', [28] = KEY_ENTER,
        [29] = KEY_FIRE, [30] = KEY_STRAFE_L, [31] = KEY_DOWNARROW,
        [32] = KEY_STRAFE_R, [42] = KEY_RSHIFT, [49] = 'n', [54] = KEY_RSHIFT,
        [57] = KEY_FIRE, [97] = KEY_FIRE, [103] = KEY_UPARROW,
        [105] = KEY_LEFTARROW, [106] = KEY_RIGHTARROW, [108] = KEY_DOWNARROW,
    };
    return code < sizeof(keys) ? keys[code] : 0;
}
