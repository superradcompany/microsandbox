#include <assert.h>
#include "repaint.h"

int main(void) {
    Repaint paint = {0};
    Rect strip;
    const int capacity = 1024 * 1024;
    assert(!next_strip(&paint, capacity, &strip));

    // Expanded Retina playground. A new window redraw arrives between
    // every pair of strips, including while the toolbar is being painted.
    repaint_all(&paint, 2556, 2172);
    for (int pass = 0; pass < 3; pass++) {
        int y = pass ? 90 : 0;
        for (int i = 0; i < 6; i++) {
            assert(next_strip(&paint, capacity, &strip));
            assert(strip.top == y && strip.bottom > y);
            assert(strip.left == 0 && strip.right == 2556);
            assert((strip.bottom - y) * 2556 <= capacity);
            y = strip.bottom;
            invalidate(&paint, 0, 90, 2556, 2082);
        }
        assert(y == 2172);
    }

    // A resize in mid-paint discards the old strips and queued damage.
    assert(next_strip(&paint, capacity, &strip));
    invalidate(&paint, 1000, 1800, 300, 200);
    repaint_all(&paint, 800, 600);
    assert(next_strip(&paint, capacity, &strip));
    assert(strip.top == 0 && strip.left == 0 && strip.right == 800 && strip.bottom == 600);
    assert(!next_strip(&paint, capacity, &strip));
    invalidate(&paint, 10, 25, 50, 40);
    invalidate(&paint, 5, 40, 10, 50);
    assert(next_strip(&paint, capacity, &strip));
    assert(strip.left == 5 && strip.right == 60 && strip.top == 25 && strip.bottom == 90);
    assert(!next_strip(&paint, capacity, &strip));
}
