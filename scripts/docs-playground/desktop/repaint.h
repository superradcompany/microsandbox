#pragma once

typedef struct {
    int left, top, right, bottom;
} Rect;

typedef struct {
    Rect current, queued;
} Repaint;

// XDamage can report a new frame before the host acknowledges even one
// strip. Merge those reports separately so the current pass always advances.
static inline void invalidate(Repaint *paint, int x, int y, int w, int h) {
    Rect *r = &paint->queued;
    if (r->top == r->bottom) {
        *r = (Rect){x, y, x + w, y + h};
        return;
    }
    if (x < r->left) r->left = x;
    if (y < r->top) r->top = y;
    if (x + w > r->right) r->right = x + w;
    if (y + h > r->bottom) r->bottom = y + h;
}

// Replacing the X pixmap invalidates both the old coordinates and its pixels.
static inline void repaint_all(Repaint *paint, int w, int h) {
    *paint = (Repaint){.current = {0, 0, w, h}};
}

static inline int next_strip(Repaint *paint, int capacity, Rect *out) {
    Rect *r = &paint->current;
    if (r->top == r->bottom) {
        *r = paint->queued;
        paint->queued = (Rect){0};
    }
    if (r->top == r->bottom) return 0;
    const int rows = capacity / (r->right - r->left);
    if (!rows) return 0;
    *out = *r;
    if (out->bottom - out->top > rows) out->bottom = out->top + rows;
    r->top = out->bottom;
    return 1;
}
