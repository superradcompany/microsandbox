#pragma once
#include <X11/Xlib.h>
#include <X11/extensions/XTest.h>
#include <err.h>
#include <fcntl.h>
#include <linux/input.h>
#include <unistd.h>

static int open_device(const char *name, int flags) {
    int fd = open(name, flags);
    if (fd < 0) err(1, "%s", name);
    return fd;
}

static void input(Display *dpy, int fd, int width, int height) {
    static int x, y, moved;
    struct input_event events[64];
    ssize_t n = read(fd, events, sizeof(events));
    if (n <= 0) err(1, "read input");
    for (size_t i = 0; i < (size_t)n / sizeof(*events); i++) {
        struct input_event e = events[i];
        if (e.type == EV_ABS) {
            if (e.code == ABS_X) x = e.value * width / 32768;
            if (e.code == ABS_Y) y = e.value * height / 32768;
            moved = 1;
        } else if (e.type == EV_SYN && moved) {
            XTestFakeMotionEvent(dpy, 0, x, y, 0);
            moved = 0;
        } else if (e.type == EV_KEY && e.code >= BTN_LEFT && e.code <= BTN_MIDDLE) {
            const int buttons[] = {1, 3, 2};
            XTestFakeButtonEvent(dpy, buttons[e.code - BTN_LEFT], e.value, 0);
        } else if (e.type == EV_KEY && e.code < 248 && e.value != 2) {
            // XKB's evdev map starts eight codes above Linux's key codes.
            XTestFakeKeyEvent(dpy, e.code + 8, e.value, 0);
        } else if (e.type == EV_REL && e.code == REL_WHEEL) {
            int button = e.value > 0 ? 4 : 5;
            XTestFakeButtonEvent(dpy, button, True, 0);
            XTestFakeButtonEvent(dpy, button, False, 0);
        }
    }
    XFlush(dpy);
}
