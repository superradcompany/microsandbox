// SPDX-License-Identifier: GPL-2.0-or-later
// Native X11 frontend for the Linux playground. Keep the game's small
// surface in Xvfb and let the desktop compositor scale it once for display.
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/XKBlib.h>
#include <err.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "doomgeneric.h"

unsigned char translate(unsigned code);

static Display *display;
static Window window;
static XImage *image;
static Atom delete_window;
static unsigned char held[256];
static int redraw = 1;

void DG_Init(void) {
    display = XOpenDisplay(NULL);
    if (!display) errx(1, "cannot open X display");
    const int screen = DefaultScreen(display);
    window = XCreateSimpleWindow(display, RootWindow(display, screen), 0, 0,
                                 DOOMGENERIC_RESX, DOOMGENERIC_RESY, 0, 0, 0);
    XClassHint hint = { "freedoom", "Freedoom" };
    XSetClassHint(display, window, &hint);
    XStoreName(display, window, "Freedoom");
    delete_window = XInternAtom(display, "WM_DELETE_WINDOW", False);
    XSetWMProtocols(display, window, &delete_window, 1);
    XSelectInput(display, window, KeyPressMask | KeyReleaseMask | ButtonPressMask |
                 ButtonReleaseMask | FocusChangeMask | ExposureMask);
    XkbSetDetectableAutoRepeat(display, True, NULL);
    image = XCreateImage(display, DefaultVisual(display, screen), DefaultDepth(display, screen),
                         ZPixmap, 0, (char *)DG_ScreenBuffer, DOOMGENERIC_RESX,
                         DOOMGENERIC_RESY, 32, 0);
    if (!image || image->bits_per_pixel != 32 || image->bytes_per_line != DOOMGENERIC_RESX * 4)
        errx(1, "unexpected X11 pixel format");
    XMapWindow(display, window);
}

void DG_DrawFrame(void) {
    // An unchanged frame still triggers XDamage and a full framebuffer read.
    // Compare the actual pixels so we keep every visible change, even in menus.
    static uint32_t previous[DOOMGENERIC_RESX * DOOMGENERIC_RESY];
    if (!redraw && !memcmp(previous, image->data, sizeof(previous))) return;
    memcpy(previous, image->data, sizeof(previous));
    redraw = 0;
    XPutImage(display, window, DefaultGC(display, DefaultScreen(display)), image,
              0, 0, 0, 0, image->width, image->height);
    XFlush(display);
}

void DG_SleepMs(uint32_t ms) { usleep(ms * 1000); }

uint32_t DG_GetTicksMs(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

void DG_SetWindowTitle(const char *title) { (void)title; }

int DG_GetKey(int *pressed, unsigned char *key) {
    // Focus can move to Terminal before the key-up reaches this window.
    // Drain held keys first, returning one engine event per call.
    static unsigned release;
    for (;;) {
        while (release) {
            unsigned k = --release;
            if (held[k]) {
                held[k] = 0;
                *key = k;
                *pressed = 0;
                return 1;
            }
        }
        if (!XPending(display)) return 0;
        XEvent e;
        XNextEvent(display, &e);
        if (e.type == ClientMessage && (Atom)e.xclient.data.l[0] == delete_window)
            exit(0);
        if (e.type == Expose) {
            // X11 can discard window contents without a change in game state.
            redraw = 1;
            continue;
        }
        if (e.type == FocusOut) {
            release = sizeof(held);
            continue;
        }
        if (e.type == KeyPress || e.type == KeyRelease) {
            // msb-windows maps evdev codes to X keycodes with an offset of 8.
            *key = translate(e.xkey.keycode - 8);
            *pressed = e.type == KeyPress;
        } else if (e.type == ButtonPress || e.type == ButtonRelease) {
            if (e.xbutton.button != Button1 && e.xbutton.button != Button3) continue;
            *key = translate(e.xbutton.button == Button1 ? 57 : 18);
            *pressed = e.type == ButtonPress;
        } else continue;
        if (!*key || held[*key] == *pressed) continue;
        held[*key] = *pressed;
        return 1;
    }
}

int main(int argc, char **argv) {
    doomgeneric_Create(argc, argv);
    for (;;) doomgeneric_Tick();
}
