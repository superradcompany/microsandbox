// Round the floating JWM tray once, without running a compositor. X11 keeps
// the shape after this client exits. A full-width panel stays rectangular.
#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/extensions/shape.h>

static int is_dock(Display *dpy, Window window, Atom type, Atom dock) {
    Atom actual;
    int format;
    unsigned long count, remaining;
    unsigned char *data = NULL;
    int status = XGetWindowProperty(dpy, window, type, 0, 1, False, XA_ATOM,
                                    &actual, &format, &count, &remaining, &data);
    int matches = status == Success && actual == XA_ATOM && format == 32 &&
                  count == 1 && *(Atom *)data == dock;
    XFree(data);
    return matches;
}

int main(void) {
    Display *dpy = XOpenDisplay(NULL);
    if (!dpy) return 1;
    Atom type = XInternAtom(dpy, "_NET_WM_WINDOW_TYPE", False);
    Atom dock = XInternAtom(dpy, "_NET_WM_WINDOW_TYPE_DOCK", False);
    Window root = DefaultRootWindow(dpy), parent, *children;
    unsigned int count;
    if (!XQueryTree(dpy, root, &root, &parent, &children, &count)) return 1;

    for (unsigned int i = 0; i < count; ++i) {
        Window win = children[i];
        XWindowAttributes a;
        if (!is_dock(dpy, win, type, dock) || !XGetWindowAttributes(dpy, win, &a)) continue;
        int w = a.width, h = a.height, r = 18;
        if (w >= DisplayWidth(dpy, DefaultScreen(dpy)) || w <= 2 * r || h <= 2 * r) continue;
        Pixmap mask = XCreatePixmap(dpy, win, w, h, 1);
        GC gc = XCreateGC(dpy, mask, 0, NULL);
        XSetForeground(dpy, gc, 0);
        XFillRectangle(dpy, mask, gc, 0, 0, w, h);
        XSetForeground(dpy, gc, 1);
        XFillRectangle(dpy, mask, gc, r, 0, w - 2 * r, h);
        XFillRectangle(dpy, mask, gc, 0, r, w, h - 2 * r);
        for (int x = 0; x <= w - 2 * r; x += w - 2 * r) {
            for (int y = 0; y <= h - 2 * r; y += h - 2 * r) {
                XFillArc(dpy, mask, gc, x, y, 2 * r, 2 * r, 0, 360 * 64);
            }
        }
        XShapeCombineMask(dpy, win, ShapeBounding, 0, 0, mask, ShapeSet);
        XFreeGC(dpy, gc);
        XFreePixmap(dpy, mask);
    }
    XFree(children);
    XCloseDisplay(dpy);
    return 0;
}
