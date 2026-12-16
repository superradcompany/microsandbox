// X11 compositor for the browser. X owns client pixels, focus and input.
// The browser owns decorations and placement. It can move a window without
// asking the guest to redraw everything beneath it on every pointer event.
#include <X11/Xatom.h>
#include <X11/Xutil.h>
#include <X11/extensions/Xcomposite.h>
#include <X11/extensions/Xdamage.h>
#include <linux/fb.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include "input.h"
#include "repaint.h"

#define MAX_CLIENTS 128
typedef struct {
    Window id;
    Damage damage;
    Pixmap surface;
    int width, height, popup;
    Repaint repaint;
} Client;

static Display *dpy;
static Client clients[MAX_CLIENTS];
static uint32_t *fb;
static int capacity, busy;
static Atom delete_window, protocols;

static Client *find(Window id) {
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (clients[i].id == id) return &clients[i];
    return NULL;
}

static void resize(Client *c, int w, int h) {
    if (c->surface) XFreePixmap(dpy, c->surface);
    c->surface = XCompositeNameWindowPixmap(dpy, c->id);
    c->width = w;
    c->height = h;
    repaint_all(&c->repaint, w, h);
}

// Stream one dirty rectangle at a time. A large repaint may take several
// strips. The worker acknowledges after reading /dev/fb0, before the next
// strip can overwrite it. New damage coalesces during the round trip.
static void paint(void) {
    static unsigned next;
    if (busy) return;
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        Client *c = &clients[next++ % MAX_CLIENTS];
        Rect strip;
        if (!c->id || !next_strip(&c->repaint, capacity, &strip)) continue;
        int x = strip.left, y = strip.top;
        int w = strip.right - x, h = strip.bottom - y;
        XImage *im = XGetImage(dpy, c->surface, x, y, w, h, AllPlanes, ZPixmap);
        if (!im) continue;
        if (im->bits_per_pixel != 32 || im->bytes_per_line != w * 4)
            errx(1, "unexpected X pixel format");
        memcpy(fb, im->data, w * h * 4);
        XDestroyImage(im);
        // Mark intermediate strips so they don't inflate the frame counter.
        int more = strip.bottom < c->repaint.current.bottom;
        printf("paint %lu %d %d %d %d%s\n", c->id, x, y, w, h, more ? " more" : "");
        busy = 1;
        break;
    }
}

// The protocol is line based. Titles come from untrusted X clients.
static void describe(Client *c, int x, int y) {
    XClassHint hint = {0};
    Window owner = None;
    XGetTransientForHint(dpy, c->id, &owner);
    char *title = NULL;
    XGetClassHint(dpy, c->id, &hint);
    XFetchName(dpy, c->id, &title);
    if (title) title[strcspn(title, "\r\n")] = 0;
    if (hint.res_name) hint.res_name[strcspn(hint.res_name, " \r\n")] = 0;
    printf("window %lu %d %d %d %d %d %lu %.32s %.160s\n", c->id, x, y,
           c->width, c->height, c->popup, owner, hint.res_name ? hint.res_name : "-", title ? title : "");
    XFree(hint.res_name);
    XFree(hint.res_class);
    XFree(title);
}

static void mapped(Window id) {
    Client *c = find(0);
    XWindowAttributes a;
    if (!c || find(id) || !XGetWindowAttributes(dpy, id, &a) ||
        a.class == InputOnly || a.map_state != IsViewable) return;
    c->id = id;
    c->popup = a.override_redirect;
    XSelectInput(dpy, id, PropertyChangeMask);
    c->damage = XDamageCreate(dpy, id, XDamageReportRawRectangles);
    resize(c, a.width, a.height);
    if (!c->popup) XSetInputFocus(dpy, id, RevertToPointerRoot, CurrentTime);
    describe(c, a.x, a.y);
}

static void event(XEvent *e, int damage_event) {
    if (e->type == damage_event) {
        XDamageNotifyEvent *de = (XDamageNotifyEvent *)e;
        Client *c = find(de->drawable);
        if (c && de->area.x >= 0 && de->area.y >= 0 &&
            de->area.x + de->area.width <= c->width &&
            de->area.y + de->area.height <= c->height)
            invalidate(&c->repaint, de->area.x, de->area.y, de->area.width, de->area.height);
    } else if (e->type == MapNotify) {
        mapped(e->xmap.window);
    } else if (e->type == UnmapNotify) {
        Client *c = find(e->xunmap.window);
        if (!c) return;
        printf("gone %lu\n", c->id);
        XFreePixmap(dpy, c->surface);
        XDamageDestroy(dpy, c->damage);
        *c = (Client){0};
    } else if (e->type == ConfigureNotify) {
        XConfigureEvent *a = &e->xconfigure;
        Client *c = find(a->window);
        if (!c) return;
        if (a->width != c->width || a->height != c->height)
            resize(c, a->width, a->height);
        printf("bounds %lu %d %d %d %d\n", c->id, a->x, a->y, a->width, a->height);
    } else if (e->type == PropertyNotify && e->xproperty.atom == XA_WM_NAME) {
        Client *c = find(e->xproperty.window);
        if (c) describe(c, 0, 0);
    }
}

static void command(void) {
    char line[160], op;
    Window id;
    int x, y, w, h;
    if (!fgets(line, sizeof(line), stdin)) _exit(0);
    if (line[0] == 'a') { busy = 0; return; }
    int fields = sscanf(line, "%c %lu %d %d %d %d", &op, &id, &x, &y, &w, &h);
    if (fields < 2 || !id || !find(id)) return;
    if (op == 'g' && fields == 6 && w > 0 && h > 0 &&
        w <= DisplayWidth(dpy, 0) && h <= DisplayHeight(dpy, 0)) {
        XMoveResizeWindow(dpy, id, x, y, w, h);
    } else if (op == 'f') {
        XRaiseWindow(dpy, id);
        XSetInputFocus(dpy, id, RevertToPointerRoot, CurrentTime);
    } else if (op == 'm') {
        XLowerWindow(dpy, id);
    } else if (op == 'c') {
        // Let applications show their own save dialog before exiting.
        XEvent e = {0};
        e.xclient.type = ClientMessage;
        e.xclient.window = id;
        e.xclient.message_type = protocols;
        e.xclient.format = 32;
        e.xclient.data.l[0] = delete_window;
        e.xclient.data.l[1] = CurrentTime;
        XSendEvent(dpy, id, False, NoEventMask, &e);
    }
}

// A transient popup may disappear between a MapNotify and XGetImage.
static int stale(Display *display, XErrorEvent *e) {
    (void)display;
    if (e->error_code != BadWindow && e->error_code != BadPixmap &&
        e->error_code != BadDrawable && e->error_code != BadMatch)
        fprintf(stderr, "X error %u on request %u\n", e->error_code, e->request_code);
    return 0;
}

int main(void) {
    dpy = XOpenDisplay(NULL);
    if (!dpy) errx(1, "X server not ready");
    Window root = DefaultRootWindow(dpy);
    int base, error, major, minor;
    if (!XCompositeQueryVersion(dpy, &major, &minor) || !XDamageQueryExtension(dpy, &base, &error))
        errx(1, "missing X extensions");
    int fd = open_device("/dev/fb0", O_RDWR);
    struct fb_var_screeninfo info;
    if (ioctl(fd, FBIOGET_VSCREENINFO, &info) || info.bits_per_pixel != 32) errx(1, "bad framebuffer");
    capacity = info.xres * info.yres;
    fb = mmap(NULL, capacity * 4, PROT_WRITE | PROT_READ, MAP_SHARED, fd, 0);
    if (fb == MAP_FAILED) err(1, "framebuffer");
    delete_window = XInternAtom(dpy, "WM_DELETE_WINDOW", False);
    protocols = XInternAtom(dpy, "WM_PROTOCOLS", False);
    XSelectInput(dpy, root, SubstructureNotifyMask);
    XCompositeRedirectSubwindows(dpy, root, CompositeRedirectManual);
    XSync(dpy, False);
    XSetErrorHandler(stale);
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IOLBF, 0);
    puts("ready");
    struct pollfd fds[] = {
        {ConnectionNumber(dpy), POLLIN, 0}, {STDIN_FILENO, POLLIN, 0},
        {open_device("/dev/input/event0", O_RDONLY), POLLIN, 0},
        {open_device("/dev/input/event2", O_RDONLY), POLLIN, 0}
    };
    for (;;) {
        while (XPending(dpy)) {
            XEvent e;
            XNextEvent(dpy, &e);
            event(&e, base + XDamageNotify);
        }
        paint();
        if (XPending(dpy)) continue;
        if (poll(fds, 4, -1) < 0) err(1, "poll");
        if (fds[1].revents) command();
        for (int i = 2; i < 4; ++i)
            if (fds[i].revents & POLLIN)
                input(dpy, fds[i].fd, DisplayWidth(dpy, 0), DisplayHeight(dpy, 0));
    }
}
