// Connect a headless X server to the VM's framebuffer and evdev devices.
// This kernel has no virtual consoles for the usual Xorg console driver.
#include <X11/Xlib.h>
#include <X11/XWDFile.h>
#include <X11/extensions/Xdamage.h>
#include <arpa/inet.h>
#include <err.h>
#include <fcntl.h>
#include <linux/fb.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "input.h"

// Xvfb -fbdir stores an XWD header and palette in network byte order,
// followed by the live, native-endian XRGB pixels. Both surfaces are shared.
static uint32_t *map_screen(int width, int height) {
    int fd = open_device("/tmp/Xvfb_screen0", O_RDONLY);
    struct stat st;
    if (fstat(fd, &st) || st.st_size < (off_t)sizeof(XWDFileHeader)) errx(1, "missing XWD header");
    XWDFileHeader *h = mmap(NULL, st.st_size, PROT_READ, MAP_SHARED, fd, 0);
    if (h == MAP_FAILED) err(1, "map Xvfb");
    size_t start = ntohl(h->header_size) + (size_t)ntohl(h->ncolors) * sizeof(XWDColor);
    if (ntohl(h->bits_per_pixel) != 32 || ntohl(h->bytes_per_line) != (unsigned)width * 4 ||
        start + (size_t)width * height * 4 > (size_t)st.st_size)
        errx(1, "unexpected Xvfb layout");
    return (uint32_t *)((char *)h + start);
}

int main(void) {
    Display *dpy = NULL;
    for (int i = 0; i < 300 && !dpy; i++) {
        dpy = XOpenDisplay(NULL);
        if (!dpy) usleep(50000);
    }
    if (!dpy) errx(1, "X server did not start");
    int width = DisplayWidth(dpy, 0), height = DisplayHeight(dpy, 0);
    size_t bytes = (size_t)width * height * 4;
    int fd = open_device("/dev/fb0", O_RDWR);
    struct fb_var_screeninfo info;
    if (ioctl(fd, FBIOGET_VSCREENINFO, &info) || info.xres != (unsigned)width ||
        info.yres != (unsigned)height || info.bits_per_pixel != 32)
        errx(1, "X server and framebuffer dimensions differ");
    uint32_t *fb = mmap(NULL, bytes, PROT_WRITE | PROT_READ, MAP_SHARED, fd, 0);
    if (fb == MAP_FAILED) err(1, "map framebuffer");
    uint32_t *screen = map_screen(width, height);
    struct pollfd fds[] = {
        {ConnectionNumber(dpy), POLLIN, 0},
        {open_device("/dev/input/event0", O_RDONLY), POLLIN, 0},
        {open_device("/dev/input/event2", O_RDONLY), POLLIN, 0},
    };
    int base, error;
    if (!XDamageQueryExtension(dpy, &base, &error)) errx(1, "missing XDamage");
    XDamageCreate(dpy, DefaultRootWindow(dpy), XDamageReportRawRectangles);
    XSync(dpy, False);
    memcpy(fb, screen, bytes);
    // The initial terminal creates the marker just before printing its first prompt.
    // Do not reveal an empty X root window while JWM is still starting.
    int ready = 0;
    for (;;) {
        // Wait for actual changes. The host only pulls a frame after a notification.
        int changed = 0;
        while (XPending(dpy)) {
            XEvent event;
            XNextEvent(dpy, &event);
            if (event.type != base + XDamageNotify) continue;
            XRectangle r = ((XDamageNotifyEvent *)&event)->area;
            if (r.x < 0 || r.y < 0 || r.x + r.width > width || r.y + r.height > height) continue;
            for (int y = r.y; y < r.y + r.height; y++) {
                size_t off = y * width + r.x;
                memcpy(fb + off, screen + off, r.width * 4);
            }
            changed = 1;
        }
        if (changed && (ready || access("/tmp/desktop-ready", F_OK) == 0)) {
            ready = 1;
            putchar('F');
            fflush(stdout);
        }
        if (poll(fds, 3, -1) < 0) err(1, "poll");
        for (int i = 1; i < 3; i++)
            if (fds[i].revents & POLLIN) input(dpy, fds[i].fd, width, height);
    }
}
