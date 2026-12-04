// Test-only Linux/x86_64 profiler for the supervisor, never preloaded into a VM.
// Linux tracks writes between clear_refs(4) and a pagemap read even if the worker
// has completely unwound. This measures stack pages actually touched, rounded up
// to a page, rather than sampling RSP or claiming to measure untouched reservations.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <err.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct worker {
    pthread_t thread;
    uintptr_t low, high;
    struct worker *next;
};
struct start { void *(*fn)(void *); void *arg; };
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct worker *workers;
static int active, control, pages_fd;
static size_t peak, observations, page_size;
static int (*original)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);

static void measure(struct worker *w) {
    char name[16];
    if (pthread_getname_np(w->thread, name, sizeof name)) errx(1, "worker disappeared");
    if (strcmp(name, "tokio-rt-worker")) return;
    // Refuse measurements on enlarged worker stacks; they could mask the regression.
    if (w->high - w->low != 2 * 1024 * 1024 || page_size != 4096) errx(1, "unexpected stack geometry");
    uint64_t entries[512];
    if (pread(pages_fd, entries, sizeof entries, (off_t)(w->low / page_size * 8)) != sizeof entries)
        err(1, "read stack pagemap");
    observations++;
    for (size_t i = 0; i < 512; i++) {
        // A newly created VMA can be marked dirty even where no page exists.
        if ((entries[i] & (1ULL << 55)) && (entries[i] >> 62)) {
            size_t bytes = w->high - (w->low + i * page_size);
            if (bytes > peak) peak = bytes;
            break;
        }
    }
}

static void finish(void *arg) {
    struct worker *w = arg;
    pthread_mutex_lock(&lock);
    if (active) measure(w); // Before glibc discards or recycles the stack.
    struct worker **p = &workers;
    while (*p != w) p = &(*p)->next;
    *p = w->next;
    pthread_mutex_unlock(&lock);
}

static void *track(void *arg) {
    struct start start = *(struct start *)arg;
    free(arg);
    pthread_attr_t attr;
    struct worker w = {.thread = pthread_self()};
    void *base;
    size_t bytes;
    if (pthread_getattr_np(w.thread, &attr) || pthread_attr_getstack(&attr, &base, &bytes))
        errx(1, "unable to inspect native stack");
    pthread_attr_destroy(&attr);
    w.low = (uintptr_t)base;
    w.high = w.low + bytes;
    pthread_mutex_lock(&lock);
    w.next = workers;
    workers = &w;
    pthread_mutex_unlock(&lock);
    void *result;
    pthread_cleanup_push(finish, &w);
    result = start.fn(start.arg);
    pthread_cleanup_pop(1);
    return result;
}

int pthread_create(pthread_t *id, const pthread_attr_t *attr, void *(*fn)(void *), void *arg) {
    struct start *start = malloc(sizeof *start);
    if (!start || !original) errx(1, "stack probe initialization failed");
    *start = (struct start){fn, arg};
    int rc = original(id, attr, track, start);
    if (rc) free(start);
    return rc;
}

static void *commands(void *unused) {
    (void)unused;
    char cmd, reply[96];
    while (recv(control, &cmd, 1, 0) == 1) {
        pthread_mutex_lock(&lock);
        if (cmd == 'B' && !active) {
            int fd = open("/proc/self/clear_refs", O_WRONLY | O_CLOEXEC);
            if (fd < 0 || write(fd, "4", 1) != 1 || close(fd)) err(1, "reset soft-dirty bits");
            peak = observations = 0;
            active = 1;
            snprintf(reply, sizeof reply, "ready %d", getpid());
        } else if (cmd == 'E' && active) {
            for (struct worker *w = workers; w; w = w->next) measure(w);
            active = 0;
            snprintf(reply, sizeof reply, "%zu %zu", peak, observations);
        } else errx(1, "invalid stack probe command");
        pthread_mutex_unlock(&lock);
        if (send(control, reply, strlen(reply), MSG_NOSIGNAL) < 0) break;
    }
    return NULL;
}

__attribute__((constructor)) static void init(void) {
    original = dlsym(RTLD_NEXT, "pthread_create");
    const char *value = getenv("MSB_TEST_STACK_FD");
    if (!original || !value) errx(1, "stack probe requires a private controller");
    control = atoi(value);
    if (control < 3 || fcntl(control, F_SETFD, FD_CLOEXEC)) err(1, "stack control fd");
    unsetenv("LD_PRELOAD");
    unsetenv("MSB_TEST_STACK_FD");
    page_size = sysconf(_SC_PAGESIZE);
    pages_fd = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    pthread_t thread;
    if (pages_fd < 0 || original(&thread, NULL, commands, NULL) || pthread_detach(thread))
        errx(1, "cannot start stack probe");
}
