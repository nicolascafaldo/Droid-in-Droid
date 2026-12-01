/*
 * libbinder_kestrel.c — Binder shim for KestrelVM
 *
 * Intercepts open("/dev/binder") and routes binder transactions through
 * a Unix domain socket proxy (binder_proxy.sock) instead of opening the
 * real kernel binder device. This enables guest processes to use Binder IPC
 * (servicemanager, SurfaceFlinger, IPackageManager, etc.) within the sandbox.
 *
 * Build: add to CMakeLists.txt as a shared library, or LD_PRELOAD from
 * the guest zygote/process startup.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <sys/un.h>

/* ── open(2) interposition ──────────────────────────────────────────────────
 * By not including <fcntl.h> we avoid the conflicting system declaration
 * of open().  We use numeric flag values instead of symbolic constants. */

/* Flag values from <fcntl.h> — O_RDONLY=0, O_WRONLY=1, O_RDWR=2 */
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR   2

/* ── Real open(2) function pointer ──────────────────────────────────────────
 * Declared here so shim_init() can reference it before the open() definition
 * below.  RTLD_NEXT will find the real system open() after our interception. */

static int (*real_open)(const char *pathname, int flags, mode_t mode);

/* ── Socket configuration ─────────────────────────────────────────────────── */

#define MAX_SOCK_PATH 512
static char socket_path[MAX_SOCK_PATH] = "/data/local/kestrel/vm1/dev/binder_proxy.sock";

/*
 * __attribute__((constructor)) runs before main().  Read the socket path
 * from an environment variable so the host can point it at a per-VM socket.
 */
__attribute__((constructor))
static void shim_init(void)
{
    const char *env = getenv("BINDER_PROXY_SOCKET");
    if (env && *env) {
        strncpy(socket_path, env, MAX_SOCK_PATH - 1);
        socket_path[MAX_SOCK_PATH - 1] = '\0';
    } else {
        /* Default relative to the VM's rootfs; the JNI bridge will have
         * already configured the BinderDaemon socket path. */
        snprintf(socket_path, MAX_SOCK_PATH,
                 "/data/local/kestrel/vm1/dev/binder_proxy.sock");
    }

    /* Locate the real open(2) so we can delegate non-binder calls.
     * RTLD_NEXT finds the next definition after our own 'open' below. */
    void *ptr = dlsym(RTLD_NEXT, "open");
    if (!ptr) {
        fprintf(stderr,
                "libbinder_kestrel: failed to resolve real open(2)\n");
        abort();
    }
    real_open = (int (*)(const char *pathname, int flags, mode_t mode))ptr;
}

/* ── Intercept open() ─────────────────────────────────────────────────────── */

int open(const char *pathname, int flags, mode_t mode)
{
    if (pathname && strstr(pathname, "/dev/binder") == pathname) {
        /* Build the Unix socket address. */
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        if (strlen(socket_path) >= sizeof(addr.sun_path)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);

        int sock = socket(AF_UNIX, SOCK_STREAM, 0);
        if (sock < 0) {
            return -1;  /* errno set by socket() */
        }

        if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            close(sock);
            return -1;  /* errno set by connect() */
        }

        /* We now have a connected binder proxy socket.  Return the fd so
         * the guest can read/write binder transactions through it.  The
         * daemon (binder_daemon.rs) will handle the transaction protocol
         * and return appropriate replies. */
        return sock;
    }

    /* Delegate everything else to the real open(2). */
    return real_open(pathname, flags, mode);
}

/* ── End of libbinder_kestrel.c ───────────────────────────────────────────── */