/* SPDX-License-Identifier: MPL-2.0 */
/* ADR-0003 follow-up, step 2: list and control other apps' windows.
 *
 * Prints the compositor's registry globals, then binds zwlr_foreign_toplevel_manager_v1
 * and ext_foreign_toplevel_list_v1 when advertised and logs every event. Commands on
 * stdin act on a listed window by its number:
 *   activate N | minimize N | restore N | maximize N | unmaximize N | close N | quit
 * Each line starts with TL so a test can parse it.
 *
 * Protocol descriptions (copied into protocols/, unmodified):
 * - wlr-foreign-toplevel-management-unstable-v1.xml: MIT (Expat-style notice), from wlr-protocols.
 * - ext-foreign-toplevel-list-v1.xml: MIT (Expat-style notice), from wayland-protocols.
 * Generated gen-*.c/h come from wayland-scanner and keep those notices.
 */
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wayland-client.h>

#include "gen-ext.h"
#include "gen-wlr.h"

#define MAX_TOPLEVELS 64
#define MAX_EXT_TOPLEVELS 256

struct toplevel {
    int id;
    struct zwlr_foreign_toplevel_handle_v1 *wlr;
    struct ext_foreign_toplevel_handle_v1 *ext;
    char title[256];
    char app_id[128];
    bool listed; /* initial listing printed */
    bool closed;
};

static struct wl_display *display;
static struct wl_seat *seat;
static struct zwlr_foreign_toplevel_manager_v1 *manager;
static struct ext_foreign_toplevel_list_v1 *ext_list;
static struct toplevel tops[MAX_TOPLEVELS];
static int n_tops;
static int next_id = 1;
static bool initial_done;

static void copy(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    for (; i + 1 < n && src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c < 0x20 || c == 0x7F) ? ' ' : (char)c;
    }
    dst[i] = '\0';
}

static struct toplevel *add_toplevel(void) {
    if (n_tops >= MAX_TOPLEVELS) return NULL;
    struct toplevel *t = &tops[n_tops++];
    memset(t, 0, sizeof *t);
    t->id = next_id++;
    return t;
}

static struct toplevel *find_wlr(struct zwlr_foreign_toplevel_handle_v1 *h) {
    for (int i = 0; i < n_tops; i++)
        if (tops[i].wlr == h) return &tops[i];
    return NULL;
}

/* registry */
static void on_global(void *data, struct wl_registry *reg, uint32_t name,
                      const char *iface, uint32_t version) {
    (void)data;
    if (!iface) return;
    char safe_iface[128];
    copy(safe_iface, sizeof safe_iface, iface);
    printf("TL GLOBAL name=%u interface=%s version=%u\n", name, safe_iface, version);
    if (strcmp(iface, zwlr_foreign_toplevel_manager_v1_interface.name) == 0) {
        uint32_t v = version < 3 ? version : 3;
        manager = wl_registry_bind(reg, name, &zwlr_foreign_toplevel_manager_v1_interface, v);
        printf("TL BOUND interface=%s version=%u\n", iface, v);
    } else if (strcmp(iface, ext_foreign_toplevel_list_v1_interface.name) == 0) {
        ext_list = wl_registry_bind(reg, name, &ext_foreign_toplevel_list_v1_interface, 1);
        printf("TL BOUND interface=%s version=1\n", iface);
    } else if (strcmp(iface, wl_seat_interface.name) == 0 && !seat) {
        seat = wl_registry_bind(reg, name, &wl_seat_interface, version < 5 ? version : 5);
    }
}
static void on_global_remove(void *data, struct wl_registry *reg, uint32_t name) {
    (void)data; (void)reg;
    printf("TL GLOBAL_REMOVE name=%u\n", name);
}
static const struct wl_registry_listener registry_listener = { on_global, on_global_remove };

/* wlr handle */
static void h_title(void *d, struct zwlr_foreign_toplevel_handle_v1 *h, const char *title) {
    (void)d;
    struct toplevel *t = find_wlr(h);
    if (!t) return;
    char clean_title[sizeof t->title];
    copy(clean_title, sizeof clean_title, title);
    bool changed = t->listed && strcmp(t->title, clean_title) != 0;
    copy(t->title, sizeof t->title, clean_title);
    if (changed) printf("TL TITLE_CHANGE id=%d title=\"%s\"\n", t->id, t->title);
}
static void h_app_id(void *d, struct zwlr_foreign_toplevel_handle_v1 *h, const char *app_id) {
    (void)d;
    struct toplevel *t = find_wlr(h);
    if (t) copy(t->app_id, sizeof t->app_id, app_id);
}
static void h_output_enter(void *d, struct zwlr_foreign_toplevel_handle_v1 *h, struct wl_output *o) {
    (void)d; (void)h; (void)o;
}
static void h_output_leave(void *d, struct zwlr_foreign_toplevel_handle_v1 *h, struct wl_output *o) {
    (void)d; (void)h; (void)o;
}
static void h_state(void *d, struct zwlr_foreign_toplevel_handle_v1 *h, struct wl_array *state) {
    (void)d;
    struct toplevel *t = find_wlr(h);
    if (!t) return;
    bool max = false, min = false, act = false, full = false;
    uint32_t *s;
    wl_array_for_each(s, state) {
        if (*s == ZWLR_FOREIGN_TOPLEVEL_HANDLE_V1_STATE_MAXIMIZED) max = true;
        if (*s == ZWLR_FOREIGN_TOPLEVEL_HANDLE_V1_STATE_MINIMIZED) min = true;
        if (*s == ZWLR_FOREIGN_TOPLEVEL_HANDLE_V1_STATE_ACTIVATED) act = true;
        if (*s == ZWLR_FOREIGN_TOPLEVEL_HANDLE_V1_STATE_FULLSCREEN) full = true;
    }
    printf("TL STATE id=%d maximized=%d minimized=%d activated=%d fullscreen=%d\n",
           t->id, max, min, act, full);
}
static void h_done(void *d, struct zwlr_foreign_toplevel_handle_v1 *h) {
    (void)d;
    struct toplevel *t = find_wlr(h);
    if (!t || t->listed) return;
    t->listed = true;
    printf("TL %s id=%d title=\"%s\" app_id=\"%s\"\n", initial_done ? "NEW" : "INITIAL",
           t->id, t->title, t->app_id);
}
static void h_closed(void *d, struct zwlr_foreign_toplevel_handle_v1 *h) {
    (void)d;
    struct toplevel *t = find_wlr(h);
    if (!t) return;
    t->closed = true;
    printf("TL REMOVED id=%d title=\"%s\" app_id=\"%s\"\n", t->id, t->title, t->app_id);
    zwlr_foreign_toplevel_handle_v1_destroy(h);
    t->wlr = NULL;
}
static void h_parent(void *d, struct zwlr_foreign_toplevel_handle_v1 *h,
                     struct zwlr_foreign_toplevel_handle_v1 *parent) {
    (void)d;
    struct toplevel *t = find_wlr(h), *p = parent ? find_wlr(parent) : NULL;
    if (t) printf("TL PARENT id=%d parent=%d\n", t->id, p ? p->id : 0);
}
static const struct zwlr_foreign_toplevel_handle_v1_listener handle_listener = {
    h_title, h_app_id, h_output_enter, h_output_leave, h_state, h_done, h_closed, h_parent,
};

static void m_toplevel(void *d, struct zwlr_foreign_toplevel_manager_v1 *m,
                       struct zwlr_foreign_toplevel_handle_v1 *h) {
    (void)d; (void)m;
    struct toplevel *t = add_toplevel();
    if (!t) return;
    t->wlr = h;
    zwlr_foreign_toplevel_handle_v1_add_listener(h, &handle_listener, NULL);
}
static void m_finished(void *d, struct zwlr_foreign_toplevel_manager_v1 *m) {
    (void)d; (void)m;
    printf("TL MANAGER_FINISHED\n");
}
static const struct zwlr_foreign_toplevel_manager_v1_listener manager_listener = {
    m_toplevel, m_finished,
};

/* ext list: names only, no state and no control */
static void e_closed(void *d, struct ext_foreign_toplevel_handle_v1 *h) { (void)d; (void)h; }
static void e_done(void *d, struct ext_foreign_toplevel_handle_v1 *h) { (void)d; (void)h; }
static void e_title(void *d, struct ext_foreign_toplevel_handle_v1 *h, const char *title) {
    (void)h;
    struct toplevel *t = d;
    if (!t) return;
    char safe[256];
    copy(safe, sizeof safe, title);
    printf("TL EXT_TITLE id=%d title=\"%s\"\n", t->id, safe);
}
static void e_app_id(void *d, struct ext_foreign_toplevel_handle_v1 *h, const char *app_id) {
    (void)h;
    struct toplevel *t = d;
    if (!t) return;
    char safe[128];
    copy(safe, sizeof safe, app_id);
    printf("TL EXT_APP_ID id=%d app_id=\"%s\"\n", t->id, safe);
}
static void e_identifier(void *d, struct ext_foreign_toplevel_handle_v1 *h, const char *id) {
    (void)h;
    struct toplevel *t = d;
    if (!t) return;
    char safe[128];
    copy(safe, sizeof safe, id);
    printf("TL EXT_IDENTIFIER id=%d identifier=%s\n", t->id, safe);
}
static const struct ext_foreign_toplevel_handle_v1_listener ext_handle_listener = {
    e_closed, e_done, e_title, e_app_id, e_identifier,
};
static int next_ext = 1;
static void l_toplevel(void *d, struct ext_foreign_toplevel_list_v1 *l,
                       struct ext_foreign_toplevel_handle_v1 *h) {
    (void)d; (void)l;
    if (next_ext > MAX_EXT_TOPLEVELS) return;
    struct toplevel *t = calloc(1, sizeof *t);
    if (!t) return;
    t->id = next_ext++;
    ext_foreign_toplevel_handle_v1_add_listener(h, &ext_handle_listener, t);
    printf("TL EXT_TOPLEVEL id=%d\n", t->id);
}
static void l_finished(void *d, struct ext_foreign_toplevel_list_v1 *l) {
    (void)d; (void)l;
    printf("TL EXT_FINISHED\n");
}
static const struct ext_foreign_toplevel_list_v1_listener ext_list_listener = {
    l_toplevel, l_finished,
};

static struct toplevel *by_id(int id) {
    for (int i = 0; i < n_tops; i++)
        if (tops[i].id == id && tops[i].wlr) return &tops[i];
    return NULL;
}

static bool do_command(char *line) {
    if (!line) return true;
    for (size_t i = 0; line[i] != '\0'; i++) {
        unsigned char c = (unsigned char)line[i];
        if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7F) {
            printf("TL CMD_ERROR cmd=invalid reason=control-char\n");
            fflush(stdout);
            return true;
        }
    }
    char cmd[32];
    char id_tok[32] = "";
    int matched = sscanf(line, "%31s %31s", cmd, id_tok);
    if (matched < 1) return true;
    if (strcmp(cmd, "quit") == 0) return false;
    int id = 0;
    if (matched >= 2) {
        char *endp = NULL;
        errno = 0;
        long parsed = strtol(id_tok, &endp, 10);
        if (errno == 0 && endp && *endp == '\0' && parsed >= 1 && parsed <= INT_MAX) {
            id = (int)parsed;
        }
    }
    struct toplevel *t = by_id(id);
    if (!t) {
        printf("TL CMD_ERROR cmd=%s id=%d reason=no-such-window\n", cmd, id);
        fflush(stdout);
        return true;
    }
    if (strcmp(cmd, "activate") == 0) {
        if (!seat) { printf("TL CMD_ERROR cmd=activate reason=no-seat\n"); return true; }
        zwlr_foreign_toplevel_handle_v1_activate(t->wlr, seat);
    } else if (strcmp(cmd, "minimize") == 0) {
        zwlr_foreign_toplevel_handle_v1_set_minimized(t->wlr);
    } else if (strcmp(cmd, "restore") == 0) {
        zwlr_foreign_toplevel_handle_v1_unset_minimized(t->wlr);
    } else if (strcmp(cmd, "maximize") == 0) {
        zwlr_foreign_toplevel_handle_v1_set_maximized(t->wlr);
    } else if (strcmp(cmd, "unmaximize") == 0) {
        zwlr_foreign_toplevel_handle_v1_unset_maximized(t->wlr);
    } else if (strcmp(cmd, "close") == 0) {
        zwlr_foreign_toplevel_handle_v1_close(t->wlr);
    } else {
        printf("TL CMD_ERROR cmd=%s reason=unknown\n", cmd);
        fflush(stdout);
        return true;
    }
    printf("TL CMD cmd=%s id=%d\n", cmd, id);
    wl_display_flush(display);
    fflush(stdout);
    return true;
}

int main(int argc, char **argv) {
    if (argc > 1 || (argc > 0 && !argv)) {
        fprintf(stderr, "toplevels: unexpected CLI arguments\n");
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    display = wl_display_connect(NULL);
    if (!display) {
        fprintf(stderr, "cannot connect to the Wayland display\n");
        return 2;
    }
    struct wl_registry *reg = wl_display_get_registry(display);
    if (!reg) {
        wl_display_disconnect(display);
        return 2;
    }
    wl_registry_add_listener(reg, &registry_listener, NULL);
    wl_display_roundtrip(display);
    if (manager)
        zwlr_foreign_toplevel_manager_v1_add_listener(manager, &manager_listener, NULL);
    if (ext_list)
        ext_foreign_toplevel_list_v1_add_listener(ext_list, &ext_list_listener, NULL);
    wl_display_roundtrip(display);
    wl_display_roundtrip(display);
    initial_done = true;
    printf("TL INITIAL_LIST_DONE count=%d wlr_manager=%d ext_list=%d seat=%d\n",
           n_tops, manager != NULL, ext_list != NULL, seat != NULL);
    fflush(stdout);

    struct pollfd fds[2] = {
        { wl_display_get_fd(display), POLLIN, 0 },
        { STDIN_FILENO, POLLIN, 0 },
    };
    char buf[256];
    bool running = true;
    while (running) {
        while (wl_display_prepare_read(display) != 0)
            wl_display_dispatch_pending(display);
        wl_display_flush(display);
        if (poll(fds, 2, -1) < 0) { wl_display_cancel_read(display); if (errno == EINTR) continue; break; }
        if (fds[0].revents & POLLIN) wl_display_read_events(display);
        else wl_display_cancel_read(display);
        wl_display_dispatch_pending(display);
        if (fds[1].revents & POLLIN) {
            if (!fgets(buf, sizeof buf, stdin)) running = false;
            else running = do_command(buf);
        }
        if (fds[1].revents & POLLHUP) running = false;
        fflush(stdout);
    }
    wl_registry_destroy(reg);
    wl_display_disconnect(display);
    return 0;
}
