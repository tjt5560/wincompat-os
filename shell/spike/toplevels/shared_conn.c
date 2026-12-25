/* SPDX-License-Identifier: MPL-2.0 */
/* Proof that a window-list client can use the Wayland connection GTK already opened,
 * instead of opening a second one. Prints the GTK display's wl_display pointer and
 * lists registry globals through it. */
#include <gtk/gtk.h>
#include <gdk/wayland/gdkwayland.h>
#include <stdio.h>
#include <string.h>
#include "gen-wlr.h"

static int found_manager = 0;

static void sanitize_token(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    for (; i + 1 < n && src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c < 0x20 || c == 0x7F) ? ' ' : (char)c;
    }
    dst[i] = '\0';
}

static void on_global(void *d, struct wl_registry *r, uint32_t name, const char *iface, uint32_t v) {
    (void)d; (void)r;
    if (!iface) return;
    if (strstr(iface, "foreign_toplevel")) {
        char safe[128];
        sanitize_token(safe, sizeof safe, iface);
        printf("SHARED GLOBAL interface=%s version=%u name=%u\n", safe, v, name);
        if (strcmp(iface, "zwlr_foreign_toplevel_manager_v1") == 0) found_manager = 1;
    }
}
static void on_remove(void *d, struct wl_registry *r, uint32_t name) { (void)d; (void)r; (void)name; }
static const struct wl_registry_listener listener = { on_global, on_remove };

static void activate(GtkApplication *app, gpointer d) {
    (void)d;
    GtkWidget *w = gtk_application_window_new(app);
    gtk_window_present(GTK_WINDOW(w));
    GdkDisplay *gd = gdk_display_get_default();
    if (!gd || !GDK_IS_WAYLAND_DISPLAY(gd)) { printf("SHARED not a Wayland display\n"); return; }
    struct wl_display *wd = gdk_wayland_display_get_wl_display(GDK_WAYLAND_DISPLAY(gd));
    if (!wd) { printf("SHARED no wl_display\n"); return; }
    printf("SHARED gtk_wl_display=%p\n", (void *)wd);
    struct wl_registry *reg = wl_display_get_registry(wd);
    if (!reg) { printf("SHARED no wl_registry\n"); return; }
    wl_registry_add_listener(reg, &listener, NULL);
    wl_display_roundtrip(wd);
    wl_registry_destroy(reg);
    printf("SHARED manager_seen=%d\n", found_manager);
    fflush(stdout);
    g_application_quit(G_APPLICATION(app));
}
int main(int argc, char **argv) {
    if (argc <= 0 || !argv) {
        fprintf(stderr, "shared_conn: invalid argv\n");
        return 2;
    }
    GtkApplication *app = gtk_application_new("org.wcos.spike.shared", G_APPLICATION_NON_UNIQUE);
    if (!app) return 1;
    g_signal_connect(app, "activate", G_CALLBACK(activate), NULL);
    int rc = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    return rc;
}
