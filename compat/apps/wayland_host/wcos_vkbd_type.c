// SPDX-License-Identifier: MPL-2.0
/*
 * wcos-vkbd-type: type ASCII text and Ctrl+<letter> chords into the focused
 * window of a Wayland compositor through the virtual-keyboard protocol.
 *
 * Unlike generic typing tools, it uploads a complete, named keymap built by
 * xkbcommon from RMLVO names (default "us"), so clients that expect layout
 * names see an ordinary keyboard. Test helper only; host-side, no network.
 *
 * The two protocol interfaces are declared by hand from the public
 * virtual-keyboard-unstable-v1 protocol description (request names, order
 * and argument signatures only).
 *
 * usage: wcos-vkbd-type [--layout L] (--text STRING | --ctrl LETTER | --key NAME)...
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <wayland-client.h>
#include <xkbcommon/xkbcommon.h>

extern const struct wl_interface zwp_virtual_keyboard_v1_interface;
static const struct wl_interface *vk_create_types[] = {&wl_seat_interface, &zwp_virtual_keyboard_v1_interface};
static const struct wl_interface *vk_null_types[] = {NULL, NULL, NULL, NULL};
static const struct wl_message vk_manager_requests[] = {
    {"create_virtual_keyboard", "on", vk_create_types},
};
const struct wl_interface zwp_virtual_keyboard_manager_v1_interface = {
    "zwp_virtual_keyboard_manager_v1", 1, 1, vk_manager_requests, 0, NULL,
};
static const struct wl_message vk_requests[] = {
    {"keymap", "uhu", vk_null_types},
    {"key", "uuu", vk_null_types},
    {"modifiers", "uuuu", vk_null_types},
    {"destroy", "", vk_null_types},
};
const struct wl_interface zwp_virtual_keyboard_v1_interface = {
    "zwp_virtual_keyboard_v1", 1, 4, vk_requests, 0, NULL,
};

static struct wl_seat *g_seat;
static struct wl_proxy *g_manager;

static void reg_global(void *data, struct wl_registry *r, uint32_t name, const char *iface, uint32_t version)
{
    (void)data; (void)version;
    if (!strcmp(iface, "wl_seat") && !g_seat)
        g_seat = wl_registry_bind(r, name, &wl_seat_interface, 1);
    else if (!strcmp(iface, "zwp_virtual_keyboard_manager_v1"))
        g_manager = wl_registry_bind(r, name, &zwp_virtual_keyboard_manager_v1_interface, 1);
}
static void reg_remove(void *data, struct wl_registry *r, uint32_t name) { (void)data; (void)r; (void)name; }
static const struct wl_registry_listener reg_listener = {reg_global, reg_remove};

static struct wl_display *g_dpy;
static struct wl_proxy *g_vk;
static struct xkb_keymap *g_km;
static uint32_t g_shift, g_ctrl;

static uint32_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)(t.tv_sec * 1000 + t.tv_nsec / 1000000);
}

static void pause_ms(long ms)
{
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&t, NULL);
}

static void send_mods(uint32_t mods)
{
    wl_proxy_marshal_flags(g_vk, 2, NULL, 1, 0, mods, 0u, 0u, 0u);
}

static void send_key(uint32_t xkb_code, uint32_t state)
{
    wl_proxy_marshal_flags(g_vk, 1, NULL, 1, 0, now_ms(), xkb_code - 8u, state);
    wl_display_flush(g_dpy);
    pause_ms(12);
}

/* Find the keycode and whether Shift is needed to produce keysym ks. */
static int find_key(xkb_keysym_t ks, uint32_t *code, int *shift)
{
    xkb_keycode_t min = xkb_keymap_min_keycode(g_km), max = xkb_keymap_max_keycode(g_km);
    for (int level = 0; level < 2; level++) {
        for (xkb_keycode_t k = min; k <= max; k++) {
            const xkb_keysym_t *syms;
            int n = xkb_keymap_key_get_syms_by_level(g_km, k, 0, (xkb_level_index_t)level, &syms);
            if (n == 1 && syms[0] == ks) { *code = k; *shift = level; return 1; }
        }
    }
    return 0;
}

static int tap(xkb_keysym_t ks, uint32_t extra_mods)
{
    uint32_t code;
    int shift;
    if (!find_key(ks, &code, &shift)) return 0;
    uint32_t mods = extra_mods | (shift ? g_shift : 0u);
    uint32_t shift_code = 0, ctrl_code = 0;
    int unused;
    /* Press the modifier keys themselves as well as sending the modifier
     * state: some clients track modifiers from key events only. */
    if ((mods & g_ctrl) && find_key(XKB_KEY_Control_L, &ctrl_code, &unused)) send_key(ctrl_code, 1);
    if ((mods & g_shift) && find_key(XKB_KEY_Shift_L, &shift_code, &unused)) send_key(shift_code, 1);
    send_mods(mods);
    send_key(code, 1);
    send_key(code, 0);
    if (shift_code) send_key(shift_code, 0);
    if (ctrl_code) send_key(ctrl_code, 0);
    send_mods(0);
    wl_display_flush(g_dpy);
    return 1;
}

int main(int argc, char **argv)
{
    const char *layout = "us";
    int first = 1;
    if (argc > 2 && !strcmp(argv[1], "--layout")) { layout = argv[2]; first = 3; }
    if (first >= argc) {
        fprintf(stderr, "usage: wcos-vkbd-type [--layout L] (--text S | --ctrl C | --key NAME)...\n");
        return 2;
    }
    g_dpy = wl_display_connect(NULL);
    if (!g_dpy) { fprintf(stderr, "wcos-vkbd-type: cannot connect to the Wayland display\n"); return 3; }
    struct wl_registry *reg = wl_display_get_registry(g_dpy);
    wl_registry_add_listener(reg, &reg_listener, NULL);
    wl_display_roundtrip(g_dpy);
    if (!g_seat || !g_manager) { fprintf(stderr, "wcos-vkbd-type: compositor lacks a seat or virtual keyboards\n"); return 3; }

    struct xkb_context *ctx = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    struct xkb_rule_names names = {NULL, NULL, layout, NULL, NULL};
    g_km = ctx ? xkb_keymap_new_from_names(ctx, &names, XKB_KEYMAP_COMPILE_NO_FLAGS) : NULL;
    if (!g_km) { fprintf(stderr, "wcos-vkbd-type: cannot compile keymap '%s'\n", layout); return 3; }
    g_shift = 1u << xkb_keymap_mod_get_index(g_km, XKB_MOD_NAME_SHIFT);
    g_ctrl = 1u << xkb_keymap_mod_get_index(g_km, XKB_MOD_NAME_CTRL);
    char *text = xkb_keymap_get_as_string(g_km, XKB_KEYMAP_FORMAT_TEXT_V1);
    size_t size = strlen(text) + 1;
    int fd = memfd_create("wcos-vkbd-keymap", MFD_CLOEXEC);
    if (fd < 0 || write(fd, text, size) != (ssize_t)size) { fprintf(stderr, "wcos-vkbd-type: keymap upload failed\n"); return 3; }
    free(text);

    g_vk = wl_proxy_marshal_flags(g_manager, 0, &zwp_virtual_keyboard_v1_interface, 1, 0, g_seat, NULL);
    wl_proxy_marshal_flags(g_vk, 0, NULL, 1, 0, (uint32_t)WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1, fd, (uint32_t)size);
    wl_display_roundtrip(g_dpy);
    close(fd);
    pause_ms(200);

    int rc = 0;
    for (int i = first; i < argc; i++) {
        if (!strcmp(argv[i], "--text") && i + 1 < argc) {
            for (const unsigned char *p = (const unsigned char *)argv[++i]; *p; p++) {
                xkb_keysym_t ks = *p == ' ' ? XKB_KEY_space : xkb_utf32_to_keysym(*p);
                if (*p > 0x7e || !tap(ks, 0)) { fprintf(stderr, "wcos-vkbd-type: cannot type 0x%02x\n", *p); rc = 4; }
            }
        } else if (!strcmp(argv[i], "--ctrl") && i + 1 < argc) {
            unsigned char c = (unsigned char)argv[++i][0];
            if (c < 'a' || c > 'z' || !tap(xkb_utf32_to_keysym(c), g_ctrl)) { rc = 4; }
        } else if (!strcmp(argv[i], "--key") && i + 1 < argc) {
            xkb_keysym_t ks = xkb_keysym_from_name(argv[++i], XKB_KEYSYM_NO_FLAGS);
            if (ks == XKB_KEY_NoSymbol || !tap(ks, 0)) rc = 4;
        } else {
            fprintf(stderr, "wcos-vkbd-type: bad argument '%s'\n", argv[i]);
            rc = 2;
            break;
        }
        pause_ms(150);
    }
    wl_proxy_marshal_flags(g_vk, 3, NULL, 1, WL_MARSHAL_FLAG_DESTROY);
    wl_display_roundtrip(g_dpy);
    xkb_keymap_unref(g_km);
    xkb_context_unref(ctx);
    wl_display_disconnect(g_dpy);
    return rc;
}
