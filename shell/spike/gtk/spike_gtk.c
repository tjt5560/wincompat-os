/* SPDX-License-Identifier: MPL-2.0 */
/* ADR-0003 toolkit spike: GTK 4 + gtk4-layer-shell prototype (see ../RUBRIC.md section 1).
 * Original look: Inter font, flat colours defined below, a plain drawn square as the Start
 * mark; no third-party icons or assets. No network access. */
#include <gtk/gtk.h>
#include <gtk4-layer-shell.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define N_ITEMS 2000
static const char *WORDS[16] = {"Aurora", "Basalt", "Cedar", "Delta", "Ember", "Fjord",
    "Garnet", "Harbor", "Indigo", "Juniper", "Kestrel", "Lumen", "Meadow", "Nimbus",
    "Orchard", "Pebble"};
static char *items[N_ITEMS + 1];

static GtkWidget *popup = NULL, *clock_label = NULL, *search = NULL;
static GtkStringList *model = NULL;
static GtkCustomFilter *filter = NULL;
static char query[256] = "";
static gboolean rtl = FALSE, scroll_bench = FALSE;
/* WCOS_SPIKE_EDGE: which screen edge the taskbar sits on (gate G6). */
static GtkLayerShellEdge edge = GTK_LAYER_SHELL_EDGE_BOTTOM;
#define VERTICAL (edge == GTK_LAYER_SHELL_EDGE_LEFT || edge == GTK_LAYER_SHELL_EDGE_RIGHT)
#define BAR_THICKNESS (VERTICAL ? 160 : 48)

static const char *CSS =
  "window { background-color: rgba(31,42,58,0.95); color: #eef2f7; font-family: Inter; font-size: 14px; }"
  "button { background: transparent; color: #eef2f7; border: none; border-radius: 6px; padding: 4px 12px; box-shadow: none; }"
  "button:hover { background-color: rgba(95,179,161,0.25); }"
  "#start { background-color: #5fb3a1; color: #10202a; font-weight: 600; }"
  "#mark { background-color: #10202a; border-radius: 2px; min-width: 10px; min-height: 10px; }"
  "entry { background-color: rgba(238,242,247,0.08); color: #eef2f7; border: 1px solid #5fb3a1; border-radius: 6px; }"
  "listview { background: transparent; color: #eef2f7; }"
  "listview > row { padding: 4px 8px; border-radius: 6px; }"
  "listview > row:hover { background-color: rgba(95,179,161,0.18); }"
  "scrollbar slider { background-color: rgba(238,242,247,0.35); }";

static gint64 mono_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (gint64)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void on_first_frame(GdkFrameClock *fc, gpointer data) {
    static gboolean done = FALSE;
    if (done) return;
    done = TRUE;
    printf("SPIKE_READY %lld\n", (long long)mono_ns());
    fflush(stdout);
    g_signal_handlers_disconnect_by_func(fc, on_first_frame, data);
}

static gboolean valid_env_token(const char *s, size_t max_len) {
    if (!s || !*s) return FALSE;
    size_t n = 0;
    for (; s[n] != '\0'; n++) {
        unsigned char c = (unsigned char)s[n];
        if (c < 0x20 || c == 0x7F) return FALSE;
        if (n >= max_len) return FALSE;
    }
    return TRUE;
}

static void update_clock(void) {
    const char *fixed = g_getenv("WCOS_SPIKE_TIME");
    if (valid_env_token(fixed, 32)) { gtk_label_set_text(GTK_LABEL(clock_label), fixed); return; }
    time_t t = time(NULL);
    struct tm tm;
    char buf[16];
    if (!localtime_r(&t, &tm) || strftime(buf, sizeof buf, "%H:%M", &tm) == 0) {
        g_strlcpy(buf, "--:--", sizeof buf);
    }
    gtk_label_set_text(GTK_LABEL(clock_label), buf);
}
static gboolean clock_tick(gpointer d) { (void)d; update_clock(); return G_SOURCE_CONTINUE; }

static gboolean match_item(gpointer item, gpointer data) {
    (void)data;
    if (!query[0]) return TRUE;
    const char *s = gtk_string_object_get_string(GTK_STRING_OBJECT(item));
    char *ls = g_utf8_strdown(s, -1);
    gboolean ok = strstr(ls, query) != NULL;
    g_free(ls);
    return ok;
}

static gint64 search_t0 = 0;
static void on_search_changed(GtkEditable *e, gpointer d) {
    (void)d;
    search_t0 = mono_ns();
    const char *raw = gtk_editable_get_text(e);
    char *q = g_utf8_strdown(raw ? raw : "", -1);
    if (q) {
        g_strlcpy(query, q, sizeof query);
        g_free(q);
    } else {
        query[0] = '\0';
    }
    gtk_filter_changed(GTK_FILTER(filter), GTK_FILTER_CHANGE_DIFFERENT);
}

static void on_popup_frame(GdkFrameClock *fc, gpointer d) {
    (void)fc; (void)d;
    if (search_t0) {
        printf("SPIKE_SEARCH_FRAME_MS %.3f\n", (mono_ns() - search_t0) / 1e6);
        fflush(stdout);
        search_t0 = 0;
    }
}

static void fill_model(void) {
    for (int i = 0; i < N_ITEMS; i++)
        items[i] = g_strdup_printf("App %04d %s", i, WORDS[i % 16]);
    items[N_ITEMS] = NULL;
    model = gtk_string_list_new((const char * const *)items);
}

static void row_setup(GtkSignalListItemFactory *f, GtkListItem *li, gpointer d) {
    (void)f; (void)d;
    GtkWidget *l = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(l), rtl ? 1.0f : 0.0f);
    gtk_list_item_set_child(li, l);
}
static void row_bind(GtkSignalListItemFactory *f, GtkListItem *li, gpointer d) {
    (void)f; (void)d;
    GtkWidget *l = gtk_list_item_get_child(li);
    gpointer item = gtk_list_item_get_item(li);
    if (l && item) {
        gtk_label_set_text(GTK_LABEL(l), gtk_string_object_get_string(GTK_STRING_OBJECT(item)));
    }
}

/* Programmatic scroll benchmark: move the list by a fixed step every frame for 300 frames. */
static double scroll_pos = 0; static gint64 last_frame = 0; static int bench_frames = 0;
static gboolean bench_tick(GtkWidget *w, GdkFrameClock *fc, gpointer d) {
    (void)d;
    gint64 now = gdk_frame_clock_get_frame_time(fc);
    if (last_frame) {
        printf("SPIKE_FRAME_INTERVAL_MS %.3f\n", (now - last_frame) / 1000.0);
        bench_frames++;
    }
    last_frame = now;
    GtkAdjustment *adj = gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(w));
    scroll_pos += 12;
    if (scroll_pos > gtk_adjustment_get_upper(adj) - gtk_adjustment_get_page_size(adj)) scroll_pos = 0;
    gtk_adjustment_set_value(adj, scroll_pos);
    if (bench_frames >= 300) { printf("SPIKE_SCROLL_DONE\n"); fflush(stdout); return G_SOURCE_REMOVE; }
    return G_SOURCE_CONTINUE;
}

static void build_popup(GtkApplication *app) {
    popup = gtk_application_window_new(app);
    gtk_window_set_decorated(GTK_WINDOW(popup), FALSE);
    gtk_layer_init_for_window(GTK_WINDOW(popup));
    gtk_layer_set_layer(GTK_WINDOW(popup), GTK_LAYER_SHELL_LAYER_TOP);
    /* Next to the bar, at the end where Start is. */
    GtkLayerShellEdge side = VERTICAL ? GTK_LAYER_SHELL_EDGE_TOP
        : rtl ? GTK_LAYER_SHELL_EDGE_RIGHT : GTK_LAYER_SHELL_EDGE_LEFT;
    gtk_layer_set_anchor(GTK_WINDOW(popup), edge, TRUE);
    gtk_layer_set_anchor(GTK_WINDOW(popup), side, TRUE);
    gtk_layer_set_margin(GTK_WINDOW(popup), edge, 6);
    gtk_layer_set_margin(GTK_WINDOW(popup), side, 6);
    gtk_layer_set_keyboard_mode(GTK_WINDOW(popup), GTK_LAYER_SHELL_KEYBOARD_MODE_ON_DEMAND);
    gtk_layer_set_namespace(GTK_WINDOW(popup), "wcos-spike-start");
    gtk_window_set_default_size(GTK_WINDOW(popup), 420, 560);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(box, 10); gtk_widget_set_margin_end(box, 10);
    gtk_widget_set_margin_top(box, 10); gtk_widget_set_margin_bottom(box, 10);
    search = gtk_search_entry_new();
    gtk_search_entry_set_placeholder_text(GTK_SEARCH_ENTRY(search), rtl ? "بحث" : "Search apps");
    gtk_accessible_update_property(GTK_ACCESSIBLE(search), GTK_ACCESSIBLE_PROPERTY_LABEL, "Search apps", -1);
    g_signal_connect(search, "search-changed", G_CALLBACK(on_search_changed), NULL);
    gtk_box_append(GTK_BOX(box), search);

    filter = gtk_custom_filter_new(match_item, NULL, NULL);
    GtkFilterListModel *filtered = gtk_filter_list_model_new(G_LIST_MODEL(g_object_ref(model)), GTK_FILTER(g_object_ref(filter)));
    GtkListItemFactory *f = gtk_signal_list_item_factory_new();
    g_signal_connect(f, "setup", G_CALLBACK(row_setup), NULL);
    g_signal_connect(f, "bind", G_CALLBACK(row_bind), NULL);
    GtkSelectionModel *sel = GTK_SELECTION_MODEL(gtk_single_selection_new(G_LIST_MODEL(filtered)));
    GtkWidget *list = gtk_list_view_new(sel, f);
    gtk_accessible_update_property(GTK_ACCESSIBLE(list), GTK_ACCESSIBLE_PROPERTY_LABEL, "Apps", -1);
    GtkWidget *sw = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sw), list);
    gtk_widget_set_vexpand(sw, TRUE);
    gtk_box_append(GTK_BOX(box), sw);
    gtk_window_set_child(GTK_WINDOW(popup), box);
    gtk_widget_realize(popup);
    GdkFrameClock *pfc = gtk_widget_get_frame_clock(popup);
    if (pfc) g_signal_connect_after(pfc, "after-paint", G_CALLBACK(on_popup_frame), NULL);
    if (scroll_bench)
        gtk_widget_add_tick_callback(sw, bench_tick, NULL, NULL);
}

static void toggle_popup(GtkButton *b, gpointer d) {
    (void)b;
    if (!popup) build_popup(GTK_APPLICATION(d));
    if (gtk_widget_get_visible(popup)) gtk_widget_set_visible(popup, FALSE);
    else { gtk_widget_set_visible(popup, TRUE); gtk_widget_grab_focus(search); }
}

static void activate(GtkApplication *app, gpointer d) {
    (void)d;
    GtkCssProvider *p = gtk_css_provider_new();
    gtk_css_provider_load_from_string(p, CSS);
    GdkDisplay *gd = gdk_display_get_default();
    if (gd) {
        gtk_style_context_add_provider_for_display(gd, GTK_STYLE_PROVIDER(p),
                                                   GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    }
    g_object_unref(p);
    if (rtl) gtk_widget_set_default_direction(GTK_TEXT_DIR_RTL);

    GtkWidget *win = gtk_application_window_new(app);
    gtk_window_set_decorated(GTK_WINDOW(win), FALSE);
    gtk_layer_init_for_window(GTK_WINDOW(win));
    gtk_layer_set_layer(GTK_WINDOW(win), GTK_LAYER_SHELL_LAYER_TOP);
    gtk_layer_set_anchor(GTK_WINDOW(win), edge, TRUE);
    gtk_layer_set_anchor(GTK_WINDOW(win), VERTICAL ? GTK_LAYER_SHELL_EDGE_TOP : GTK_LAYER_SHELL_EDGE_LEFT, TRUE);
    gtk_layer_set_anchor(GTK_WINDOW(win), VERTICAL ? GTK_LAYER_SHELL_EDGE_BOTTOM : GTK_LAYER_SHELL_EDGE_RIGHT, TRUE);
    gtk_layer_set_exclusive_zone(GTK_WINDOW(win), BAR_THICKNESS);
    gtk_layer_set_keyboard_mode(GTK_WINDOW(win), GTK_LAYER_SHELL_KEYBOARD_MODE_ON_DEMAND);
    gtk_layer_set_namespace(GTK_WINDOW(win), "wcos-spike-taskbar");
    gtk_window_set_default_size(GTK_WINDOW(win), VERTICAL ? BAR_THICKNESS : -1, VERTICAL ? -1 : BAR_THICKNESS);

    GtkWidget *row = gtk_center_box_new();
    GtkOrientation dir = VERTICAL ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL;
    gtk_orientable_set_orientation(GTK_ORIENTABLE(row), dir);
    GtkWidget *left = gtk_box_new(dir, 4);
    gtk_widget_set_margin_start(left, 6);
    if (VERTICAL) { gtk_widget_set_margin_end(left, 6); gtk_widget_set_margin_top(left, 6); }
    GtkWidget *start = gtk_button_new();
    gtk_widget_set_name(start, "start");
    gtk_widget_set_valign(start, GTK_ALIGN_CENTER);
    GtkWidget *sb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *mark = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_name(mark, "mark");
    gtk_widget_set_valign(mark, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(sb), mark);
    gtk_box_append(GTK_BOX(sb), gtk_label_new("Start"));
    gtk_button_set_child(GTK_BUTTON(start), sb);
    gtk_accessible_update_property(GTK_ACCESSIBLE(start), GTK_ACCESSIBLE_PROPERTY_LABEL, "Start", -1);
    g_signal_connect(start, "clicked", G_CALLBACK(toggle_popup), app);
    gtk_box_append(GTK_BOX(left), start);
    const char *wins[3] = {"Files", "Notes", "Settings"};
    for (int i = 0; i < 3; i++) {
        GtkWidget *b = gtk_button_new_with_label(wins[i]);
        gtk_widget_set_valign(b, GTK_ALIGN_CENTER);
        gtk_box_append(GTK_BOX(left), b);
    }
    gtk_center_box_set_start_widget(GTK_CENTER_BOX(row), left);
    clock_label = gtk_label_new("");
    gtk_accessible_update_property(GTK_ACCESSIBLE(clock_label), GTK_ACCESSIBLE_PROPERTY_LABEL, "Clock", -1);
    if (VERTICAL) gtk_widget_set_margin_bottom(clock_label, 14);
    else gtk_widget_set_margin_end(clock_label, 14);
    gtk_center_box_set_end_widget(GTK_CENTER_BOX(row), clock_label);
    update_clock();
    if (!g_getenv("WCOS_SPIKE_TIME")) g_timeout_add_seconds(30, clock_tick, NULL);
    gtk_window_set_child(GTK_WINDOW(win), row);
    gtk_widget_realize(win);
    GdkFrameClock *fc = gtk_widget_get_frame_clock(win);
    if (fc) g_signal_connect_after(fc, "after-paint", G_CALLBACK(on_first_frame), NULL);
    gtk_window_present(GTK_WINDOW(win));

    if (g_getenv("WCOS_SPIKE_OPEN")) toggle_popup(NULL, app);
}

int main(int argc, char **argv) {
    if (argc <= 0 || !argv) {
        fprintf(stderr, "spike-gtk: invalid argv\n");
        return 2;
    }
    rtl = g_getenv("WCOS_SPIKE_RTL") != NULL;
    scroll_bench = g_getenv("WCOS_SPIKE_SCROLL") != NULL;
    const char *e = g_getenv("WCOS_SPIKE_EDGE");
    if (e && *e) {
        if (!valid_env_token(e, 16)) {
            fprintf(stderr, "spike-gtk: invalid WCOS_SPIKE_EDGE\n");
            return 2;
        }
        if (g_strcmp0(e, "bottom") == 0) edge = GTK_LAYER_SHELL_EDGE_BOTTOM;
        else if (g_strcmp0(e, "top") == 0) edge = GTK_LAYER_SHELL_EDGE_TOP;
        else if (g_strcmp0(e, "left") == 0) edge = GTK_LAYER_SHELL_EDGE_LEFT;
        else if (g_strcmp0(e, "right") == 0) edge = GTK_LAYER_SHELL_EDGE_RIGHT;
        else {
            fprintf(stderr, "spike-gtk: unknown WCOS_SPIKE_EDGE\n");
            return 2;
        }
    }
    fill_model();
    GtkApplication *app = gtk_application_new("org.wcos.spike.gtk", G_APPLICATION_NON_UNIQUE);
    if (!app) return 1;
    g_signal_connect(app, "activate", G_CALLBACK(activate), NULL);
    int rc = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    return rc;
}
