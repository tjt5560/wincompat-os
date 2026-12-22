# SPDX-License-Identifier: MPL-2.0
# Builds the window-list test client and the shared-connection proof.
CFLAGS ?= -O2 -Wall -Wextra
PROTO_WLR = protocols/wlr-foreign-toplevel-management-unstable-v1.xml
PROTO_EXT = protocols/ext-foreign-toplevel-list-v1.xml
GEN = gen-wlr.h gen-wlr.c gen-ext.h gen-ext.c

all: toplevels shared_conn

gen-wlr.h: $(PROTO_WLR)
	wayland-scanner client-header $< $@
gen-wlr.c: $(PROTO_WLR)
	wayland-scanner private-code $< $@
gen-ext.h: $(PROTO_EXT)
	wayland-scanner client-header $< $@
gen-ext.c: $(PROTO_EXT)
	wayland-scanner private-code $< $@

toplevels: toplevels.c $(GEN)
	$(CC) $(CFLAGS) -o $@ toplevels.c gen-wlr.c gen-ext.c $$(pkg-config --cflags --libs wayland-client)

shared_conn: shared_conn.c gen-wlr.h gen-wlr.c
	$(CC) $(CFLAGS) -o $@ shared_conn.c gen-wlr.c $$(pkg-config --cflags --libs gtk4 wayland-client)

clean:
	rm -f toplevels shared_conn $(GEN)
