# SPDX-License-Identifier: MPL-2.0
CFLAGS ?= -O2 -Wall -Wextra
PKGS = gtk4 gtk4-layer-shell-0
spike-gtk: spike_gtk.c
	$(CC) $(CFLAGS) -o $@ $< $$(pkg-config --cflags --libs $(PKGS))
clean:
	rm -f spike-gtk
