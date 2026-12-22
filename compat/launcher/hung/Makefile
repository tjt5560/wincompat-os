# SPDX-License-Identifier: MPL-2.0
# Builds wcos-hung.exe into $(OUT) (git-ignored by default). No Microsoft code: mingw-w64 only.
CC64 ?= x86_64-w64-mingw32-gcc
OUT ?= ../work/hung
$(OUT)/wcos-hung.exe: wcos-hung.c
	mkdir -p $(OUT)
	$(CC64) -O2 -Wall -Wextra -Werror -municode -s -static -Wl,--no-insert-timestamp -o $@ $<
