# SPDX-License-Identifier: MIT
# Builds the three files into $(OUT) (git-ignored by default). No Microsoft code: mingw-w64 only.
CC64 ?= x86_64-w64-mingw32-gcc
OUT ?= ../../work/child-start
CFLAGS64 = -O2 -Wall -Wextra -Werror -s -Wl,--no-insert-timestamp

all: $(OUT)/parent.exe $(OUT)/child.exe $(OUT)/childstart.dll

$(OUT):
	mkdir -p $@

$(OUT)/%.exe: %.c | $(OUT)
	$(CC64) $(CFLAGS64) -o $@ $<

$(OUT)/childstart.dll: childstart.c | $(OUT)
	$(CC64) $(CFLAGS64) -shared -o $@ $<

clean:
	rm -f $(OUT)/parent.exe $(OUT)/child.exe $(OUT)/childstart.dll

.PHONY: all clean
