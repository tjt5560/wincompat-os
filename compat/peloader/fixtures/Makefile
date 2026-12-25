# SPDX-License-Identifier: MPL-2.0
# Rebuild the PE test fixtures (requires gcc-mingw-w64-x86-64 / -i686).
# The resulting .exe files are committed in bin/ so tests run without mingw.
.DELETE_ON_ERROR:

SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

CC64 ?= x86_64-w64-mingw32-gcc
CC32 ?= i686-w64-mingw32-gcc
NOCRT = -O2 -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe -e start -Wl,--dynamicbase,--high-entropy-va

define CHECK_OUT_DIR
	@python3 -c 'import os, stat, sys; d = sys.argv[1]; st = os.lstat(d); sv = os.statvfs(d); ok = stat.S_ISDIR(st.st_mode) and bool(st.st_mode & 0o222) and not (sv.f_flag & getattr(os, "ST_RDONLY", 1)); sys.exit(0 if ok else 2)' "$(dir $@)" || { echo "error: read-only or unsafe output directory" >&2; exit 2; }
endef

define CHECK_CC
	@command -v "$(1)" >/dev/null 2>&1 || { echo "error: missing cross-compiler $(1)" >&2; exit 2; }
endef

all: bin/hello_min.exe bin/msgbox.exe bin/unimpl.exe bin/hello_crt.exe bin/hello_crt32.exe

bin/hello_min.exe: src/hello_min.c
	$(call CHECK_CC,$(CC64))
	$(CHECK_OUT_DIR)
	$(CC64) $(NOCRT) -o "$@.tmp" "$<" -lkernel32 && mv -f "$@.tmp" "$@"

bin/msgbox.exe: src/msgbox.c
	$(call CHECK_CC,$(CC64))
	$(CHECK_OUT_DIR)
	$(CC64) $(NOCRT) -mwindows -o "$@.tmp" "$<" -luser32 -lkernel32 && mv -f "$@.tmp" "$@"

bin/unimpl.exe: src/unimpl.c
	$(call CHECK_CC,$(CC64))
	$(CHECK_OUT_DIR)
	$(CC64) $(NOCRT) -o "$@.tmp" "$<" -lkernel32 && mv -f "$@.tmp" "$@"

bin/hello_crt.exe: src/hello_crt.c
	$(call CHECK_CC,$(CC64))
	$(CHECK_OUT_DIR)
	$(CC64) -O2 -s -o "$@.tmp" "$<" && mv -f "$@.tmp" "$@"

bin/hello_crt32.exe: src/hello_crt.c
	$(call CHECK_CC,$(CC32))
	$(CHECK_OUT_DIR)
	$(CC32) -O2 -s -o "$@.tmp" "$<" && mv -f "$@.tmp" "$@"

verify-bins:
	@python3 -c 'import os, stat, sys; req = ("bin/hello_min.exe", "bin/msgbox.exe", "bin/unimpl.exe", "bin/hello_crt.exe", "bin/hello_crt32.exe"); [sys.exit(2) for p in req if not (os.path.exists(p) and not os.path.islink(p) and stat.S_ISREG(os.lstat(p).st_mode) and (os.lstat(p).st_mode & 0o444) and 64 <= os.lstat(p).st_size <= 16777216 and open(p, "rb").read(2) == b"MZ")]'

clean:
	$(CHECK_OUT_DIR)
	rm -f bin/*.exe bin/*.exe.tmp

.PHONY: all verify-bins clean
