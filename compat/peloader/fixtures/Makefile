# Rebuild the PE test fixtures (requires gcc-mingw-w64-x86-64 / -i686).
# The resulting .exe files are committed in bin/ so tests run without mingw.
CC64 ?= x86_64-w64-mingw32-gcc
CC32 ?= i686-w64-mingw32-gcc
NOCRT = -O2 -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe -e start -Wl,--dynamicbase,--high-entropy-va

all: bin/hello_min.exe bin/msgbox.exe bin/unimpl.exe bin/hello_crt.exe bin/hello_crt32.exe

bin/hello_min.exe: src/hello_min.c
	$(CC64) $(NOCRT) -o $@ $< -lkernel32
bin/msgbox.exe: src/msgbox.c
	$(CC64) $(NOCRT) -mwindows -o $@ $< -luser32 -lkernel32
bin/unimpl.exe: src/unimpl.c
	$(CC64) $(NOCRT) -o $@ $< -lkernel32
bin/hello_crt.exe: src/hello_crt.c
	$(CC64) -O2 -s -o $@ $<
bin/hello_crt32.exe: src/hello_crt.c
	$(CC32) -O2 -s -o $@ $<

clean:
	rm -f bin/*.exe
.PHONY: all clean
