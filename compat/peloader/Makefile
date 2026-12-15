# WCOS PE loader (Compat team, M0 prototype)
CC ?= gcc
CFLAGS ?= -O2 -g -std=c11 -Wall -Wextra -Wno-unused-parameter
SAN = -fsanitize=address,undefined -fno-omit-frame-pointer
SRC = src/pe.c src/loader.c src/win32.c
HDR = src/pe.h src/win32.h
B = build

all: $(B)/wcos-peload $(B)/test_pe

$(B):
	mkdir -p $(B)
$(B)/wcos-peload: $(SRC) src/main.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -o $@ $(SRC) src/main.c
# fully static build for the initramfs
$(B)/wcos-peload.static: $(SRC) src/main.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -static -o $@ $(SRC) src/main.c
$(B)/test_pe: $(SRC) tests/test_pe.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Isrc -o $@ $(SRC) tests/test_pe.c
$(B)/test_pe_asan: $(SRC) tests/test_pe.c $(HDR) | $(B)
	$(CC) $(CFLAGS) $(SAN) -Isrc -o $@ $(SRC) tests/test_pe.c

test: $(B)/test_pe $(B)/test_pe_asan $(B)/wcos-peload
	$(B)/test_pe fixtures/bin
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_pe_asan fixtures/bin
	./tests/cli_tests.sh $(B)/wcos-peload fixtures/bin

static: $(B)/wcos-peload.static
fixtures:
	$(MAKE) -C fixtures
clean:
	rm -rf $(B)
.PHONY: all test static fixtures clean
