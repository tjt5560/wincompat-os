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

# Fuzzing of the untrusted-input boundary (see tests/fuzz_pe.c). FUZZ_ITERS / FUZZ_SEED override.
FUZZ_ITERS ?= 30000
FUZZ_SEED ?= 1214
FUZZ_SECONDS ?= 60
SANF = -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
$(B)/fuzz_pe_san: $(SRC) tests/fuzz_pe.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -O1 $(SANF) -DWCOS_FUZZ_STANDALONE -Isrc -o $@ $(SRC) tests/fuzz_pe.c
fuzz: $(B)/fuzz_pe_san
	./tests/fuzz_run.sh $(B)/fuzz_pe_san fixtures/bin $(FUZZ_ITERS) $(FUZZ_SEED)
# Coverage-guided libFuzzer build; needs clang (absent on the current reference box -> SKIP).
$(B)/fuzz_pe_libfuzzer: $(SRC) tests/fuzz_pe.c $(HDR) | $(B)
	clang -O1 -g -std=c11 -fsanitize=fuzzer,address,undefined -Isrc -o $@ $(SRC) tests/fuzz_pe.c
fuzz-libfuzzer:
	@if command -v clang >/dev/null 2>&1; then \
	  $(MAKE) $(B)/fuzz_pe_libfuzzer && mkdir -p $(B)/corpus && cp fixtures/bin/*.exe $(B)/corpus/ && \
	  $(B)/fuzz_pe_libfuzzer $(B)/corpus -max_total_time=$(FUZZ_SECONDS) -max_len=65536; \
	else echo "SKIP fuzz-libfuzzer: clang not installed (use 'make fuzz')"; fi

test: $(B)/test_pe $(B)/test_pe_asan $(B)/wcos-peload
	$(B)/test_pe fixtures/bin
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_pe_asan fixtures/bin
	./tests/cli_tests.sh $(B)/wcos-peload fixtures/bin

static: $(B)/wcos-peload.static
fixtures:
	$(MAKE) -C fixtures
clean:
	rm -rf $(B)
.PHONY: all test fuzz fuzz-libfuzzer static fixtures clean
