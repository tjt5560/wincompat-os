# WCOS top-level build/test entry points.
#   make            build the PE loader
#   make test       PE loader unit + ASan + CLI tests
#   make smoke      fast smoke suite (testing/smoke/suite.toml, tag "fast")
#   make boot       build initramfs and boot it in QEMU (WCOS kernel if built, else distro)
#   make smoke-all  fast + slow suites (includes QEMU boots)
#   make kernel     build the WCOS kernel from kernel.org sources (~4 min on 8 cores)
#   make mockup     re-render the shell mockup screenshots
#   make fixtures   rebuild PE fixtures (needs mingw-w64)
#   make check      everything verifiable on one box (test + smoke-all)

all:
	$(MAKE) -C compat/peloader all
test:
	$(MAKE) -C compat/peloader test
smoke: all
	python3 testing/smoke/smoke.py --tags fast
smoke-all: all
	python3 testing/smoke/smoke.py --tags fast,slow
boot:
	kernel/boot/boot-test.sh
kernel:
	kernel/boot/build-kernel.sh
mockup:
	python3 shell/mockup/screenshot.py
fixtures:
	$(MAKE) -C compat/peloader/fixtures
check: test smoke-all
deps:
	tools/install-deps.sh
clean:
	$(MAKE) -C compat/peloader clean
	rm -rf testing/results
.PHONY: all test smoke smoke-all boot kernel mockup fixtures check deps clean
