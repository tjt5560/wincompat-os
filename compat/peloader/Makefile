# SPDX-License-Identifier: MPL-2.0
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
# export / delay-import / TLS parsers: synthetic images built at test time (tests/test_pe_dirs.c)
$(B)/test_pe_dirs: $(SRC) tests/test_pe_dirs.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Isrc -o $@ $(SRC) tests/test_pe_dirs.c
$(B)/test_pe_dirs_asan: $(SRC) tests/test_pe_dirs.c $(HDR) | $(B)
	$(CC) $(CFLAGS) $(SAN) -Isrc -o $@ $(SRC) tests/test_pe_dirs.c
$(B)/test_win32_k32_batch: $(SRC) tests/test_win32_k32_batch.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_k32_batch.c
$(B)/test_win32_k32_batch_asan: $(SRC) tests/test_win32_k32_batch.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_k32_batch.c
$(B)/test_delay_binding: $(SRC) tests/test_delay_binding.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_delay_binding.c
$(B)/test_delay_binding_asan: $(SRC) tests/test_delay_binding.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_delay_binding.c
$(B)/test_win32_k32_io: $(SRC) tests/test_win32_k32_io.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_k32_io.c
$(B)/test_win32_k32_io_asan: $(SRC) tests/test_win32_k32_io.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_k32_io.c
$(B)/test_win32_shlwapi: $(SRC) tests/test_win32_shlwapi.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_shlwapi.c
$(B)/test_win32_shlwapi_asan: $(SRC) tests/test_win32_shlwapi.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_shlwapi.c
$(B)/test_win32_bcrypt: $(SRC) tests/test_win32_bcrypt.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_bcrypt.c
$(B)/test_win32_bcrypt_asan: $(SRC) tests/test_win32_bcrypt.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_bcrypt.c
$(B)/test_win32_msimg32: $(SRC) tests/test_win32_msimg32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_msimg32.c
$(B)/test_win32_msimg32_asan: $(SRC) tests/test_win32_msimg32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_msimg32.c
$(B)/test_win32_shlwapi_registry: $(SRC) tests/test_win32_shlwapi_registry.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_shlwapi_registry.c
$(B)/test_win32_shlwapi_registry_asan: $(SRC) tests/test_win32_shlwapi_registry.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_shlwapi_registry.c
$(B)/test_win32_wininet: $(SRC) tests/test_win32_wininet.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_wininet.c
$(B)/test_win32_wininet_asan: $(SRC) tests/test_win32_wininet.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_wininet.c
$(B)/test_win32_oleaut32: $(SRC) tests/test_win32_oleaut32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_oleaut32.c
$(B)/test_win32_oleaut32_asan: $(SRC) tests/test_win32_oleaut32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_oleaut32.c
$(B)/test_win32_failclosed: $(SRC) tests/test_win32_failclosed.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_failclosed.c
$(B)/test_win32_failclosed_asan: $(SRC) tests/test_win32_failclosed.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_failclosed.c
$(B)/test_win32_uia_offline: $(SRC) tests/test_win32_uia_offline.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_uia_offline.c
$(B)/test_win32_uia_offline_asan: $(SRC) tests/test_win32_uia_offline.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_uia_offline.c
$(B)/test_win32_gdiplus_lifecycle: $(SRC) tests/test_win32_gdiplus_lifecycle.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_lifecycle.c
$(B)/test_win32_gdiplus_lifecycle_asan: $(SRC) tests/test_win32_gdiplus_lifecycle.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_lifecycle.c
$(B)/test_win32_gdiplus_create: $(SRC) tests/test_win32_gdiplus_create.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_create.c
$(B)/test_win32_gdiplus_create_asan: $(SRC) tests/test_win32_gdiplus_create.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_create.c
$(B)/test_win32_gdiplus_query: $(SRC) tests/test_win32_gdiplus_query.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_query.c
$(B)/test_win32_gdiplus_query_asan: $(SRC) tests/test_win32_gdiplus_query.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_query.c
$(B)/test_win32_gdiplus_state: $(SRC) tests/test_win32_gdiplus_state.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_state.c
$(B)/test_win32_gdiplus_state_asan: $(SRC) tests/test_win32_gdiplus_state.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_state.c
$(B)/test_win32_gdiplus_transform: $(SRC) tests/test_win32_gdiplus_transform.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_transform.c
$(B)/test_win32_gdiplus_transform_asan: $(SRC) tests/test_win32_gdiplus_transform.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_transform.c
$(B)/test_win32_gdiplus_image_text: $(SRC) tests/test_win32_gdiplus_image_text.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_image_text.c
$(B)/test_win32_gdiplus_image_text_asan: $(SRC) tests/test_win32_gdiplus_image_text.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_image_text.c
$(B)/test_win32_gdiplus_drawing: $(SRC) tests/test_win32_gdiplus_drawing.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_drawing.c
$(B)/test_win32_gdiplus_drawing_asan: $(SRC) tests/test_win32_gdiplus_drawing.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_gdiplus_drawing.c
$(B)/test_win32_winscp_delay: $(SRC) tests/test_win32_winscp_delay.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_winscp_delay.c
$(B)/test_win32_winscp_delay_asan: $(SRC) tests/test_win32_winscp_delay.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_winscp_delay.c
$(B)/test_win32_crypt32: $(SRC) tests/test_win32_crypt32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_crypt32.c
$(B)/test_win32_crypt32_asan: $(SRC) tests/test_win32_crypt32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_crypt32.c
$(B)/test_win32_uxtheme: $(SRC) tests/test_win32_uxtheme.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_uxtheme.c
$(B)/test_win32_uxtheme_asan: $(SRC) tests/test_win32_uxtheme.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_uxtheme.c
$(B)/test_win32_user32: $(SRC) tests/test_win32_user32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_user32.c
$(B)/test_win32_user32_asan: $(SRC) tests/test_win32_user32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_user32.c
$(B)/test_win32_dwmapi: $(SRC) tests/test_win32_dwmapi.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_dwmapi.c
$(B)/test_win32_dwmapi_asan: $(SRC) tests/test_win32_dwmapi.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_dwmapi.c
$(B)/test_win32_imm32: $(SRC) tests/test_win32_imm32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_imm32.c
$(B)/test_win32_imm32_asan: $(SRC) tests/test_win32_imm32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_imm32.c
$(B)/test_win32_winscp_remaining: $(SRC) tests/test_win32_winscp_remaining.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_winscp_remaining.c
$(B)/test_win32_winscp_remaining_asan: $(SRC) tests/test_win32_winscp_remaining.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_winscp_remaining.c
$(B)/test_win32_7za_advapi_user32: $(SRC) tests/test_win32_7za_advapi_user32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_7za_advapi_user32.c
$(B)/test_win32_7za_advapi_user32_asan: $(SRC) tests/test_win32_7za_advapi_user32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_7za_advapi_user32.c
$(B)/test_win32_7za_oleaut32: $(SRC) tests/test_win32_7za_oleaut32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_7za_oleaut32.c
$(B)/test_win32_7za_oleaut32_asan: $(SRC) tests/test_win32_7za_oleaut32.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_7za_oleaut32.c
$(B)/test_win32_msvcrt_memory: $(SRC) tests/test_win32_msvcrt_memory.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_memory.c
$(B)/test_win32_msvcrt_memory_asan: $(SRC) tests/test_win32_msvcrt_memory.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_memory.c
$(B)/test_win32_msvcrt_alloc: $(SRC) tests/test_win32_msvcrt_alloc.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_alloc.c -Wl,--wrap=malloc,--wrap=free,--wrap=_exit
$(B)/test_win32_msvcrt_alloc_asan: $(SRC) tests/test_win32_msvcrt_alloc.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_alloc.c -Wl,--wrap=malloc,--wrap=free,--wrap=_exit
$(B)/test_win32_kernel32_time: $(SRC) tests/test_win32_kernel32_time.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_time.c
$(B)/test_win32_kernel32_time_asan: $(SRC) tests/test_win32_kernel32_time.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_time.c
$(B)/test_win32_kernel32_virtual: $(SRC) tests/test_win32_kernel32_virtual.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_virtual.c -Wl,--wrap=mmap,--wrap=mprotect
$(B)/test_win32_kernel32_virtual_asan: $(SRC) tests/test_win32_kernel32_virtual.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_virtual.c -Wl,--wrap=mmap,--wrap=mprotect
$(B)/test_win32_msvcrt_stdio: $(SRC) tests/test_win32_msvcrt_stdio.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_stdio.c
$(B)/test_win32_msvcrt_stdio_asan: $(SRC) tests/test_win32_msvcrt_stdio.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_stdio.c
$(B)/test_win32_msvcrt_startup: $(SRC) tests/test_win32_msvcrt_startup.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_startup.c -Wl,--wrap=free,--wrap=fflush
$(B)/test_win32_msvcrt_startup_asan: $(SRC) tests/test_win32_msvcrt_startup.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_startup.c -Wl,--wrap=free,--wrap=fflush
$(B)/test_win32_kernel32_fs: $(SRC) tests/test_win32_kernel32_fs.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_fs.c -Wl,--wrap=syscall
$(B)/test_win32_kernel32_fs_asan: $(SRC) tests/test_win32_kernel32_fs.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_fs.c -Wl,--wrap=syscall
$(B)/test_win32_kernel32_find: $(SRC) tests/test_win32_kernel32_find.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_find.c
$(B)/test_win32_kernel32_find_asan: $(SRC) tests/test_win32_kernel32_find.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_find.c
$(B)/test_win32_kernel32_filepos: $(SRC) tests/test_win32_kernel32_filepos.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_filepos.c
$(B)/test_win32_kernel32_filepos_asan: $(SRC) tests/test_win32_kernel32_filepos.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_filepos.c
$(B)/test_win32_kernel32_sysinfo: $(SRC) tests/test_win32_kernel32_sysinfo.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_sysinfo.c
$(B)/test_win32_kernel32_sysinfo_asan: $(SRC) tests/test_win32_kernel32_sysinfo.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_sysinfo.c
$(B)/test_win32_kernel32_mapsync: $(SRC) tests/test_win32_kernel32_mapsync.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_mapsync.c
$(B)/test_win32_kernel32_mapsync_asan: $(SRC) tests/test_win32_kernel32_mapsync.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_mapsync.c
$(B)/test_win32_kernel32_threads: $(SRC) tests/test_win32_kernel32_threads.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_threads.c
$(B)/test_win32_kernel32_threads_asan: $(SRC) tests/test_win32_kernel32_threads.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_threads.c
$(B)/test_win32_msvcrt_startup_extra: $(SRC) tests/test_win32_msvcrt_startup_extra.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_startup_extra.c
$(B)/test_win32_msvcrt_startup_extra_asan: $(SRC) tests/test_win32_msvcrt_startup_extra.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_startup_extra.c
$(B)/test_win32_kernel32_console: $(SRC) tests/test_win32_kernel32_console.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_console.c
$(B)/test_win32_kernel32_console_asan: $(SRC) tests/test_win32_kernel32_console.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_console.c
$(B)/test_win32_teb_gs_stackprobe: $(SRC) tests/test_win32_teb_gs_stackprobe.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_teb_gs_stackprobe.c
$(B)/test_win32_teb_gs_stackprobe_asan: $(SRC) tests/test_win32_teb_gs_stackprobe.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_teb_gs_stackprobe.c
$(B)/test_win32_oleaut32_user32_7za: $(SRC) tests/test_win32_oleaut32_user32_7za.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_oleaut32_user32_7za.c
$(B)/test_win32_oleaut32_user32_7za_asan: $(SRC) tests/test_win32_oleaut32_user32_7za.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_oleaut32_user32_7za.c
$(B)/test_win32_msvcrt_crt_eh: $(SRC) tests/test_win32_msvcrt_crt_eh.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_crt_eh.c
$(B)/test_win32_msvcrt_crt_eh_asan: $(SRC) tests/test_win32_msvcrt_crt_eh.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_msvcrt_crt_eh.c
$(B)/test_win32_kernel32_fs_volume: $(SRC) tests/test_win32_kernel32_fs_volume.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_fs_volume.c
$(B)/test_win32_kernel32_fs_volume_asan: $(SRC) tests/test_win32_kernel32_fs_volume.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_fs_volume.c
$(B)/test_win32_kernel32_module_proc: $(SRC) tests/test_win32_kernel32_module_proc.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror -Isrc -o $@ $(SRC) tests/test_win32_kernel32_module_proc.c
$(B)/test_win32_kernel32_module_proc_asan: $(SRC) tests/test_win32_kernel32_module_proc.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -Werror $(SAN) -Isrc -o $@ $(SRC) tests/test_win32_kernel32_module_proc.c
# synthetic images for the CLI tests and as extra fuzz seeds (regenerated every run)
synth: $(B)/test_pe_dirs
	rm -rf $(B)/synth && mkdir -p $(B)/synth && $(B)/test_pe_dirs --emit $(B)/synth

# Fuzzing of the untrusted-input boundary (see tests/fuzz_pe.c). FUZZ_ITERS / FUZZ_SEED override.
FUZZ_ITERS ?= 30000
FUZZ_SEED ?= 1214
FUZZ_SECONDS ?= 60
SANF = -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
$(B)/fuzz_pe_san: $(SRC) tests/fuzz_pe.c $(HDR) | $(B)
	$(CC) $(CFLAGS) -O1 $(SANF) -DWCOS_FUZZ_STANDALONE -Isrc -o $@ $(SRC) tests/fuzz_pe.c
fuzz-seeds: synth
	rm -rf $(B)/fuzz-seeds && mkdir -p $(B)/fuzz-seeds && cp fixtures/bin/*.exe $(B)/synth/*.exe $(B)/fuzz-seeds/
fuzz: $(B)/fuzz_pe_san fuzz-seeds
	./tests/fuzz_run.sh $(B)/fuzz_pe_san $(B)/fuzz-seeds $(FUZZ_ITERS) $(FUZZ_SEED)
# Coverage-guided libFuzzer build; needs clang (absent on the current reference box -> SKIP).
$(B)/fuzz_pe_libfuzzer: $(SRC) tests/fuzz_pe.c $(HDR) | $(B)
	clang -O1 -g -std=c11 -fsanitize=fuzzer,address,undefined -Isrc -o $@ $(SRC) tests/fuzz_pe.c
fuzz-libfuzzer:
	@if command -v clang >/dev/null 2>&1; then \
	  $(MAKE) $(B)/fuzz_pe_libfuzzer synth && mkdir -p $(B)/corpus && cp fixtures/bin/*.exe $(B)/synth/*.exe $(B)/corpus/ && \
	  $(B)/fuzz_pe_libfuzzer $(B)/corpus -max_total_time=$(FUZZ_SECONDS) -max_len=65536 -artifact_prefix=$(B)/; \
	else echo "SKIP fuzz-libfuzzer: clang not installed (use 'make fuzz')"; fi

# One CPU-hour of coverage-guided fuzzing (M1 criterion 7): FUZZ_JOBS parallel libFuzzer jobs of
# FUZZ_JOB_SECONDS each; logs and any crash artifacts land in $(B)/fuzz-hour/. Weekly, not in smoke.
FUZZ_JOBS ?= 4
FUZZ_JOB_SECONDS ?= 900
fuzz-hour:
	@if command -v clang >/dev/null 2>&1; then \
	  $(MAKE) $(B)/fuzz_pe_libfuzzer synth && mkdir -p $(B)/corpus $(B)/fuzz-hour && cp fixtures/bin/*.exe $(B)/synth/*.exe $(B)/corpus/ && \
	  cd $(B)/fuzz-hour && ASAN_OPTIONS=detect_leaks=0 nice -n 10 ../fuzz_pe_libfuzzer ../corpus -jobs=$(FUZZ_JOBS) -workers=$(FUZZ_JOBS) \
	    -max_total_time=$(FUZZ_JOB_SECONDS) -max_len=65536 -artifact_prefix=./ > summary.log 2>&1; rc=$$?; \
	  echo "fuzz-hour: $(FUZZ_JOBS) jobs x $(FUZZ_JOB_SECONDS) s, exit $$rc, crash artifacts: $$(ls crash-* oom-* timeout-* 2>/dev/null | wc -l)"; exit $$rc; \
	else echo "SKIP fuzz-hour: clang not installed"; fi

test: $(B)/test_win32_teb_gs_stackprobe $(B)/test_win32_teb_gs_stackprobe_asan $(B)/test_win32_oleaut32_user32_7za $(B)/test_win32_oleaut32_user32_7za_asan $(B)/test_win32_msvcrt_crt_eh $(B)/test_win32_msvcrt_crt_eh_asan $(B)/test_win32_kernel32_fs_volume $(B)/test_win32_kernel32_fs_volume_asan $(B)/test_win32_kernel32_module_proc $(B)/test_win32_kernel32_module_proc_asan $(B)/test_win32_kernel32_console $(B)/test_win32_kernel32_console_asan $(B)/test_win32_msvcrt_startup_extra $(B)/test_win32_msvcrt_startup_extra_asan $(B)/test_win32_kernel32_threads $(B)/test_win32_kernel32_threads_asan $(B)/test_pe $(B)/test_pe_asan $(B)/test_pe_dirs $(B)/test_pe_dirs_asan $(B)/test_win32_k32_batch $(B)/test_win32_k32_batch_asan $(B)/test_delay_binding $(B)/test_delay_binding_asan $(B)/test_win32_k32_io $(B)/test_win32_k32_io_asan $(B)/test_win32_shlwapi $(B)/test_win32_shlwapi_asan $(B)/test_win32_bcrypt $(B)/test_win32_bcrypt_asan $(B)/test_win32_msimg32 $(B)/test_win32_msimg32_asan $(B)/test_win32_shlwapi_registry $(B)/test_win32_shlwapi_registry_asan $(B)/test_win32_wininet $(B)/test_win32_wininet_asan $(B)/test_win32_oleaut32 $(B)/test_win32_oleaut32_asan $(B)/test_win32_failclosed $(B)/test_win32_failclosed_asan $(B)/test_win32_uia_offline $(B)/test_win32_uia_offline_asan $(B)/test_win32_gdiplus_lifecycle $(B)/test_win32_gdiplus_lifecycle_asan $(B)/test_win32_gdiplus_create $(B)/test_win32_gdiplus_create_asan $(B)/test_win32_gdiplus_query $(B)/test_win32_gdiplus_query_asan $(B)/test_win32_gdiplus_state $(B)/test_win32_gdiplus_state_asan $(B)/test_win32_gdiplus_transform $(B)/test_win32_gdiplus_transform_asan $(B)/test_win32_gdiplus_image_text $(B)/test_win32_gdiplus_image_text_asan $(B)/test_win32_gdiplus_drawing $(B)/test_win32_gdiplus_drawing_asan $(B)/test_win32_winscp_delay $(B)/test_win32_winscp_delay_asan $(B)/test_win32_winscp_remaining $(B)/test_win32_winscp_remaining_asan $(B)/test_win32_7za_advapi_user32 $(B)/test_win32_7za_advapi_user32_asan $(B)/test_win32_7za_oleaut32 $(B)/test_win32_7za_oleaut32_asan $(B)/test_win32_msvcrt_memory $(B)/test_win32_msvcrt_memory_asan $(B)/test_win32_msvcrt_alloc $(B)/test_win32_msvcrt_alloc_asan $(B)/test_win32_kernel32_time $(B)/test_win32_kernel32_time_asan $(B)/test_win32_kernel32_virtual $(B)/test_win32_kernel32_virtual_asan $(B)/test_win32_msvcrt_stdio $(B)/test_win32_msvcrt_stdio_asan $(B)/test_win32_msvcrt_startup $(B)/test_win32_msvcrt_startup_asan $(B)/test_win32_kernel32_fs $(B)/test_win32_kernel32_fs_asan $(B)/test_win32_kernel32_find $(B)/test_win32_kernel32_find_asan $(B)/test_win32_kernel32_sysinfo $(B)/test_win32_kernel32_sysinfo_asan $(B)/test_win32_kernel32_mapsync $(B)/test_win32_kernel32_mapsync_asan $(B)/test_win32_kernel32_filepos $(B)/test_win32_kernel32_filepos_asan $(B)/test_win32_imm32 $(B)/test_win32_imm32_asan $(B)/test_win32_dwmapi $(B)/test_win32_dwmapi_asan $(B)/test_win32_user32 $(B)/test_win32_user32_asan $(B)/test_win32_uxtheme $(B)/test_win32_uxtheme_asan $(B)/test_win32_crypt32 $(B)/test_win32_crypt32_asan $(B)/wcos-peload synth
	$(B)/test_pe fixtures/bin
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_pe_asan fixtures/bin
	$(B)/test_pe_dirs
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_pe_dirs_asan
	$(B)/test_win32_k32_batch
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_k32_batch_asan
	$(B)/test_delay_binding
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_delay_binding_asan
	$(B)/test_win32_k32_io
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_k32_io_asan
	$(B)/test_win32_shlwapi
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_shlwapi_asan
	$(B)/test_win32_bcrypt
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_bcrypt_asan
	$(B)/test_win32_msimg32
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_msimg32_asan
	$(B)/test_win32_shlwapi_registry
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_shlwapi_registry_asan
	$(B)/test_win32_wininet
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_wininet_asan
	$(B)/test_win32_oleaut32
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_oleaut32_asan
	$(B)/test_win32_failclosed
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_failclosed_asan
	$(B)/test_win32_uia_offline
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_uia_offline_asan
	$(B)/test_win32_gdiplus_lifecycle
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_gdiplus_lifecycle_asan
	$(B)/test_win32_gdiplus_create
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_gdiplus_create_asan
	$(B)/test_win32_gdiplus_query
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_gdiplus_query_asan
	$(B)/test_win32_gdiplus_state
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_gdiplus_state_asan
	$(B)/test_win32_gdiplus_transform
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_gdiplus_transform_asan
	$(B)/test_win32_gdiplus_image_text
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_gdiplus_image_text_asan
	$(B)/test_win32_gdiplus_drawing
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_gdiplus_drawing_asan
	$(B)/test_win32_winscp_delay
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_winscp_delay_asan
	$(B)/test_win32_winscp_remaining
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_winscp_remaining_asan
	$(B)/test_win32_7za_advapi_user32
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_7za_advapi_user32_asan
	$(B)/test_win32_7za_oleaut32
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_7za_oleaut32_asan
	$(B)/test_win32_msvcrt_memory
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_msvcrt_memory_asan
	$(B)/test_win32_msvcrt_alloc
	ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1 $(B)/test_win32_msvcrt_alloc_asan
	$(B)/test_win32_kernel32_time
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_time_asan
	$(B)/test_win32_kernel32_virtual
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_virtual_asan
	$(B)/test_win32_msvcrt_stdio
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_msvcrt_stdio_asan
	$(B)/test_win32_msvcrt_startup
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_msvcrt_startup_asan
	$(B)/test_win32_kernel32_fs
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_fs_asan
	$(B)/test_win32_kernel32_find
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_find_asan
	$(B)/test_win32_kernel32_filepos
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_filepos_asan
	$(B)/test_win32_kernel32_sysinfo
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_sysinfo_asan
	$(B)/test_win32_kernel32_mapsync
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_mapsync_asan
	$(B)/test_win32_kernel32_threads
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_threads_asan
	$(B)/test_win32_msvcrt_startup_extra
	$(B)/test_win32_oleaut32_user32_7za
	$(B)/test_win32_teb_gs_stackprobe
	$(B)/test_win32_msvcrt_crt_eh
	$(B)/test_win32_kernel32_fs_volume
	$(B)/test_win32_kernel32_module_proc
	$(B)/test_win32_kernel32_console
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_msvcrt_startup_extra_asan
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_oleaut32_user32_7za_asan
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_teb_gs_stackprobe_asan
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_msvcrt_crt_eh_asan
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_fs_volume_asan
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_module_proc_asan
	ASAN_OPTIONS=detect_leaks=1 $(B)/test_win32_kernel32_console_asan
	$(B)/test_win32_imm32
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_imm32_asan
	$(B)/test_win32_dwmapi
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_dwmapi_asan
	$(B)/test_win32_user32
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_user32_asan
	$(B)/test_win32_uxtheme
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_uxtheme_asan
	$(B)/test_win32_crypt32
	ASAN_OPTIONS=detect_leaks=0 $(B)/test_win32_crypt32_asan
	./tests/cli_tests.sh $(B)/wcos-peload fixtures/bin $(B)/synth
	python3 tests/test_corpus_coverage.py

static: $(B)/wcos-peload.static
fixtures:
	$(MAKE) -C fixtures
clean:
	rm -rf $(B)
.PHONY: all test fuzz fuzz-seeds fuzz-libfuzzer fuzz-hour synth static fixtures clean
