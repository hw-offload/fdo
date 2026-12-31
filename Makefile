CC ?= cc
CFLAGS_HOST ?= -std=c99 -O2 -Wall -Wextra -Werror
CORE_INC := -Icore/include
CORE_SRCS := \
	core/src/common/fdo_crc64.c \
	core/src/common/fdo_qef.c \
	core/src/common/fdo_ucode_detect.c \
	core/src/common/fdo_muram_budget.c \
	core/src/common/fdo_keygen.c \
	core/src/common/fdo_hc_sync.c \
	core/src/common/fdo_plcr.c \
	core/src/common/fdo_cc_tree.c \
	core/src/common/fdo_soft_parser.c \
	core/src/common/fdo_core_init.c \
	core/src/ucode_210/fdo_210_fe_emit.c \
	core/src/ucode_210/fdo_210_ehash_tbl.c \
	core/src/ucode_210/fdo_210_ipsec_oh.c \
	core/src/ucode_210/fdo_210_backend.c \
	core/src/ucode_106/fdo_106_rx_assist.c \
	core/src/ucode_106/fdo_106_cc_acl.c \
	core/src/ucode_106/fdo_106_hm_cache.c \
	core/src/ucode_106/fdo_106_backend.c

.PHONY: all check check-freestanding test-unit test-emulator cocci-check libfdo_core fdo-ctl kmod clean

all: check

check: check-freestanding test-unit fdo-ctl

check-freestanding:
	@tests/test_freestanding_compile.sh

build/libfdo_core.so: $(CORE_SRCS)
	@mkdir -p build
	$(CC) $(CFLAGS_HOST) -fPIC -shared $(CORE_INC) $(CORE_SRCS) -o $@

libfdo_core: build/libfdo_core.so

test-unit:
	@mkdir -p tests/bin
	$(CC) $(CFLAGS_HOST) $(CORE_INC) tests/test_keygen_crc64.c $(CORE_SRCS) -o tests/bin/test_keygen_crc64
	$(CC) $(CFLAGS_HOST) $(CORE_INC) tests/test_fe_opcodes.c $(CORE_SRCS) -o tests/bin/test_fe_opcodes
	$(CC) $(CFLAGS_HOST) $(CORE_INC) tests/test_qef_crc32.c $(CORE_SRCS) -o tests/bin/test_qef_crc32
	$(CC) $(CFLAGS_HOST) $(CORE_INC) tests/test_dual_ucode.c $(CORE_SRCS) -o tests/bin/test_dual_ucode
	$(CC) $(CFLAGS_HOST) $(CORE_INC) tests/test_plcr_hw.c $(CORE_SRCS) -o tests/bin/test_plcr_hw
	$(CC) $(CFLAGS_HOST) $(CORE_INC) tests/test_keygen_hw.c $(CORE_SRCS) -o tests/bin/test_keygen_hw
	$(CC) $(CFLAGS_HOST) $(CORE_INC) tests/test_ehash_lifecycle.c $(CORE_SRCS) -o tests/bin/test_ehash_lifecycle
	./tests/bin/test_keygen_crc64
	./tests/bin/test_fe_opcodes
	./tests/bin/test_qef_crc32
	./tests/bin/test_dual_ucode
	./tests/bin/test_plcr_hw
	./tests/bin/test_keygen_hw
	./tests/bin/test_ehash_lifecycle

test-emulator: build/libfdo_core.so
	python3 tests/emulator/test_dual_ucode_emulator.py

cocci-check:
	@scripts/cocci/run-cocci.sh

fdo-ctl:
	$(MAKE) -C tools/fdo-ctl

kmod:
	@test -n "$(KDIR)" || { echo "Usage: make kmod KDIR=/path/to/linux-build"; exit 1; }
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)/linux/kmod" modules

clean:
	rm -rf build tests/bin
	$(MAKE) -C tools/fdo-ctl clean
