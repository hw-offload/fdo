CC ?= cc
CFLAGS_HOST ?= -std=c99 -O2 -Wall -Wextra -Werror
CFLAGS_ASAN ?= -std=c99 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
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
	core/src/common/fdo_telemetry.c \
	core/src/ucode_210/fdo_210_fe_emit.c \
	core/src/ucode_210/fdo_210_ehash_tbl.c \
	core/src/ucode_210/fdo_210_ipsec_oh.c \
	core/src/ucode_210/fdo_210_mc.c \
	core/src/ucode_210/fdo_210_backend.c \
	core/src/ucode_106/fdo_106_rx_assist.c \
	core/src/ucode_106/fdo_106_cc_acl.c \
	core/src/ucode_106/fdo_106_hm_cache.c \
	core/src/ucode_106/fdo_106_backend.c

UNIT_TESTS := \
	test_keygen_crc64 \
	test_fe_opcodes \
	test_qef_crc32 \
	test_dual_ucode \
	test_plcr_hw \
	test_keygen_hw \
	test_ehash_lifecycle \
	test_ehash_stress \
	test_ipsec_mc_hc \
	test_telemetry

.PHONY: all check check-freestanding test-unit test-mc-intake test-fdo-check test-asan test-coverage test-emulator cocci-check libfdo_core fdo-ctl kmod clean

all: check

check: check-freestanding test-unit test-mc-intake test-fdo-check fdo-ctl

check-freestanding:
	@tests/test_freestanding_compile.sh

build/libfdo_core.so: $(CORE_SRCS)
	@mkdir -p build
	$(CC) $(CFLAGS_HOST) -fPIC -shared $(CORE_INC) $(CORE_SRCS) -o $@

libfdo_core: build/libfdo_core.so

test-unit:
	@mkdir -p tests/bin
	@set -e; for t in $(UNIT_TESTS); do \
		$(CC) $(CFLAGS_HOST) $(CORE_INC) tests/$$t.c $(CORE_SRCS) -o tests/bin/$$t; \
		./tests/bin/$$t; \
	done

test-mc-intake:
	@CC="$(CC)" python3 tests/test_mc_intake.py

# Exits non-zero unless the document validates against the capability contract.
test-fdo-check:
	@python3 tests/test_fdo_check.py
	@bash tools/fdo-check/fdo-check --capability-json >/dev/null
	@echo "PASS: fdo-check --capability-json (schema-valid without VyOS modules)"

test-asan:
	@mkdir -p tests/bin/asan
	@set -e; for t in $(UNIT_TESTS); do \
		$(CC) $(CFLAGS_ASAN) $(CORE_INC) tests/$$t.c $(CORE_SRCS) -o tests/bin/asan/$$t; \
		./tests/bin/asan/$$t; \
	done

test-coverage:
	@rm -rf build/cov build/gcov && mkdir -p build/cov build/gcov
	@set -e; for f in $(CORE_SRCS); do \
		b=$$(basename "$$f" .c); \
		$(CC) -std=c99 -O0 --coverage -Wall -Wextra -Werror $(CORE_INC) -c "$$f" -o "build/cov/$$b.o"; \
	done
	@ar rcs build/cov/libfdo_core.a build/cov/*.o
	@set -e; for t in $(UNIT_TESTS); do \
		$(CC) -std=c99 -O0 --coverage -Wall -Wextra -Werror $(CORE_INC) "tests/$$t.c" build/cov/libfdo_core.a -o "build/cov/$$t"; \
		"./build/cov/$$t"; \
	done
	@gcov -o build/cov $(CORE_SRCS) >/dev/null && mv -f *.gcov build/gcov/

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
