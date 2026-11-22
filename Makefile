# Trophy Info - standalone PS5 payload build.

SHELL := bash

ifeq ($(strip $(PS5_PAYLOAD_SDK)),)
$(error PS5_PAYLOAD_SDK is required, e.g. export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk)
endif

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

PYTHON ?= python3
LLVM_BINDIR ?= $(shell dirname "$$(command -v clang 2>/dev/null || command -v llvm-strip 2>/dev/null || echo clang)" 2>/dev/null || echo .)
export LLVM_BINDIR

BIN := trophy-info.elf
BIN_AUTO := trophy-info-auto.elf
# single-release convention (2026-11-19): everything is squashed into
# v1.0.0 - the version is pinned, not derived from git describe
BUILD_VERSION ?= 1.0.1

C_SRCS := src/ti_main.c
C_SRCS += src/ti_websrv.c
C_SRCS += src/ti_api.c
C_SRCS += src/ti_trophy.c
C_SRCS += src/ti_ps4.c
C_SRCS += src/ti_diag.c
C_SRCS += src/ti_notify.c
C_SRCS += src/ti_power_guard.c
C_SRCS += src/ti_app_installer.c
C_SRCS += src/asset.c
C_SRCS += src/ti_fake_mono.c

# auto variant: resident headless fake-engine runner (no web UI), for
# the PLK autoload list - shares the engine object and the worker blob
# with the full app; ti_diag provides the crash.log signal handlers
C_SRCS_AUTO := src/ti_auto_main.c
C_SRCS_AUTO += src/ti_fake_mono.c
C_SRCS_AUTO += src/ti_diag.c

ASSETS := $(wildcard assets/*)
GEN_SRCS := $(patsubst assets/%,gen/assets/%,$(ASSETS:=.c))
APP_ASSETS := assets-app/param.json assets-app/param-en.json assets-app/icon0.png
OBJS := $(patsubst %.c,build/%.o,$(C_SRCS) $(GEN_SRCS))

# worker blob (freestanding, ported from trophy_mono): built from
# src/mono_worker.c + src/worker.ld and embedded into the ELF via
# gen/worker_blob.c - the engine loads it straight from its own image,
# no disk copy needed.
WORKER_ELF := build/worker.elf
WORKER_BIN := build/worker.bin
GEN_BLOB := gen/worker_blob.c
OBJS += $(patsubst %.c,build/%.o,$(GEN_BLOB))
OBJS_AUTO := $(patsubst %.c,build/%.o,$(C_SRCS_AUTO) $(GEN_BLOB))

CFLAGS_COMMON := -Os -Wall -Werror -Isrc
CFLAGS_COMMON += -ffunction-sections -fdata-sections -flto
CFLAGS_COMMON += -DTROPHY_INFO_VERSION=\"$(BUILD_VERSION)\"
CFLAGS_COMMON += -DTROPHY_INFO_PORT=5911

# the fake engine is ported as-is from trophy_mono (no -Werror there):
# relax warnings for this one object and add the std feature macros it
# needs (usleep etc.)
CFLAGS_FAKE := -Os -Wall -Wno-unused-parameter -Wno-unused-function -Isrc
CFLAGS_FAKE += -ffunction-sections -fdata-sections -flto
CFLAGS_FAKE += -D_POSIX_C_SOURCE=200809L -D_BSD_SOURCE
CFLAGS_FAKE += -D__BSD_VISIBLE=1 -D__XSI_VISIBLE=700
CFLAGS_FAKE += -DTROPHY_INFO_VERSION=\"$(BUILD_VERSION)\"
CFLAGS_FAKE += -ferror-limit=200

CFLAGS_WORKER := -Os -Wall -Wextra -std=c11 -ffreestanding -fPIC
CFLAGS_WORKER += -fno-builtin -fno-stack-protector
CFLAGS_WORKER += -fno-asynchronous-unwind-tables
CFLAGS_WORKER += -mno-red-zone -ferror-limit=200

LDFLAGS_COMMON := -Wl,--gc-sections -flto
LDADD := -lSceNotification -lSceSystemService -lkernel -lpthread

all: $(BIN) $(BIN_AUTO) $(WORKER_BIN)

gen/assets:
	mkdir -p $@

gen/assets/%.c: assets/% | gen/assets
	$(PYTHON) gen-asset-module.py --path $* $< > $@

gen/worker_blob.c: $(WORKER_BIN) gen-blob-module.py
	mkdir -p $(dir $@)
	$(PYTHON) gen-blob-module.py $< > $@

build/src/ti_app_installer.o: $(APP_ASSETS)

# fake engine: dedicated flags (no -Werror, feature macros)
build/src/ti_fake_mono.o: src/ti_fake_mono.c src/ti_fake.h src/procio.h \
		src/fake_offsets.h src/worker_ctl.h src/ptrace_inject.h \
		$(GEN_BLOB) Makefile
	mkdir -p $(dir $@)
	"$(CC)" $(CFLAGS_FAKE) -c $< -o $@

build/src/ti_auto_main.o: src/ti_auto_main.c src/ti_fake.h Makefile
	mkdir -p $(dir $@)
	"$(CC)" $(CFLAGS_FAKE) -c $< -o $@

build/worker.o: src/mono_worker.c src/worker_ctl.h src/fake_offsets.h Makefile
	mkdir -p $(dir $@)
	"$(CC)" $(CFLAGS_WORKER) -c $< -o $@

$(WORKER_ELF): build/worker.o src/worker.ld
	"$(LD)" -T src/worker.ld -z noexecstack -o $@ $<

$(WORKER_BIN): $(WORKER_ELF)
	"$(OBJCOPY)" -O binary $< $@
	@sz=$$(wc -c < $@); \
	echo "worker.bin: $$sz bytes"; \
	test "$$sz" -ge 384 || { echo "worker.bin truncated"; exit 1; }

build/%.o: %.c Makefile
	mkdir -p $(dir $@)
	"$(CC)" $(CFLAGS_COMMON) -c $< -o $@

$(BIN): $(OBJS) $(APP_ASSETS)
	"$(CC)" $(CFLAGS_COMMON) $(LDFLAGS_COMMON) -o $@ $(OBJS) $(LDADD)
	"$(STRIP)" --strip-all $@

# auto variant: engine + diag + embedded blob (no websrv/assets/installer)
$(BIN_AUTO): $(OBJS_AUTO) Makefile
	"$(CC)" $(CFLAGS_COMMON) $(LDFLAGS_COMMON) -o $@ $(OBJS_AUTO) $(LDADD)
	"$(STRIP)" --strip-all $@

clean:
	rm -rf build gen $(BIN) $(BIN_AUTO)

.SECONDARY: $(GEN_SRCS) $(GEN_BLOB)
.PHONY: all clean
