# Build the single-file `mcp` binary.
#
# No Python interpreter is involved: container parsing, MCS decryption and pyc
# writing are C, and decompilation is a bundled pycdc (Rust) embedded as a
# zlib image. The result is one static executable.
#
#   make NDK=/opt/ndk/android-ndk-r29     Android/Termux build (ships)
#   make                                  glibc build, for local tests
#   make check                            ABI + smoke test
#   make clean

# Single source of truth for the version: passed to the compiler and used for
# the release tag.
VERSION ?= 1.1.0

.DEFAULT_GOAL := all

CC      ?= cc
STRIP   ?= strip

# ---------------------------------------------------------------- toolchain
ifneq ($(NDK),)
  # Android/bionic. A glibc static binary builds and runs on a desktop and then
  # dies with SIGSYS on Termux, because Android's seccomp filter rejects the
  # syscalls glibc's startup path issues.
  API      ?= 24
  # The NDK ships one prebuilt toolchain per host, and both may be present.
  # Choose by the machine actually running the build, not by directory order.
  NDK_HOST  := $(shell uname -m | sed -e 's/^x86_64$$/x86_64/' -e 's/^aarch64$$/arm64/')
  TC        = $(NDK)/toolchains/llvm/prebuilt/linux-$(NDK_HOST)
  CC        = $(TC)/bin/aarch64-linux-android$(API)-clang
  STRIP     = $(TC)/bin/llvm-strip
  SYSROOT   = --sysroot=$(TC)/sysroot
else
  SYSROOT   =
endif

# ------------------------------------------------------------------- layout
# Per-toolchain build tree: objects built against glibc cannot be relinked
# into a bionic binary, and make only compares timestamps.
BUILD    := .build/$(if $(NDK),ndk-$(notdir $(NDK)),native)
BIN      := mcp
PYCDC    := vendor/pycdc
PYCDC_C  := $(BUILD)/pycdc_res.c
PYCDC_O  := $(BUILD)/pycdc_res.o

# Sources live under src/, grouped by job; include/ holds the shared header.
CSRC := $(shell find src -name '*.c' | sort)
OBJS := $(patsubst src/%.c,$(BUILD)/%.o,$(CSRC)) $(PYCDC_O)

# ------------------------------------------------------------------- flags
CFLAGS  ?= -O2
CFLAGS  += -Wall -Wextra -std=c11 -D_GNU_SOURCE
CPPFLAGS += -Iinclude -DMCP_VERSION=\"$(VERSION)\"
LDFLAGS += -static
LDLIBS  += -lz -lm

# The same output name hides which libc it holds, and make only compares
# timestamps. TAG is rewritten (only) when the toolchain identity changes.
TAG      := .build/.toolchain
TAG_ID   := $(if $(NDK),ndk-$(API),native)
$(TAG): FORCE
	@mkdir -p .build
	@printf '%s' '$(TAG_ID)' | cmp -s - $@ || printf '%s' '$(TAG_ID)' > $@

# ------------------------------------------------------------------ targets
.PHONY: all clean check abi-check FORCE
all: $(BIN)

$(BIN): $(OBJS) $(TAG) | $(BUILD)
	$(CC) $(CFLAGS) $(LDFLAGS) $(SYSROOT) -o $@.tmp $(OBJS) $(LDLIBS)
	$(STRIP) $@.tmp
	mv $@.tmp $@
	@echo "[+] built $@ ($$(stat -c %s $@) bytes)"

$(BUILD)/%.o: src/%.c | $(BUILD)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

# The embedded decompiler; rebuilt only when vendor/pycdc changes.
$(PYCDC_C): $(PYCDC) tools/mkres.py | $(BUILD)
	python3 tools/mkres.py $(PYCDC) $@ mcp_pycdc

$(PYCDC_O): $(PYCDC_C) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $(PYCDC_C)

$(BUILD):
	@mkdir -p $@

# Two kinds of check, and they are not interchangeable.
#
# The ABI check is static: a glibc-linked binary builds and runs fine on a
# desktop, then dies with SIGSYS on Termux, so the markers settle it without
# running anything.
check: abi-check
	@if ./$(BIN) --help >/dev/null 2>&1; then \
	    echo "[+] --help ok"; \
	    ./$(BIN) pack a b >/dev/null 2>&1 \
	        && { echo "[!] pack still present"; exit 1; } \
	        || echo "[+] pack removed"; \
	else \
	    echo "[i] cross-compiled binary cannot run here (exec format), skipped"; \
	fi

abi-check: $(BIN)
	@if strings -a $(BIN) | grep -q "__libc_early_init"; then \
	    echo "[!] $(BIN) is linked against glibc -- it will die with SIGSYS on Android"; \
	    echo "    rebuild with: make NDK=/path/to/android-ndk-r29"; exit 1; \
	fi
	@strings -a $(BIN) | grep -q "bionic" \
	    && echo "[+] bionic (Android) ABI" \
	    || { echo "[!] no bionic marker found -- check the toolchain"; exit 1; }
	@if readelf -d $(BIN) | grep -q NEEDED; then \
	    echo "[!] $(BIN) has dynamic dependencies"; exit 1; \
	fi
	@echo "[+] statically linked"

clean:
	rm -rf .build
