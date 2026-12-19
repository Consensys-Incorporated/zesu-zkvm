# Makefile for the Jolt (a16z) zkVM guest build of zesu.
#
# Prerequisites:
#   - Zig (see minimum_zig_version in build.zig.zon)
#   - Rust 1.99.1 (pinned in runner/rust-toolchain.toml; rustup installs it on first use)
#   - A Jolt source checkout next to zesu-zkvm, at ../../jolt (`make jolt-src` clones it at the
#     commit pinned below). The runner builds against it; the guest does not need it.
#   - Network access to fetch the zesu commit pinned in build.zig.zon, or a local zesu
#     checkout passed as ZESU_SOURCE=<dir>. zesu is built inside this build, for Jolt's own ISA
#     target (see build.zig).
#
# Usage:
#   make jolt-src             — clone Jolt at the pinned commit into ../../jolt
#   make runner               — build the Rust host runner
#   make jolt-metal-src       — clone Jolt's Metal backend branch into ../../jolt-metal
#   make runner-metal         — build the runner with the Metal (Apple GPU) prover backend
#   make                      — build the Zig guest ELF
#   make run INPUT=<file>     — build and execute end-to-end, printing the cycle count
#   make prove INPUT=<file>   — also prove with the Akita lattice PCS and verify (see README:
#                               a trace longer than 2^27 cycles does not fit in 64 GB)
#   make test                 — execute all test vectors (VECTORS=<files> for a subset)
#   make selftest             — run the crypto self-test guest on Jolt's VM
#   make prove-selftest       — prove and verify the self-test guest (fits on a laptop);
#                               SELFTEST_REPEAT=<n> lengthens it by 4.2M cycles a pass
#   make prove... METAL=1     — prove on the GPU instead (prove, prove-selftest)
#   make unit                 — native unit tests of the curve code
#   make bless                — regenerate expected.hex files
#   make clean                — remove build artifacts
#   make clean-runner         — also remove the compiled runner
#
#   ZESU_SOURCE=../../zesu make ...   use a local zesu checkout instead of the pinned commit

CARGO     ?= cargo
ZIG       ?= zig
# METAL=1 uses the runner built against Jolt's Metal backend branch (runner/metal) and proves
# on the GPU; execution is the same either way.
ifdef METAL
RUNNER        = runner/metal/target/release/zesu-jolt-runner-metal
RUNNER_TARGET = runner-metal
PROVE_FLAGS  ?= -m
else
RUNNER        = runner/target/release/zesu-jolt-runner
RUNNER_TARGET = runner
PROVE_FLAGS  ?=
endif
ELF       = zig-out/bin/zesu-jolt
SELFTEST  = zig-out/bin/zesu-jolt-selftest
# ZESU_SOURCE=../../zesu builds against a local zesu checkout instead of the pinned commit.
ZIG_FLAGS = $(if $(ZESU_SOURCE),--fork=$(ZESU_SOURCE),)

# Jolt has no release with the lattice (Akita) prover; this is the a16z/jolt main commit the
# target was written against. runner/Cargo.toml uses the checkout by path, and
# runner/Cargo.lock is that commit's lockfile.
JOLT_DIR  ?= ../../jolt
JOLT_REPO ?= https://github.com/a16z/jolt.git
JOLT_REV  ?= 307794e88d9ce17ed246645f2e32e5d6062abb59
# The Metal prover backend is not on main: this is the head of the open pull request
# a16z/jolt#2584 (branch feat/metal-backend), used from a second checkout by runner/metal.
JOLT_METAL_DIR ?= ../../jolt-metal
JOLT_METAL_REV ?= 1d695ad4109d74f3fa2bf7cfcde475dfa534d3df

# Vectors that `make test` and `make bless` run. Override to run a subset, e.g.
#   make test VECTORS=../vectors/sepolia_amsterdam_11856500.bin
VECTORS ?= ../vectors/*.bin

# Bytes of SszStatelessValidationResult to compare: the zkevm@v0.8.0 flat layout
# is root(32) + valid(1) + chain_id(8) + schema_id(2).
SSZ_OUTPUT_LEN ?= 43

.PHONY: all jolt-src jolt-metal-src runner runner-metal run prove test selftest prove-selftest unit bless clean clean-runner

all:
	$(ZIG) build -Doptimize=ReleaseFast $(ZIG_FLAGS)

# $(call jolt_checkout,dir,rev): a shallow checkout of one a16z/jolt commit.
define jolt_checkout
	@test -d $(1)/.git || { git init -q $(1) && git -C $(1) remote add origin $(JOLT_REPO); }
	git -C $(1) fetch --depth 1 origin $(2)
	git -C $(1) checkout --detach $(2)
endef

jolt-src:
	$(call jolt_checkout,$(JOLT_DIR),$(JOLT_REV))

jolt-metal-src:
	$(call jolt_checkout,$(JOLT_METAL_DIR),$(JOLT_METAL_REV))

# Always invoke cargo: it is incremental, and a "binary exists" check would miss source edits.
runner:
	@command -v $(CARGO) >/dev/null 2>&1 || \
	    { echo "ERROR: cargo not found. Install Rust: https://rustup.rs"; exit 1; }
	@test -f $(JOLT_DIR)/Cargo.toml || \
	    { echo "ERROR: no Jolt checkout at $(JOLT_DIR). Run: make jolt-src"; exit 1; }
	cd runner && $(CARGO) build --release

runner-metal:
	@test -f $(JOLT_METAL_DIR)/Cargo.toml || \
	    { echo "ERROR: no Jolt Metal checkout at $(JOLT_METAL_DIR). Run: make jolt-metal-src"; exit 1; }
	cd runner/metal && $(CARGO) build --release

run: all $(RUNNER_TARGET)
	@test -n "$(INPUT)" || { echo "ERROR: INPUT is required: make run INPUT=path/to/block.bin" >&2; exit 1; }
	$(RUNNER) -e $(ELF) -i $(INPUT)

prove: all $(RUNNER_TARGET)
	@test -n "$(INPUT)" || { echo "ERROR: INPUT is required: make prove INPUT=path/to/block.bin" >&2; exit 1; }
	$(RUNNER) -p $(PROVE_FLAGS) -e $(ELF) -i $(INPUT)

# Native unit tests of the curve code (software field backend; no VM needed). The code and its
# tests live in ../shared, which every zkVM target uses.
unit:
	cd ../shared && $(ZIG) build test -Doptimize=ReleaseFast

# The self-test guest's input is one byte, how many times to repeat its tests (about 4.2M cycles
# each), so the same guest gives a trace of any size up to 2^30:
#   make prove-selftest SELFTEST_REPEAT=15      a 2^26 trace
# The input file is an 8-byte length header (1), that byte, and padding.
SELFTEST_REPEAT ?= 1
selftest: $(RUNNER_TARGET)
	$(ZIG) build selftest -Doptimize=ReleaseFast $(ZIG_FLAGS)
	@test $(SELFTEST_REPEAT) -ge 1 -a $(SELFTEST_REPEAT) -le 255 || { echo "ERROR: SELFTEST_REPEAT must be 1..255" >&2; exit 1; }
	@out=$$(mktemp); \
	printf '\001\0\0\0\0\0\0\0'"\\$$(printf '%03o' $(SELFTEST_REPEAT))"'\0\0\0\0\0\0\0' > $$out.in; \
	$(RUNNER) $(SELFTEST_FLAGS) -e $(SELFTEST) -i $$out.in -o $$out; \
	got=$$(xxd -p $$out | tr -d '\n'); rm -f $$out $$out.in; \
	if [ "$$got" = "01" ]; then echo "selftest: OK"; else echo "selftest: FAIL (output: $$got)"; exit 1; fi

# METAL=1 proves on the GPU (see the README: needs `make jolt-metal-src`).
prove-selftest:
	$(MAKE) selftest SELFTEST_FLAGS="-p $(PROVE_FLAGS)"

test: all $(RUNNER_TARGET)
	@fail=0; \
	for bin in $(VECTORS); do \
	    name=$$(basename $$bin .bin); \
	    expected=../vectors/$$name.expected.hex; \
	    out=$$(mktemp); \
	    echo "==> $$name"; \
	    if ! $(RUNNER) -e $(ELF) -i $$bin -o $$out; then \
	        echo "  FAIL: runner non-zero exit"; \
	        fail=1; \
	    elif [ -f $$expected ]; then \
	        got=$$(xxd -p -l $(SSZ_OUTPUT_LEN) $$out | tr -d '\n'); \
	        want=$$(tr -d '[:space:]' < $$expected | sed 's/^0x//' | tr 'A-F' 'a-f'); \
	        if [ "$$got" = "$$want" ]; then \
	            echo "  OK"; \
	        else \
	            echo "  FAIL"; \
	            echo "    expected: $$want"; \
	            echo "    got:      $$got"; \
	            fail=1; \
	        fi; \
	    else \
	        echo "  (no expected.hex — informational)"; \
	    fi; \
	    rm -f $$out; \
	done; \
	exit $$fail

bless: all $(RUNNER_TARGET)
	@for bin in $(VECTORS); do \
	    name=$$(basename $$bin .bin); \
	    expected=../vectors/$$name.expected.hex; \
	    out=$$(mktemp); \
	    $(RUNNER) -e $(ELF) -i $$bin -o $$out; \
	    xxd -p -l $(SSZ_OUTPUT_LEN) $$out | tr -d '\n' > $$expected; \
	    echo "wrote $$expected"; \
	    rm -f $$out; \
	done

clean:
	rm -rf zig-out .zig-cache

clean-runner: clean
	cd runner && $(CARGO) clean
	cd runner/metal && $(CARGO) clean
