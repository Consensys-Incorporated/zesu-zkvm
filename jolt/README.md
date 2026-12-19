# zesu-zkvm / jolt

Jolt (a16z) zkVM guest for zesu — compiles the Ethereum stateless block executor to a
`riscv64-freestanding-none` ELF that runs inside [Jolt](https://github.com/a16z/jolt), and a host
runner that executes it and proves it with Jolt's lattice-based polynomial commitment scheme,
**Akita**.

Jolt has no release with the lattice prover. This target is written against a16z/jolt `main` at
commit `307794e8` (2026-12-18), where Akita is the `akita` cargo feature of `jolt-prover`. The
Metal (Apple GPU) prover is not on `main`; see [Proving on the GPU](#proving-on-the-gpu-metal).

Jolt proves **RV64IMAC**. The guest is built as rv64im (it is single-threaded, and Jolt expands
compressed instructions, so neither A nor C would save cycles). Jolt's tracer rejects misaligned
loads and stores, so the guest is built without unaligned access (no Zicclsm), like `pico/`.

## Status

| | |
|---|---|
| RISC-V execution of zesu on Jolt's VM | yes — both vectors run to completion and match in full |
| Proving with Akita (lattice), on CPU | works; proofs verify. Up to 2^28 cycles (268M) in 64 GB |
| Proving with Akita on the GPU (Metal) | works against an unmerged Jolt branch; 1.4x to 1.6x the CPU here, up to 2^26 cycles |
| Proving a full block | **no** — the two vectors are 3.4x and 14x longer than fits in 64 GB |
| keccak256, sha256 | Jolt inlines |
| ecrecover, secp256k1 / secp256r1 verify | pure Zig (`std.crypto`), no accelerator yet |
| bn254 G1 add/mul, pairing | pure Zig in [`../shared`](../shared/README.md), Montgomery software field |
| bls12-381 G1/G2, pairing, map-to-curve, KZG point evaluation | the same |
| ripemd160, modexp, blake2f | pure Zig, in `../shared` |

`make test` executes each vector on Jolt's VM and compares the guest's output with the expected
output (the SSZ root of the block's new-payload request, plus `valid`, chain id and schema id):

| Vector | Cycles on Jolt | Padded trace | Cycles on Pico, for comparison |
|---|---|---|---|
| `sepolia_amsterdam_11856500` (104 txs) | 908,937,699 | 2^30 | 447M |
| `mainnet_fusaka_24758573` (225 txs, one KZG point evaluation) | 3,692,782,596 | 2^32 | 349M |

Execution runs at about 70M cycles/s. The cycle counts are higher than Pico's because only the
two hashes are accelerated here; on Pico the curve arithmetic runs on precompiles too.

### What proves today

Jolt proves a whole execution in one piece: it has no continuations, and it keeps the full trace
in memory. So the limit is memory, and it is set by the padded trace length (the cycle count
rounded up to a power of two).

Measured on an Apple M2 Max (12 cores, 64 GB), CPU prover, Jolt `main`. "Peak memory" is the
process's peak footprint (`/usr/bin/time -l`). The self-test rows are `make prove-selftest
SELFTEST_REPEAT=<n>`:

| Guest | Cycles | Padded trace | Prove | Rate | Peak memory | Proof | Verify |
|---|---|---|---|---|---|---|---|
| zesu, empty input (rejected as invalid SSZ) | 916 | 2^12 | 0.33 s | — | — | 85.9 KiB | 15 ms |
| self-test | 4,191,668 | 2^22 | 3.2 s | 1.3M cycles/s | 1.6 GiB | 102.1 KiB | 14 ms |
| self-test x3 | 12,574,718 | 2^24 | 7.8 s | 1.6M cycles/s | 3.3 GiB | 100.9 KiB | 15 ms |
| self-test x7 | 29,340,710 | 2^25 | 17.0 s | 1.7M cycles/s | 7.2 GiB | 106.6 KiB | 17 ms |
| self-test x15 | 62,872,694 | 2^26 | 35.2 s | 1.8M cycles/s | 14.7 GiB | 101.2 KiB | 18 ms |
| self-test x31 | 129,936,662 | 2^27 | 71.3 s | 1.8M cycles/s | 29.5 GiB | 103.2 KiB | 16 ms |
| self-test x63 | 264,064,598 | 2^28 | 168.2 s | 1.6M cycles/s | 58.6 GiB | 103.9 KiB | 21 ms |

Times are the prove call only: tracing (about 2 s per 100M cycles) and Akita setup (about 1 s)
come before it. The 2^22 peak was measured with the Metal branch's CPU prover.

So **2^28 cycles (268M) is the most this machine proves**, with almost no memory to spare, and
the runner refuses a trace it estimates will not fit in the machine's memory unless given `-f`. The self-test touches little memory; a guest
with a larger memory footprint needs somewhat more for the same trace length.

The first row is the complete zesu guest ELF going through preprocessing, proving and
verification, on an input it rejects. The block vectors do not prove: the smaller one, at 909M
cycles, pads to 2^30, four times the limit. Closing that gap takes both of:

- fewer cycles: most of the time is curve arithmetic with no accelerator (see
  [Outstanding work](#outstanding-work)). Pico, with every curve operation on a precompile,
  runs the same block in 447M cycles, so acceleration alone still leaves it above 268M;
- continuations or a streaming prover in Jolt, or a machine with more memory.

## Prerequisites

- **Zig** 0.17.1 (see `build.zig.zon`).
- **Rust** 1.99.1, pinned in `runner/rust-toolchain.toml` (rustup installs it on first use).
- **A Jolt source checkout** next to `zesu-zkvm`, at `../../jolt`: `make jolt-src` clones it at
  the pinned commit. Only the runner needs it; the guest builds without it. The runner uses it by
  path because Jolt's Akita dependencies need `[patch]` sections pointing back into the same
  checkout, which a git dependency cannot express.
- **zesu**: the commit pinned in `build.zig.zon` is fetched and built for Jolt's target inside
  this build. `ZESU_SOURCE=../../zesu make` builds a local checkout instead.

```
<parent>/
  zesu-zkvm/    <- this repo
  jolt/         <- a16z/jolt at the pinned main commit        (make jolt-src)
  jolt-metal/   <- a16z/jolt at the Metal backend branch      (make jolt-metal-src; optional)
```

### Host platforms

The guest ELF is the same on every host. The runner is one source file with two manifests:

| Host | Runner | State |
|---|---|---|
| macOS, Apple Silicon | `runner/` (CPU), `runner/metal/` (GPU) | built, run and measured (this README's numbers) |
| Linux x86-64 | `runner/` (CPU) | type-checks (`cargo check --target x86_64-unknown-linux-gnu`); **not yet built or run on Linux** |
| Linux aarch64 | `runner/` (CPU) | type-checks (`cargo check --target aarch64-unknown-linux-gnu`); **not yet built or run on Linux** |

`runner/` has nothing platform-specific in it: the Metal code is behind a cargo feature that
only `runner/metal/` turns on, so Linux builds never see it. The Makefile is the same on Linux
(`make jolt-src && make runner && make test`); leave `METAL=1` and the `*-metal` targets alone
there.

On x86-64, part of Jolt's and Akita's SIMD is selected at compile time
(`cfg(target_feature = "avx2")`), and Jolt ships no cargo configuration that turns it on.
`runner/.cargo/config.toml` builds x86-64 with `-C target-cpu=x86-64-v3` (AVX2, BMI2, FMA), so
the binary needs a CPU with AVX2 (Haswell or later). On a machine with AVX-512, build with
`RUSTFLAGS="-C target-cpu=native" make runner` to compile those kernels in as well. aarch64
needs nothing: NEON is in its baseline.

Memory, not the CPU, sets how long a trace a machine can prove (see
[What proves today](#what-proves-today)): at about 235 bytes per padded row, 2^29 rows needs
roughly 117 GiB and 2^30 roughly 235 GiB. Before proving, the runner compares that estimate with
the machine's physical memory and refuses a trace that will not fit (`-f` overrides it).

## Building, running, testing

```sh
make jolt-src          # once: clone Jolt
make runner            # build the host runner (a few minutes: Jolt with fat LTO)
make                   # build the guest ELF, zig-out/bin/zesu-jolt

make test                                              # execute all vectors, compare outputs
make run INPUT=../vectors/sepolia_amsterdam_11856500.bin   # execute one, print the cycle count
make selftest                                          # crypto self-test on Jolt's VM
make prove-selftest                                    # prove + verify the self-test (seconds)
make prove-selftest SELFTEST_REPEAT=15                 # the same, as a 2^26 trace
make prove INPUT=<file>                                # prove + verify zesu on an input
make unit                                              # native unit tests of the curve code
```

The runner directly:

```
zesu-jolt-runner -e <elf> -i <input> [-p] [-m] [-f] [-o <output>]

  -p  prove with Akita and verify the proof (default: execute only)
  -m  with -p: prove on the GPU (Metal build of the runner only)
  -f  with -p: prove even when the trace is estimated not to fit in this machine's memory
  -o  write the guest's output bytes to a file
```

`RUST_LOG=info` shows Jolt's own stage logging. The guest's `zkvm_log` output goes to stdout.

### Testing the crypto

- `make unit` — the native unit tests of the shared curve code (`../shared`).
- `make selftest` — runs on Jolt's VM: the inline-backed keccak256 and sha256 against
  `std.crypto` over lengths that cross every block and alignment boundary, one known-answer
  ecrecover and one BN254 addition. One pass is 4.2M cycles; `SELFTEST_REPEAT=<n>` (1 to 255)
  repeats it, which makes it the workload for measuring the prover at a chosen trace size.

There is no in-VM run of the full BN254 / BLS12-381 vector suites here yet (`pico/` has one);
those code paths are covered natively by `make unit` and, for what the two block vectors
exercise, by `make test`.

## Proving on the GPU (Metal)

Jolt's Metal prover backend is not on `main`. It is the open pull request
[a16z/jolt#2584](https://github.com/a16z/jolt/pull/2584) (branch `feat/metal-backend`), which at
the time of writing is unreviewed, conflicts with `main`, and pins an unmerged Akita branch.
`runner/metal/` builds the same runner source against a second checkout of that branch, so the
main runner stays on the pinned `main` commit:

```sh
make jolt-metal-src                               # once: clone the branch into ../../jolt-metal
make runner-metal                                 # build runner/metal (about 8 minutes)
make prove-selftest METAL=1                       # prove the self-test on the GPU
make prove-selftest METAL=1 SELFTEST_REPEAT=15    # the same, as a 2^26 trace
make prove METAL=1 INPUT=<file>
```

The first Metal proof of a new binary compiles the shaders (about 6 s here); they are cached
after that. Metal and CPU proofs of the same run are the same size and both verify.

Measured on the same M2 Max, against the CPU prover of Jolt `main`:

| Padded trace | Metal prove | CPU prove | Speed-up | Metal peak memory | CPU peak memory |
|---|---|---|---|---|---|
| 2^22 | 1.9 s | 3.2 s | 1.7x | 3.0 GiB (resident) | 1.6 GiB |
| 2^24 | 4.7 s | 7.8 s | 1.7x | 9.0 GiB | 3.3 GiB |
| 2^25 | 10.3 s | 17.0 s | 1.6x | 18.1 GiB | 7.2 GiB |
| 2^26 | 24.7 s | 35.2 s | 1.4x | 36.9 GiB | 14.7 GiB |

That is 2.5M to 2.9M cycles/s, well short of the pull request's 26M to 50M rows/s. Reasons that
are known:

- those figures are from an M5 Max with 128 GiB, and for a process's *second* proof of the same
  size, with device state kept; this runner proves once per process;
- the pull request's own host prepares the Akita setup for reuse (`with_resident_ntt_caches`).
  With that call, proofs of this guest at 2^24 and above **fail** in the opening ("relation
  session final claim disagrees with its folded oracle"), so the runner leaves it out. Whether
  that is a bug in the branch or in how it is called here is not established; the pull request
  says its library entry points were never tested with the Metal commitment enabled;
- nothing here was tuned (allocator, thermals, thread counts).

The Metal prover uses about 2.5 times the CPU prover's memory, so on 64 GB it stops at 2^26
(the pull request reports 77 GiB at 2^27), where the CPU prover reaches 2^28. On this machine
Metal is faster for traces up to 67M cycles, and the CPU is the only option beyond that.

## Architecture

```
zesu-jolt  (ELF)
├── zesu         — EVM + stateless execution, built by this project's build.zig from the
│                  zesu source for Jolt's target (rv64im, strict alignment)
└── jolt-host.o  — jolt_host.zig  accelerators, heap vars, read_input/write_output, log, exit
                   startup.S      _start, calls jolt_init_heap → main → jolt_exit
```

```
_start (startup.S)
  gp, sp = __stack_top         Jolt starts with every register zero
  call jolt_init_heap          ZKVM_HEAP_POS/TOP = the heap region of jolt.ld
  call main                    zesu; returns 0/1 in a0
  call jolt_exit(a0)           0: jolt.success    otherwise: ebreak (the proof's panic bit)
```

| File | |
|---|---|
| `jolt.ld` | linker script and the one definition of the memory configuration |
| `src/jolt_sys.zig` | Jolt's custom instructions: print, halt, the Keccak and SHA-256 inlines |
| `src/zkvm_io.zig` | memory-mapped input and output, the panic handler |
| `src/zkvm_accel/jolt_accel.zig` | the 19 accelerator entry points |
| `src/jolt_host.zig` | the symbols zesu's guest object imports |
| `src/selftest.zig` | the self-test guest |
| `runner/` | host runner; `runner/metal/` is the same source built against the Metal branch |

### No syscalls: custom instructions and memory-mapped I/O

Jolt has no `ecall` interface. A guest talks to the VM with instructions on two custom opcodes:

| | |
|---|---|
| `.insn i 0x5B, 3, x0, x0, 0` | `jolt.success`: end the run |
| `ebreak` | end the run as a failure; sets the public panic bit |
| `.insn i 0x5B, 2, x0, x0, 0` | host call; `a0 = 0x505249` prints `a2` bytes at `a1` |
| `.insn r 0x0B, funct3, funct7, …` | an *inline* (Jolt's precompiles): pointers in `rs1`/`rs2` |

A run that stops any other way is not provable. Inline operands must be 8-byte aligned: the
inlines expand to doubleword loads and stores. `jolt_accel.zig` copies an unaligned hash block
to an aligned buffer first.

Input and output are memory. The host puts the input in a read-only region below `0x80000000`
before the run, and what the guest stores in the output region is the proof's public output.
Both carry an 8-byte little-endian length first:

- **input**: the `.bin` vector as it is on disk (payload length, payload, padding). The region
  reads as zeros past what the host supplied, so the guest needs the length.
- **output**: the number of output bytes, then the bytes. Jolt drops trailing zero bytes from
  the public output, so without it a result ending in zero would lose its length.

### Memory layout

The host derives the memory map from a `MemoryConfig` (sizes only), and the guest has to
reproduce it. `jolt.ld` is the single definition: the runner reads the `__jolt_*` symbols from
the ELF, builds the `MemoryConfig` from them, and refuses to run if the layout Jolt derives
differs from the addresses the guest was linked with.

```
 address       what is there                                  size
 ──────────────────────────────────────────────────────────────────────────
 0x7F000000    input (read-only)                              8 MiB     __jolt_max_input_size
 0x7F800000    output                                         4 KiB     __jolt_max_output_size
 0x7F801000    unused, up to 0x80000000
 0x80000000    .text, .rodata, .data, .bss                    ~2.3 MB   the guest program
               canary (write-protected)                       128 bytes
               stack, grows down from __stack_top             16 MiB    __jolt_stack_size
               heap                                           960 MiB   __jolt_heap_size
```

To allow larger inputs, raise `__jolt_max_input_size` and recompute `__jolt_input_start` as the
comment in `jolt.ld` shows (the I/O region is padded down to a power of two); the runner's check
catches a mistake. The heap size is chosen to fill the 1 GiB RAM domain the rest implies.

### Things Jolt is strict about

- **Every instruction in `.text` must decode**, before any of it runs. Zig's default
  freestanding panic is `unimp`; the objects built here install a panic handler that prints and
  executes `ebreak` instead (`zkvm_io.panic`).
- **No misaligned loads or stores.** The guest is compiled for strict alignment, and `memops.S`
  provides word-wise `memcpy`/`memset` that only take the wide path on aligned pointers.
- **Section headers are required** (Jolt loads sections, not segments), `.bss` must be the last
  section and end on a doubleword, and there must be no `tohost` symbol.

## Outstanding work

1. **Full blocks do not prove.** The limit is 2^28 cycles on 64 GB and the vectors run 909M
   and 3.7 billion. Items 2 and 3 reduce the cycle count; the rest needs continuations or a
   streaming prover in Jolt.
2. **ECDSA on Jolt's inlines.** Jolt has secp256k1 and P-256 field-operation inlines (and a
   256-bit multiply). ecrecover runs once per transaction, so this is the largest cycle
   reduction available. The shared ECDSA code is already generic over a field backend.
3. **BN254 and BLS12-381.** Jolt has no inlines for either field; they run on a Montgomery
   software field. Jolt's 256-bit multiply inline could back BN254. The KZG point evaluation in
   the mainnet vector is a large part of its 3.7 billion cycles.
4. **In-VM run of the curve vector suites**, as `pico/`'s `make selftest` has.
5. **Not integrated with [eth-act/ere](https://github.com/eth-act/ere).** The input and output
   framing here is this target's own; no release artifact is published for it.
6. **Metal.** Find out why `with_resident_ntt_caches` breaks proofs at 2^24 and above, and
   whether a warm second proof reaches the pull request's rates on this hardware. Re-pin when
   a16z/jolt#2584 merges; `runner/metal/` then folds into the main runner.
7. **Jolt is a moving target.** It is pinned to one `main` commit, alpha, and unaudited; the
   Akita prover has no zero-knowledge mode yet.
