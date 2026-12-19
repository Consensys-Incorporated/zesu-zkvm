const std = @import("std");
const zesu_build = @import("zesu");

pub fn build(b: *std.Build) void {
    // ── Jolt target: RISC-V 64-bit freestanding (rv64im) ─────────────────────
    // Jolt proves RV64IMAC. The guest stays on rv64im: it is single-threaded, so the A
    // extension buys nothing, and compressed instructions do not reduce the cycle count (Jolt
    // expands them). No float, no CSRs beyond the M-mode trap set. Jolt's tracer rejects
    // misaligned loads/stores, so unaligned scalar access (zicclsm) must stay off.
    const target = b.resolveTargetQuery(.{
        .cpu_arch = .riscv64,
        .cpu_model = .{ .explicit = &std.Target.riscv.cpu.baseline_rv64 },
        .cpu_features_add = std.Target.riscv.featureSet(&.{.m}),
        .cpu_features_sub = std.Target.riscv.featureSet(&.{ .a, .c, .zca, .zcb, .d, .f, .zicsr, .zaamo, .zalrsc }),
        .os_tag = .freestanding,
        .abi = .none,
    });
    const optimize = b.standardOptimizeOption(.{});

    // ── zesu object ───────────────────────────────────────────────────────────
    // zesu is built here, for Jolt's own target, rather than linked from a published
    // object: the ISA extensions a zkVM supports are this project's concern, and zesu
    // only exports `addGuestObject(builder, target, optimize, features)`.
    const zesu_dep = b.dependency("zesu", .{ .@"crypto-backend" = .@"extern" });
    const zesu_obj = zesu_build.addGuestObject(zesu_dep.builder, target, optimize, .{});

    const mod = struct {
        fn make(bb: *std.Build, path: []const u8, t: std.Build.ResolvedTarget, o: std.builtin.OptimizeMode) *std.Build.Module {
            return bb.createModule(.{ .root_source_file = bb.path(path), .target = t, .optimize = o });
        }
    };

    // ── Jolt custom-instruction ABI ───────────────────────────────────────────
    const sys_mod = mod.make(b, "src/jolt_sys.zig", target, optimize);

    // ── zkvm_io: memory-mapped input and output regions ───────────────────────
    const io_mod = mod.make(b, "src/zkvm_io.zig", target, optimize);
    io_mod.addImport("jolt_sys", sys_mod);

    // ── zkvm_crypto: the zkVM-independent crypto shared with the other targets (../shared) ───
    const crypto_mod = mod.make(b, "../shared/src/zkvm_crypto.zig", target, optimize);

    // ── accel_impl: Jolt inlines + shared pure-Zig implementations ───────────
    // keccak256/sha256: Jolt's Keccak and SHA-256 inlines. Everything else is pure Zig from
    // zkvm_crypto (see src/zkvm_accel/jolt_accel.zig).
    const accel_impl_mod = mod.make(b, "src/zkvm_accel/jolt_accel.zig", target, optimize);
    accel_impl_mod.addImport("jolt_sys", sys_mod);
    accel_impl_mod.addImport("zkvm_crypto", crypto_mod);

    // ── Jolt host object ──────────────────────────────────────────────────────
    const host_mod = b.createModule(.{
        .root_source_file = b.path("src/jolt_host.zig"),
        .target = target,
        .optimize = optimize,
        .code_model = .medium,
    });
    host_mod.addImport("accel_impl", accel_impl_mod);
    host_mod.addImport("zkvm_io", io_mod);
    host_mod.addImport("jolt_sys", sys_mod);
    const host_obj = b.addObject(.{
        .name = "jolt-host",
        .root_module = host_mod,
    });

    // ── Guest executable ──────────────────────────────────────────────────────
    // zesu-jolt = zesu (main + EVM logic, built above for the Jolt target) + jolt-host.o (host + accelerators).
    // startup.S provides _start → jolt_init_heap → main → jolt_exit.
    const exe = b.addExecutable(.{
        .name = "zesu-jolt",
        .root_module = b.createModule(.{
            .root_source_file = null,
            .target = target,
            .optimize = optimize,
        }),
    });
    exe.entry = .{ .symbol_name = "_start" };
    exe.root_module.code_model = .medium;
    exe.root_module.addObject(zesu_obj);
    exe.root_module.addObject(host_obj);
    exe.root_module.addAssemblyFile(b.path("src/startup.S"));
    exe.root_module.addAssemblyFile(b.path("src/memops.S"));
    exe.setLinkerScript(b.path("jolt.ld"));

    b.installArtifact(exe);

    // ── Guest self-test (run on the VM, small enough to prove): `zig build selftest`, `make selftest`
    const selftest_mod = b.createModule(.{
        .root_source_file = b.path("src/selftest.zig"),
        .target = target,
        .optimize = optimize,
        .code_model = .medium,
    });
    selftest_mod.addImport("accel_impl", accel_impl_mod);
    selftest_mod.addImport("zkvm_io", io_mod);
    const selftest_obj = b.addObject(.{ .name = "jolt-selftest", .root_module = selftest_mod });
    const selftest_exe = b.addExecutable(.{
        .name = "zesu-jolt-selftest",
        .root_module = b.createModule(.{
            .root_source_file = null,
            .target = target,
            .optimize = optimize,
        }),
    });
    selftest_exe.entry = .{ .symbol_name = "_start" };
    selftest_exe.root_module.code_model = .medium;
    selftest_exe.root_module.addObject(selftest_obj);
    selftest_exe.root_module.addObject(host_obj);
    selftest_exe.root_module.addAssemblyFile(b.path("src/startup.S"));
    selftest_exe.root_module.addAssemblyFile(b.path("src/memops.S"));
    selftest_exe.setLinkerScript(b.path("jolt.ld"));
    const selftest_step = b.step("selftest", "Build the crypto self-test guest (zesu-jolt-selftest)");
    selftest_step.dependOn(&b.addInstallArtifact(selftest_exe, .{}).step);

    // Run step: execute via the Rust runner binary (build it with `make runner`).
    // `zig build run -Dinput=<input.bin> [-Dprove]`; extra args after `--` go to the runner.
    const run_step = b.step("run", "Run via the Jolt runner (cargo build runner first); needs -Dinput=<block.bin>");
    const input_path = b.option([]const u8, "input", "block input file for `zig build run`");
    const prove = b.option(bool, "prove", "prove and verify with Akita in `zig build run`") orelse false;
    const run_cmd = b.addSystemCommand(&.{"runner/target/release/zesu-jolt-runner"});
    if (prove) run_cmd.addArg("-p");
    run_cmd.addArg("-e");
    run_cmd.addArtifactArg(exe);
    if (input_path) |input| {
        run_cmd.addArgs(&.{ "-i", input });
    } else {
        run_step.dependOn(&b.addFail("`zig build run` needs a block: zig build run -Dinput=../vectors/mainnet_fusaka_24758573.bin").step);
    }
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    run_step.dependOn(&run_cmd.step);

    // The native unit tests of the curve code live with the code, in ../shared (`make -C ../shared test`).
}
