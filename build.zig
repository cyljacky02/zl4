const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});

    // 0.16 names the optimize enum std.builtin.OptimizeMode with fields
    // Debug/ReleaseSafe/ReleaseFast/ReleaseSmall; 0.17-dev renamed it to
    // std.builtin.Optimize (defined in std/lang.zig) with fields
    // debug/safe/fast/small; the old names survive there only as deprecated
    // decls, slated for removal after 0.18.
    // Resolve the two tags this file uses by field name, new names first, so
    // one build.zig compiles on both toolchains, which bench.yml's matrix runs
    // side by side. The enum type is taken from standardOptimizeOption's
    // return type rather than named, because where 0.17 puts the enum
    // (std.builtin vs std.lang) is the part still moving; the field names are
    // the only thing this file has to know.
    const Optimize = @typeInfo(@TypeOf(std.Build.standardOptimizeOption)).@"fn".return_type.?;
    const release_fast = if (@hasField(Optimize, "fast")) Optimize.fast else Optimize.ReleaseFast;
    const debug = if (@hasField(Optimize, "debug")) Optimize.debug else Optimize.Debug;

    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = release_fast });
    const experimental_zc_slots = b.option(
        u8,
        "experimental-zc-slots",
        "Zero-copy notification slots per direction (experimental: 4 or 8)",
    ) orelse 4;

    const evidence_events = b.option(
        u24,
        "evidence-events",
        "Bounded events per worker for off-rental instrumentation (0 disables; requires --evidence-dir)",
    ) orelse 0;

    // Evidence-only, for the Issue 77 NIC payoff sitting (contract §3 part 4):
    // compiled in, `/metrics` gains `zl4_zc_slot_used_mask`; off, the build is
    // the normal one. Independent of `evidence-events`, so the sitting's
    // artifacts carry the mask without the event recorder's cost.
    const zc_slot_used_mask = b.option(
        bool,
        "zc-slot-used-mask",
        "Evidence-only: export the zero-copy slot-use mask on /metrics (Issue 77 NIC payoff)",
    ) orelse false;

    const exe_options = b.addOptions();
    exe_options.addOption(u8, "experimental_zc_slots", experimental_zc_slots);
    exe_options.addOption(u24, "evidence_events", evidence_events);
    exe_options.addOption(bool, "zc_slot_used_mask", zc_slot_used_mask);
    const exe_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = optimize != debug,
        .single_threaded = false,
    });
    exe_module.addOptions("build_options", exe_options);
    const exe = b.addExecutable(.{
        .name = "zl4",
        .root_module = exe_module,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    // `zig build run -- <args>`: 0.16 exposes the trailing args as `b.args`;
    // 0.17-dev removed that field and forwards them through a Run-step
    // placeholder appended by addPassthruArgs (Step/Run.zig, Arg.passthru).
    if (@hasField(std.Build, "args")) {
        if (b.args) |args| run_cmd.addArgs(args);
    } else {
        run_cmd.addPassthruArgs();
    }
    b.step("run", "Run zl4").dependOn(&run_cmd.step);

    const test_compile_step = b.step("test-compile", "Compile unit tests for four- and eight-slot layouts");
    const test_step = b.step("test", "Run proxy, portable evidence, and benchmark tests");
    const benchmark_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/bench.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    const benchmark_test_step = b.step("test-bench", "Run benchmark unit tests (Linux required)");
    benchmark_test_step.dependOn(&b.addRunArtifact(benchmark_tests).step);
    test_step.dependOn(benchmark_test_step);
    test_compile_step.dependOn(&benchmark_tests.step);
    // Issue 77 A7 store durability fixtures: Linux-only, skipped elsewhere.
    const validation_store_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/validation_store.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    benchmark_test_step.dependOn(&b.addRunArtifact(validation_store_tests).step);
    test_compile_step.dependOn(&validation_store_tests.step);
    const evidence_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/evidence.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    const evidence_test_step = b.step("test-evidence", "Run portable recorder, request evidence, and analyzer tests");
    test_step.dependOn(evidence_test_step);
    evidence_test_step.dependOn(&b.addRunArtifact(evidence_tests).step);
    const request_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/request_evidence.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    evidence_test_step.dependOn(&b.addRunArtifact(request_tests).step);
    const payload_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/request_payload.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    evidence_test_step.dependOn(&b.addRunArtifact(payload_tests).step);
    // Issue 77 A7 foundation: identity, schemas, reason registry, classifier (portable).
    const validation_manifest_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/validation_manifest.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    evidence_test_step.dependOn(&b.addRunArtifact(validation_manifest_tests).step);
    const analyzer_module = b.createModule(.{
        .root_source_file = b.path("bench/evidence.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    analyzer_module.addImport("evidence", evidence_tests.root_module);
    const analyzer_tests = b.addTest(.{ .root_module = analyzer_module });
    evidence_test_step.dependOn(&b.addRunArtifact(analyzer_tests).step);

    inline for ([_]u8{ experimental_zc_slots, if (experimental_zc_slots == 4) 8 else 4 }) |zc_slots| {
        inline for ([_]u24{ 0, if (evidence_events == 0) 256 else evidence_events }) |capacity| {
            const test_options = b.addOptions();
            test_options.addOption(u8, "experimental_zc_slots", zc_slots);
            test_options.addOption(u24, "evidence_events", capacity);
            test_options.addOption(bool, "zc_slot_used_mask", false);
            const test_module = b.createModule(.{
                .root_source_file = b.path("src/main.zig"),
                .target = target,
                .optimize = optimize,
                .strip = optimize != debug,
                .single_threaded = false,
            });
            test_module.addOptions("build_options", test_options);
            const tests = b.addTest(.{
                .name = b.fmt("test-zc-slots-{d}-evidence-{d}", .{ zc_slots, capacity }),
                .root_module = test_module,
            });
            test_compile_step.dependOn(&tests.step);
            test_step.dependOn(&b.addRunArtifact(tests).step);
        }
        // The NIC payoff sitting's own configuration: event recorder off,
        // slot-use mask on, in both layouts.
        const mask_options = b.addOptions();
        mask_options.addOption(u8, "experimental_zc_slots", zc_slots);
        mask_options.addOption(u24, "evidence_events", 0);
        mask_options.addOption(bool, "zc_slot_used_mask", true);
        const mask_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .strip = optimize != debug,
            .single_threaded = false,
        });
        mask_module.addOptions("build_options", mask_options);
        const mask_tests = b.addTest(.{
            .name = b.fmt("test-zc-slots-{d}-slot-mask", .{zc_slots}),
            .root_module = mask_module,
        });
        test_compile_step.dependOn(&mask_tests.step);
        test_step.dependOn(&b.addRunArtifact(mask_tests).step);
    }
}
