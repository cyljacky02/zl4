const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .fast });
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

    // Test adapter only (#180): a worker keeps its policy borrow while a
    // `<policy_socket>.hold` file exists. Never part of a release build.
    const policy_hold_test = b.option(
        bool,
        "policy-hold-test",
        "Test adapter only: hold a policy borrow while <policy_socket>.hold exists (#180)",
    ) orelse false;

    const exe_options = b.addOptions();
    exe_options.addOption(bool, "policy_hold_test", policy_hold_test);
    exe_options.addOption(u8, "experimental_zc_slots", experimental_zc_slots);
    exe_options.addOption(u24, "evidence_events", evidence_events);
    exe_options.addOption(bool, "zc_slot_used_mask", zc_slot_used_mask);
    // What `zl4 -V` and the startup line print: build.zig.zon's version, the
    // commit, then every setting that differs from a release build, spelled
    // as the flag that reproduces it, so a report names the binary behind it
    // (#110). A release build is `zig build --release -Dtarget=x86_64-linux
    // -Dcpu=baseline` with every option above at its default; release.yml
    // requires its string to be the version and the commit alone.
    const commit = b.option([]const u8, "commit", "Commit the version string names (default: the checkout's HEAD)") orelse gitHead(b);
    var version: []const u8 = b.fmt("{s} ({s})", .{ @import("build.zig.zon").version, commit });
    if (experimental_zc_slots != 4) version = b.fmt("{s} -Dexperimental-zc-slots={d}", .{ version, experimental_zc_slots });
    if (evidence_events != 0) version = b.fmt("{s} -Devidence-events={d}", .{ version, evidence_events });
    if (zc_slot_used_mask) version = b.fmt("{s} -Dzc-slot-used-mask", .{version});
    if (policy_hold_test) version = b.fmt("{s} -Dpolicy-hold-test", .{version});
    // A preferred optimize mode leaves `-Drelease` as the only selector, so a
    // build is fast or, with `-Drelease=false`, debug.
    if (optimize == .debug) version = b.fmt("{s} -Drelease=false", .{version});
    // The target and CPU as resolved, so a native build names the host's.
    const triple = target.result.zigTriple(b.allocator) catch @panic("OOM");
    const release_target = b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .linux });
    if (!std.mem.eql(u8, triple, release_target.result.zigTriple(b.allocator) catch @panic("OOM")))
        version = b.fmt("{s} -Dtarget={s}", .{ version, triple });
    var baseline = target.result;
    baseline.cpu = std.Target.Cpu.baseline(target.result.cpu.arch, target.result.os);
    const cpu = std.Target.Query.fromTarget(&target.result).serializeCpuAlloc(b.allocator) catch @panic("OOM");
    if (!std.mem.eql(u8, cpu, std.Target.Query.fromTarget(&baseline).serializeCpuAlloc(b.allocator) catch @panic("OOM")))
        version = b.fmt("{s} -Dcpu={s}", .{ version, cpu });
    exe_options.addOption([]const u8, "version", version);
    const exe_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = optimize != .debug,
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
    run_cmd.addPassthruArgs(); // `zig build run -- <args>`
    b.step("run", "Run zl4").dependOn(&run_cmd.step);

    const test_compile_step = b.step("test-compile", "Compile unit tests for four- and eight-slot layouts");
    const test_step = b.step("test", "Run proxy, portable evidence, and benchmark tests");
    const benchmark_tests = b.addTest(.{ .name = "test-bench", .root_module = b.createModule(.{
        .root_source_file = b.path("bench/bench.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    const benchmark_test_step = b.step("test-bench", "Run benchmark unit tests (Linux required)");
    benchmark_test_step.dependOn(&b.addRunArtifact(benchmark_tests).step);
    test_step.dependOn(benchmark_test_step);
    test_compile_step.dependOn(&benchmark_tests.step);
    // Issue 77 A7 store durability fixtures: Linux-only, skipped elsewhere.
    const validation_store_tests = b.addTest(.{ .name = "test-store", .root_module = b.createModule(.{
        .root_source_file = b.path("bench/validation_store.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    benchmark_test_step.dependOn(&b.addRunArtifact(validation_store_tests).step);
    test_compile_step.dependOn(&validation_store_tests.step);
    const evidence_tests = b.addTest(.{ .name = "test-recorder", .root_module = b.createModule(.{
        .root_source_file = b.path("src/evidence.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    const evidence_test_step = b.step("test-evidence", "Run portable recorder, request evidence, and analyzer tests");
    test_step.dependOn(evidence_test_step);
    evidence_test_step.dependOn(&b.addRunArtifact(evidence_tests).step);
    const request_tests = b.addTest(.{ .name = "test-request", .root_module = b.createModule(.{
        .root_source_file = b.path("bench/request_evidence.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    evidence_test_step.dependOn(&b.addRunArtifact(request_tests).step);
    const payload_tests = b.addTest(.{ .name = "test-payload", .root_module = b.createModule(.{
        .root_source_file = b.path("bench/request_payload.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    evidence_test_step.dependOn(&b.addRunArtifact(payload_tests).step);
    // Issue 77 A7 foundation: identity, schemas, reason registry, classifier (portable).
    const validation_manifest_tests = b.addTest(.{ .name = "test-manifest", .root_module = b.createModule(.{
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
    const analyzer_tests = b.addTest(.{ .name = "test-analyzer", .root_module = analyzer_module });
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
                .strip = optimize != .debug,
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
            .strip = optimize != .debug,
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

/// The checkout's HEAD, abbreviated, with `-dirty` when tracked files differ
/// from it; "unknown commit" without git or a repository (a source archive,
/// say). Zig 0.17 caches the configure phase and cannot see the commit move,
/// so reading it makes every `zig build` re-run this script, a fraction of a
/// second each time. `-Dcommit` skips both. `--no-optional-locks` keeps git
/// from taking the index lock a concurrent git command may want.
fn gitHead(b: *std.Build) []const u8 {
    b.graph.poisonCache();
    const root = b.root.toString(b.allocator) catch return "unknown commit";
    const argv = [_][]const u8{ "git", "-C", root, "--no-optional-locks", "describe", "--always", "--dirty", "--abbrev=12", "--exclude=*" };
    return switch (b.runFallible(&argv, .{ .stderr_behavior = .ignore })) {
        .success => |out| std.mem.trim(u8, out, " \r\n"),
        else => "unknown commit",
    };
}
