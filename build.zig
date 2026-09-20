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

    const exe_options = b.addOptions();
    exe_options.addOption(u8, "experimental_zc_slots", experimental_zc_slots);
    exe_options.addOption(u24, "evidence_events", evidence_events);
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
    // Portable injected collector tests only. Privileged live perf selftest is
    // deliberately a separate manual command, never a silently skipped pass.
    const python = if (b.graph.host.result.os.tag == .windows) "python" else "python3";
    const collector_tests = b.addSystemCommand(&.{ python, "-B", "-m", "unittest", "discover", "-s" });
    collector_tests.addDirectoryArg(b.path("bench/collect"));
    collector_tests.addArgs(&.{ "-p", "test_*.py", "-v" });
    const collector_test_step = b.step("test-collect", "Run portable external collector tests (not live perf)");
    collector_test_step.dependOn(&collector_tests.step);
    test_step.dependOn(collector_test_step);
    // The authorized one-shot inventory is retained in run 34700601936.
    // Subsequent correctness runs must not repeat it without explicit opt-in.
    const host_diagnostic = b.option(bool, "host-diagnostic", "Run separately authorized read-only Actions host diagnostic") orelse false;
    if (host_diagnostic and optimize == debug and std.mem.eql(u8, b.graph.environ_map.get("GITHUB_ACTIONS") orelse "", "true")) {
        const host_preflight = b.addSystemCommand(&.{ python, "-B" });
        host_preflight.addFileArg(b.path("bench/collect/host_preflight.py"));
        host_preflight.addArg("--github-actions");
        host_preflight.has_side_effects = true;
        test_step.dependOn(&host_preflight.step);
    }
    const benchmark_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/bench.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    const benchmark_test_step = b.step("test-bench", "Run benchmark unit tests (Linux required)");
    if (target.result.os.tag == .linux) benchmark_test_step.dependOn(&b.addRunArtifact(benchmark_tests).step);
    test_step.dependOn(benchmark_test_step);
    test_compile_step.dependOn(&benchmark_tests.step);
    // `src/evidence.zig` produces the worker trace A1 and A4 admit, so every
    // module that compiles the validation manifest resolves it as `evidence`
    // under that module's own target. It is portable and std-only.
    // A6 additionally replays the frame and record wires, which import
    // `src/evidence.zig` by path; `src/evidence_wires.zig` is therefore the
    // single root that owns all three, so no file lands in two modules.
    const evidence_for_target = b.createModule(.{
        .root_source_file = b.path("src/evidence_wires.zig"),
        .target = target,
        .optimize = optimize,
    });
    // Issue 77 A7 store durability fixtures: Linux-only, skipped elsewhere.
    const validation_store_module = b.createModule(.{
        .root_source_file = b.path("bench/validation_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    validation_store_module.addImport("evidence", evidence_for_target);
    const validation_store_tests = b.addTest(.{ .root_module = validation_store_module });
    if (target.result.os.tag == .linux) benchmark_test_step.dependOn(&b.addRunArtifact(validation_store_tests).step);
    test_compile_step.dependOn(&validation_store_tests.step);
    // Issue 77 A7 bridge: the typed CLI the acquisition runner drives. Its
    // lifecycle fixtures are Linux-only like the store's; `zig build
    // validation-cli` installs `zl4-validation` for the runner and CI.
    const validation_cli_module = b.createModule(.{
        .root_source_file = b.path("bench/validation_cli.zig"),
        .target = target,
        .optimize = optimize,
    });
    validation_cli_module.addImport("evidence", evidence_for_target);
    const validation_cli = b.addExecutable(.{ .name = "zl4-validation", .root_module = validation_cli_module });
    const validation_cli_step = b.step("validation-cli", "Build the Issue 77 A7 store CLI (Linux runtime)");
    validation_cli_step.dependOn(&b.addInstallArtifact(validation_cli, .{}).step);
    const validation_cli_test_module = b.createModule(.{
        .root_source_file = b.path("bench/validation_cli.zig"),
        .target = target,
        .optimize = optimize,
    });
    validation_cli_test_module.addImport("evidence", evidence_for_target);
    const validation_cli_tests = b.addTest(.{ .root_module = validation_cli_test_module });
    if (target.result.os.tag == .linux) benchmark_test_step.dependOn(&b.addRunArtifact(validation_cli_tests).step);
    test_compile_step.dependOn(&validation_cli_tests.step);
    test_compile_step.dependOn(&validation_cli.step);
    const evidence_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/evidence.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    const reader_pause_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/reader_pause.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    const reader_pause_bench = b.addExecutable(.{ .name = "reader-pause-bench", .root_module = b.createModule(.{
        .root_source_file = b.path("bench/bench.zig"),
        .target = b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .linux }),
        .optimize = optimize,
    }) });
    const reader_pause_interop = b.addSystemCommand(&.{ python, "-B" });
    reader_pause_interop.addFileArg(b.path("bench/collect/test_reader_barrier.py"));
    reader_pause_interop.addArtifactArg(reader_pause_bench);
    reader_pause_interop.has_side_effects = true;
    const reader_pause_step = b.step("test-reader-barrier", "Run actual FIN pause/reader interoperability (Linux native fixtures skip elsewhere)");
    reader_pause_step.dependOn(&b.addRunArtifact(reader_pause_tests).step);
    reader_pause_step.dependOn(&reader_pause_interop.step);
    test_step.dependOn(reader_pause_step);
    test_compile_step.dependOn(&reader_pause_bench.step);
    const evidence_test_step = b.step("test-evidence", "Run portable recorder, request evidence, and analyzer tests");
    evidence_test_step.dependOn(&b.addRunArtifact(reader_pause_tests).step);
    test_step.dependOn(evidence_test_step);
    evidence_test_step.dependOn(&b.addRunArtifact(evidence_tests).step);
    const stream_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/evidence_stream.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    evidence_test_step.dependOn(&b.addRunArtifact(stream_tests).step);
    const stream_target_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/evidence_stream.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    test_compile_step.dependOn(&stream_target_tests.step);
    const stream_driver_target = b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .linux });
    const stream_driver_options = b.addOptions();
    stream_driver_options.addOption(u8, "experimental_zc_slots", 4);
    stream_driver_options.addOption(u24, "evidence_events", 16);
    const stream_worker_module = b.createModule(.{
        .root_source_file = b.path("src/worker.zig"),
        .target = stream_driver_target,
        .optimize = optimize,
    });
    stream_worker_module.addOptions("build_options", stream_driver_options);
    const stream_driver_module = b.createModule(.{
        .root_source_file = b.path("bench/evidence_stream_driver.zig"),
        .target = stream_driver_target,
        .optimize = optimize,
    });
    stream_driver_module.addImport("worker", stream_worker_module);
    const stream_driver = b.addExecutable(.{ .name = "evidence-stream-driver", .root_module = stream_driver_module });
    test_compile_step.dependOn(&stream_driver.step);
    const live_stream_interop = b.addSystemCommand(&.{ python, "-B" });
    live_stream_interop.addFileArg(b.path("bench/collect/test_stream_producer.py"));
    live_stream_interop.addArtifactArg(stream_driver);
    live_stream_interop.has_side_effects = true;
    const live_stream_step = b.step("test-live-stream", "Run actual Linux Trace/archive interoperability (explicit skips off Linux)");
    live_stream_step.dependOn(&live_stream_interop.step);
    test_step.dependOn(live_stream_step);
    const stream_proxy_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = stream_driver_target,
        .optimize = optimize,
    });
    stream_proxy_module.addOptions("build_options", stream_driver_options);
    const stream_proxy = b.addExecutable(.{ .name = "stream-cli-evidence-proxy", .root_module = stream_proxy_module });
    const plain_proxy_options = b.addOptions();
    plain_proxy_options.addOption(u8, "experimental_zc_slots", 4);
    plain_proxy_options.addOption(u24, "evidence_events", 0);
    const plain_proxy_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = stream_driver_target,
        .optimize = optimize,
    });
    plain_proxy_module.addOptions("build_options", plain_proxy_options);
    const plain_proxy = b.addExecutable(.{ .name = "stream-cli-plain-proxy", .root_module = plain_proxy_module });
    test_compile_step.dependOn(&stream_proxy.step);
    test_compile_step.dependOn(&plain_proxy.step);
    const stream_cli_tests = b.addSystemCommand(&.{ python, "-B" });
    stream_cli_tests.addFileArg(b.path("bench/collect/test_stream_cli.py"));
    stream_cli_tests.addArtifactArg(stream_proxy);
    stream_cli_tests.addArtifactArg(plain_proxy);
    stream_cli_tests.has_side_effects = true;
    live_stream_step.dependOn(&stream_cli_tests.step);
    const containment_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/attempt_containment.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    evidence_test_step.dependOn(&b.addRunArtifact(containment_tests).step);
    const containment_helper = b.addExecutable(.{ .name = "zl4-attempt-containment", .root_module = b.createModule(.{
        .root_source_file = b.path("bench/attempt_containment.zig"),
        .target = b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .linux }),
        .optimize = optimize,
    }) });
    b.step("containment-helper", "Build standalone Linux containment helper (requires explicit delegated domain)")
        .dependOn(&b.addInstallArtifact(containment_helper, .{}).step);
    test_compile_step.dependOn(&containment_helper.step);
    const codec_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/evidence_codec.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    const codec_run = b.addRunArtifact(codec_tests);
    codec_run.addFileInput(b.path("bench/collect/fixtures/evidence_codec_v1.json"));
    codec_run.setCwd(b.path(".")); // paired literal fixtures belong to this checkout
    evidence_test_step.dependOn(&codec_run.step);
    const transport_module = b.createModule(.{
        .root_source_file = b.path("src/evidence_transport.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    const transport_tests = b.addTest(.{ .root_module = transport_module });
    const transport_run = b.addRunArtifact(transport_tests);
    const transport_driver_module = b.createModule(.{
        .root_source_file = b.path("bench/evidence_transport_driver.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    transport_driver_module.addImport("transport", transport_module);
    transport_driver_module.addImport("codec", codec_tests.root_module);
    const transport_driver = b.addExecutable(.{ .name = "evidence-transport-driver", .root_module = transport_driver_module });
    const transport_interop = b.addSystemCommand(&.{ python, "-B" });
    transport_interop.addFileArg(b.path("bench/collect/test_evidence_transport.py"));
    transport_interop.addArtifactArg(transport_driver);
    transport_interop.has_side_effects = true; // imported Python checks must never be stale
    const transport_step = b.step("test-transport", "Run actual native transport/archive acknowledgement interoperability");
    transport_step.dependOn(&transport_run.step);
    transport_step.dependOn(&transport_interop.step);
    evidence_test_step.dependOn(transport_step);
    collector_test_step.dependOn(&transport_interop.step);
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
    const rr_rotation_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/rr_rotation.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    const rr_rotation_cli = b.addSystemCommand(&.{ python, "-B" });
    rr_rotation_cli.addFileArg(b.path("bench/collect/test_rr_rotation.py"));
    rr_rotation_cli.addArtifactArg(reader_pause_bench);
    rr_rotation_cli.has_side_effects = true;
    const rr_rotation_step = b.step("test-rr-rotation", "Run portable RR schedule and actual Linux CLI fixtures (native CLI skips off Linux)");
    rr_rotation_step.dependOn(&b.addRunArtifact(rr_rotation_tests).step);
    rr_rotation_step.dependOn(&rr_rotation_cli.step);
    evidence_test_step.dependOn(rr_rotation_step);
    // Issue 77 A7 foundation: identity, schemas, reason registry, classifier (portable).
    const validation_manifest_module = b.createModule(.{
        .root_source_file = b.path("bench/validation_manifest.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    validation_manifest_module.addImport("evidence", b.createModule(.{
        .root_source_file = b.path("src/evidence_wires.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }));
    const validation_manifest_tests = b.addTest(.{ .root_module = validation_manifest_module });
    evidence_test_step.dependOn(&b.addRunArtifact(validation_manifest_tests).step);
    const external_observation_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/external_observation.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    evidence_test_step.dependOn(&b.addRunArtifact(external_observation_tests).step);
    // Compile the Linux branch even on non-Linux development hosts.
    const external_observation_target_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("bench/external_observation.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    test_compile_step.dependOn(&external_observation_target_tests.step);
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
            if (target.result.os.tag == .linux) test_step.dependOn(&b.addRunArtifact(tests).step);
        }
    }
}
