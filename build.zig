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

    const exe_options = b.addOptions();
    exe_options.addOption(u8, "experimental_zc_slots", experimental_zc_slots);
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
    const test_step = b.step("test", "Run unit tests for four- and eight-slot layouts");
    inline for ([_]u8{ experimental_zc_slots, if (experimental_zc_slots == 4) 8 else 4 }) |zc_slots| {
        const test_options = b.addOptions();
        test_options.addOption(u8, "experimental_zc_slots", zc_slots);
        const test_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .strip = optimize != debug,
            .single_threaded = false,
        });
        test_module.addOptions("build_options", test_options);
        const tests = b.addTest(.{
            .name = b.fmt("test-zc-slots-{d}", .{zc_slots}),
            .root_module = test_module,
        });
        test_compile_step.dependOn(&tests.step);
        test_step.dependOn(&b.addRunArtifact(tests).step);
    }
}
