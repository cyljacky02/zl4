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

    const exe = b.addExecutable(.{
        .name = "zl4",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .strip = optimize != debug,
            .single_threaded = false,
        }),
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

    const tests = b.addTest(.{ .root_module = exe.root_module });
    b.step("test", "Run unit tests").dependOn(&b.addRunArtifact(tests).step);
}
