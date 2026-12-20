// One unit-test binary (four slots, evidence off, Debug) for the #172
// negative-control matrix (lab.sh mini). Lab scratch, not the product build.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const filter = b.option([]const u8, "filter", "test filter");
    const opts = b.addOptions();
    opts.addOption(u8, "experimental_zc_slots", 4);
    opts.addOption(u24, "evidence_events", 0);
    opts.addOption(bool, "zc_slot_used_mask", false);
    opts.addOption([]const u8, "version", "test");
    const m = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = .Debug,
        .single_threaded = false,
    });
    m.addOptions("build_options", opts);
    const t = b.addTest(.{
        .root_module = m,
        .filters = if (filter) |f| b.allocator.dupe([]const u8, &.{f}) catch @panic("OOM") else &.{},
    });
    const run = b.addRunArtifact(t);
    run.has_side_effects = true;
    b.step("unit", "unit tests").dependOn(&run.step);
}
