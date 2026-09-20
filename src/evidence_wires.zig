//! The producer wires the Issue 77 typed verifiers replay, gathered behind one
//! module identity.
//!
//! `src/evidence.zig` is the root of the recorder and is also imported by
//! `src/evidence_codec.zig`, so a build that made both a module root would put
//! one file in two modules. This file is that single root: every module that
//! compiles `bench/validation_manifest.zig` resolves it as `evidence` under
//! that module's own target, and reaches the three wires through it.
//!
//! Nothing is defined here. Adding a declaration would make this a second
//! statement of a producer's grammar rather than a way to name the first.
pub const evidence = @import("evidence.zig");
pub const codec = @import("evidence_codec.zig");
pub const transport = @import("evidence_transport.zig");
