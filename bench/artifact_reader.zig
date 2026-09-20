//! Borrowed, reopenable artifact sources. Callers must close every reader;
//! close errors (including final identity checks) are evidence failures.
const std = @import("std");
pub const chunk_size = 65536;
/// Portable fragmented-callback fixture shared by public-seam tests.
pub const TestSource = struct {
    content: []const u8,
    cursor: usize = 0,
    max_read: usize = 7,
    largest_request: usize = 0,
    opens: usize = 0,
    closes: usize = 0,
    fail_read: bool = false,
    fail_close: bool = false,
    active: bool = false,
    pub fn source(self: *TestSource) Source {
        return .{ .ctx = self, .openFn = open };
    }
    fn open(ctx: *anyopaque) anyerror!Reader {
        const self: *TestSource = @ptrCast(@alignCast(ctx));
        if (self.active) return error.ReaderAlreadyOpen;
        self.active = true;
        self.cursor = 0;
        self.opens += 1;
        return .{ .external = .{ .ctx = self, .readFn = read, .closeFn = close } };
    }
    fn read(ctx: *anyopaque, buffer: []u8) anyerror!usize {
        const self: *TestSource = @ptrCast(@alignCast(ctx));
        self.largest_request = @max(self.largest_request, buffer.len);
        if (self.fail_read) return error.InjectedReadFailure;
        const n = @min(@min(buffer.len, self.max_read), self.content.len - self.cursor);
        @memcpy(buffer[0..n], self.content[self.cursor..][0..n]);
        self.cursor += n;
        return n;
    }
    fn close(ctx: *anyopaque) anyerror!void {
        const self: *TestSource = @ptrCast(@alignCast(ctx));
        self.active = false;
        self.closes += 1;
        if (self.fail_close) return error.ArtifactChanged;
    }
};

pub const Source = struct {
    ctx: *anyopaque,
    openFn: *const fn (*anyopaque) anyerror!Reader,
    pub fn open(self: Source) !Reader {
        return self.openFn(self.ctx);
    }
};
pub const Reader = struct {
    content: []const u8 = &.{},
    position: usize = 0,
    external: ?struct {
        ctx: *anyopaque,
        readFn: *const fn (*anyopaque, []u8) anyerror!usize,
        closeFn: *const fn (*anyopaque) anyerror!void,
    } = null,
    closed: bool = false,
    pub fn read(self: *Reader, buffer: []u8) !usize {
        if (self.closed) return error.ReaderClosed;
        const out = buffer[0..@min(buffer.len, chunk_size)];
        if (self.external) |e| {
            const n = try e.readFn(e.ctx, out);
            if (n > out.len) return error.InvalidReadCount;
            return n;
        }
        const n = @min(out.len, self.content.len - self.position);
        @memcpy(out[0..n], self.content[self.position..][0..n]);
        self.position += n;
        return n;
    }
    pub fn close(self: *Reader) !void {
        if (self.closed) return;
        self.closed = true;
        if (self.external) |e| try e.closeFn(e.ctx);
    }
};
pub const Lines = struct {
    reader: *Reader,
    chunk: [chunk_size]u8 = undefined,
    start: usize = 0,
    end: usize = 0,
    pub fn next(self: *Lines, line: []u8) !?[]const u8 {
        var used: usize = 0;
        while (true) {
            if (self.start == self.end) {
                self.end = try self.reader.read(&self.chunk);
                self.start = 0;
                if (self.end == 0) return if (used == 0) null else error.UnterminatedLine;
            }
            const bytes = self.chunk[self.start..self.end];
            const n = std.mem.indexOfScalar(u8, bytes, '\n') orelse bytes.len;
            if (n > line.len - used) return error.LineTooLong;
            @memcpy(line[used..][0..n], bytes[0..n]);
            used += n;
            self.start += n;
            if (self.start < self.end) {
                self.start += 1;
                return line[0..used];
            }
        }
    }
};
pub fn digest(reader: *Reader) !struct { bytes: u64, hash: [32]u8 } {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var bytes: u64 = 0;
    var chunk: [chunk_size]u8 = undefined;
    while (true) {
        const n = try reader.read(&chunk);
        if (n == 0) break;
        bytes = try std.math.add(u64, bytes, n);
        hash.update(chunk[0..n]);
    }
    try reader.close();
    return .{ .bytes = bytes, .hash = hash.finalResult() };
}
test "reader bounds callback requests, exact hashes, lines and terminal errors" {
    const t = std.testing;
    var source: TestSource = .{ .content = "abc\nlast\n", .max_read = 2 };
    var reader = try source.source().open();
    var lines: Lines = .{ .reader = &reader };
    var line: [4]u8 = undefined;
    try t.expectEqualStrings("abc", (try lines.next(&line)).?);
    try t.expectEqualStrings("last", (try lines.next(&line)).?);
    try t.expect((try lines.next(&line)) == null);
    try reader.close();
    reader = try source.source().open();
    const result = try digest(&reader);
    try t.expectEqual(@as(u64, source.content.len), result.bytes);
    var expected: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(source.content, &expected, .{});
    try t.expectEqualSlices(u8, &expected, &result.hash);
    source.content = "abcde\n";
    reader = try source.source().open();
    lines = .{ .reader = &reader };
    try t.expectError(error.LineTooLong, lines.next(&line));
    try reader.close();
    source.content = "abc";
    reader = try source.source().open();
    lines = .{ .reader = &reader };
    try t.expectError(error.UnterminatedLine, lines.next(&line));
    try reader.close();
    reader = try source.source().open();
    var oversized: [chunk_size + 17]u8 = undefined;
    _ = try reader.read(&oversized);
    try t.expect(source.largest_request <= chunk_size);
    try reader.close();
    source.fail_close = true;
    reader = try source.source().open();
    try t.expectError(error.ArtifactChanged, digest(&reader));
    try t.expectEqual(source.opens, source.closes);
}

pub fn bounded(reader: *Reader, buffer: []u8) ![]const u8 {
    var used: usize = 0;
    while (used < buffer.len) {
        const n = try reader.read(buffer[used..]);
        if (n == 0) {
            try reader.close();
            return buffer[0..used];
        }
        used += n;
    }
    var extra: [1]u8 = undefined;
    if (try reader.read(&extra) != 0) return error.FileTooLarge;
    try reader.close();
    return buffer;
}
