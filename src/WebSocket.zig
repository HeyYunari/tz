// Telegram treats binary WebSocket messages as one continuous MTProto stream.
const std = @import("std");
const Io = std.Io;
const Self = @This();
const Tls = std.crypto.tls.Client;
const Allocator = std.mem.Allocator;

rx: Io.net.Stream.Reader,
tx: Io.net.Stream.Writer,
tls: Tls,
input: *Io.Reader,
output: *Io.Writer,
rx_buf: [Tls.min_buffer_len]u8,
tx_buf: [Tls.min_buffer_len]u8,
plain_in: [Tls.min_buffer_len]u8,
plain_out: [Tls.min_buffer_len]u8,
mu: Io.Mutex = .init,
remaining: usize = 0,
fragment: bool = false,

pub fn hostname(dc: u8) ![:0]const u8 {
    return switch (dc) {
        1 => "pluto.web.telegram.org",
        2 => "venus.web.telegram.org",
        3 => "aurora.web.telegram.org",
        4 => "vesta.web.telegram.org",
        5 => "flora.web.telegram.org",
        else => error.NoSecureWebSocketEndpoint,
    };
}

pub fn open(gpa: Allocator, io: Io, stream: Io.net.Stream, host: []const u8, secure: bool, test_dc: bool) !*Self {
    const self = try gpa.create(Self);
    errdefer gpa.destroy(self);
    self.* = .{ .rx = stream.reader(io, &self.rx_buf), .tx = stream.writer(io, &self.tx_buf), .input = undefined, .output = undefined, .tls = undefined, .rx_buf = undefined, .tx_buf = undefined, .plain_in = undefined, .plain_out = undefined };
    self.input = &self.rx.interface;
    self.output = &self.tx.interface;
    if (secure) {
        var roots: std.crypto.Certificate.Bundle = .empty;
        defer roots.deinit(gpa);
        var lock: Io.RwLock = .init;
        var entropy: [Tls.Options.entropy_len]u8 = undefined;
        io.random(&entropy);
        const now = Io.Timestamp.now(io, .real);
        try roots.rescan(gpa, io, now);
        self.tls = try Tls.init(self.input, self.output, .{
            .host = .{ .explicit = host },
            .ca = .{ .bundle = .{ .gpa = gpa, .io = io, .bundle = &roots, .lock = &lock } },
            .entropy = &entropy,
            .realtime_now = now,
            .read_buffer = &self.plain_in,
            .write_buffer = &self.plain_out,
        });
        self.input = &self.tls.reader;
        self.output = &self.tls.writer;
    }
    var random: [16]u8 = undefined;
    io.random(&random);
    var key: [24]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&key, &random);
    try self.output.print("GET /apiws{s} HTTP/1.1\r\nHost: {s}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {s}\r\nSec-WebSocket-Protocol: binary\r\n\r\n", .{ if (test_dc and secure) "_test" else "", host, &key });
    try self.output.flush();
    try self.tx.interface.flush();
    try validate(self.input, &key);
    return self;
}

fn validate(r: *Io.Reader, key: []const u8) !void {
    var hash = std.crypto.hash.Sha1.init(.{});
    hash.update(key);
    hash.update("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    var encoded: [28]u8 = undefined;
    const accept = std.base64.standard.Encoder.encode(&encoded, &hash.finalResult());
    const first = try r.takeDelimiter('\n') orelse return error.UpgradeFailed;
    if (!std.mem.startsWith(u8, first, "HTTP/1.1 101 ")) return error.UpgradeFailed;
    var flags: u8 = 0;
    for (0..64) |_| {
        const line = try r.takeDelimiter('\n') orelse return error.UpgradeFailed;
        if (std.mem.eql(u8, line, "\r")) return if (flags == 15) {} else error.UpgradeFailed;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.UpgradeFailed;
        const name = line[0..colon];
        const value = std.mem.trim(u8, line[colon + 1 ..], " \r\t");
        const eq = std.ascii.eqlIgnoreCase;
        if (eq(name, "upgrade") and eq(value, "websocket")) flags |= 1;
        if (eq(name, "connection") and eq(value, "upgrade")) flags |= 2;
        if (eq(name, "sec-websocket-accept") and std.mem.eql(u8, value, accept)) flags |= 4;
        if (eq(name, "sec-websocket-protocol") and std.mem.eql(u8, value, "binary")) flags |= 8;
    }
    return error.UpgradeFailed;
}

pub fn send(self: *Self, io: Io, opcode: u8, bytes: []const u8) !void {
    try self.mu.lock(io);
    defer self.mu.unlock(io);
    const w = self.output;
    try w.writeByte(0x80 | opcode);
    if (bytes.len < 126) try w.writeByte(0x80 | @as(u8, @intCast(bytes.len))) else if (bytes.len <= 65535) {
        try w.writeByte(254);
        try w.writeInt(u16, @intCast(bytes.len), .big);
    } else {
        try w.writeByte(255);
        try w.writeInt(u64, bytes.len, .big);
    }
    var mask: [4]u8 = undefined;
    io.random(&mask);
    try w.writeAll(&mask);
    var buf: [4096]u8 = undefined;
    var pos: usize = 0;
    while (pos < bytes.len) {
        const n = @min(bytes.len - pos, buf.len);
        for (0..n) |i| buf[i] = bytes[pos + i] ^ mask[i % 4];
        try w.writeAll(buf[0..n]);
        pos += n;
    }
    try w.flush();
    try self.tx.interface.flush();
}

pub fn read(self: *Self, io: Io, dest: []u8) !void {
    const r = self.input;
    var out = dest;
    while (out.len != 0) {
        if (self.remaining == 0) {
            const a = try r.takeByte();
            const b = try r.takeByte();
            if (a & 0x70 != 0 or b >= 128) return error.InvalidWebSocket;
            const op = a & 15;
            const fin = a & 128 != 0;
            if (op >= 8) {
                if (!fin or b > 125) return error.InvalidWebSocket;
                if (op == 8) return error.EndOfStream;
                if (op != 9 and op != 10) return error.InvalidWebSocket;
                var buf: [125]u8 = undefined;
                try r.readSliceAll(buf[0..b]);
                if (op == 9) try self.send(io, 10, buf[0..b]);
                continue;
            }
            if (op != @as(u8, if (self.fragment) 0 else 2)) return error.InvalidWebSocket;
            self.fragment = !fin;
            const len: u64 = switch (b) {
                126 => try r.takeInt(u16, .big),
                127 => try r.takeInt(u64, .big),
                else => b,
            };
            if (len > 32 * 1024 * 1024) return error.InvalidWebSocket;
            self.remaining = @intCast(len);
        }
        const n = @min(self.remaining, out.len);
        try r.readSliceAll(out[0..n]);
        self.remaining -= n;
        out = out[n..];
    }
}

test "verify WebSocket accept and binary subprotocol" {
    var r = Io.Reader.fixed("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: binary\r\n\r\n");
    try validate(&r, "dGhlIHNhbXBsZSBub25jZQ==");
    r.seek = 0;
    try std.testing.expectError(error.UpgradeFailed, validate(&r, "wrong"));
}

test "fragmented and coalesced messages form a byte stream" {
    var r = Io.Reader.fixed(&.{ 2, 1, 1, 128, 1, 2, 130, 2, 3, 4 });
    var ws: Self = undefined;
    ws.input = &r;
    ws.remaining = 0;
    ws.fragment = false;
    var out: [4]u8 = undefined;
    try ws.read(std.testing.io, &out);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, &out);
}
