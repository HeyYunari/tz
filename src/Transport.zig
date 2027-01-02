const Transport = @This();
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Mode = enum { abridged, intermediate, padded, obfuscated };

stream: Io.net.Stream,
mode: Mode,
ws: ?*@import("WebSocket.zig") = null,
init_sent: bool = false,
obf: ?@import("Obfuscated.zig") = null,
// Persistent read buffer + reader. The buffered reader may pull several frames
// from the socket in one syscall; recreating it per-frame (with a stack buffer)
// would discard the over-read bytes and desync framing. Lazily initialized on
// first readFrame so its buffer pointer refers to this struct's final address.
read_buf: [16 * 1024]u8,
reader: ?Io.net.Stream.Reader = null,

pub fn init(stream: Io.net.Stream, mode: Mode) Transport {
    // SAFETY: read_buf is only read after reader is initialized on first readFrame.
    return .{ .stream = stream, .mode = mode, .read_buf = undefined };
}

pub fn sendInit(self: *Transport, io: Io) !void {
    if (self.init_sent) return;
    self.init_sent = true;
    var buf: [64]u8 = undefined;
    var sw = self.stream.writer(io, &buf);
    const w = &sw.interface;
    switch (self.mode) {
        .obfuscated => {
            var header: [64]u8 = undefined;
            self.obf = @import("Obfuscated.zig").init(io, &header);
            if (self.ws) |ws| return ws.send(io, 2, &header);
            try w.writeAll(&header);
        },
        .abridged => try w.writeByte(0xef),
        .intermediate => try w.writeAll(&[4]u8{ 0xee, 0xee, 0xee, 0xee }),
        .padded => try w.writeAll(&[4]u8{ 0xdd, 0xdd, 0xdd, 0xdd }),
    }
    try w.flush();
}

pub fn writeFrame(self: *Transport, io: Io, data: []const u8) !void {
    try self.sendInit(io);
    std.debug.assert(data.len % 4 == 0);
    var buf: [256]u8 = undefined;
    var sw = self.stream.writer(io, &buf);
    const w = &sw.interface;
    switch (self.mode) {
        .abridged, .obfuscated => {
            const words = data.len / 4;
            if (words < 127) {
                try w.writeByte(@intCast(words));
            } else {
                try w.writeByte(0x7f);
                try w.writeByte(@intCast(words & 0xff));
                try w.writeByte(@intCast((words >> 8) & 0xff));
                try w.writeByte(@intCast((words >> 16) & 0xff));
            }
        },
        .intermediate, .padded => {
            var len_buf: [4]u8 = undefined;
            std.mem.writeInt(u32, &len_buf, @intCast(data.len), .little);
            try w.writeAll(&len_buf);
        },
    }
    if (self.obf) |*obf| {
        obf.tx.apply(w.buffered());
        if (self.ws) |ws| {
            // WS boundaries have no MTProto significance. Keep the length and
            // initial payload in one frame for small RPCs.
            var packet: [16384]u8 = undefined;
            var prefix = w.buffered().len;
            @memcpy(packet[0..prefix], w.buffered());
            var pos: usize = 0;
            while (pos < data.len) {
                const n = @min(data.len - pos, packet.len - prefix);
                const part = packet[prefix..][0..n];
                @memcpy(part, data[pos..][0..n]);
                obf.tx.apply(part);
                try ws.send(io, 2, packet[0 .. prefix + n]);
                prefix = 0;
                pos += n;
            }
            return;
        }
        var scratch: [4096]u8 = undefined;
        var remaining = data;
        while (remaining.len != 0) {
            const chunk = scratch[0..@min(scratch.len, remaining.len)];
            @memcpy(chunk, remaining[0..chunk.len]);
            obf.tx.apply(chunk);
            try w.writeAll(chunk);
            remaining = remaining[chunk.len..];
        }
    } else try w.writeAll(data);
    try w.flush();
}

fn read(self: *Transport, io: Io, out: []u8) !void {
    if (self.ws) |ws| return ws.read(io, out);
    if (self.reader == null) self.reader = self.stream.reader(io, &self.read_buf);
    try self.reader.?.interface.readSliceAll(out);
}

pub fn readFrame(self: *Transport, io: Io, allocator: Allocator) ![]u8 {
    const frame_len: usize = switch (self.mode) {
        .abridged, .obfuscated => blk: {
            var first: u8 = undefined;
            try self.read(io, std.mem.asBytes(&first));
            if (self.obf) |*obf| obf.rx.apply(std.mem.asBytes(&first));
            if (first == 0x7f) {
                var lb: [3]u8 = undefined;
                try self.read(io, &lb);
                if (self.obf) |*obf| obf.rx.apply(&lb);
                break :blk (@as(usize, lb[0]) | (@as(usize, lb[1]) << 8) | (@as(usize, lb[2]) << 16)) * 4;
            }
            break :blk @as(usize, first) * 4;
        },
        .intermediate, .padded => blk: {
            var lb: [4]u8 = undefined;
            try self.read(io, &lb);
            break :blk std.mem.readInt(u32, &lb, .little);
        },
    };
    if (frame_len == 0 or frame_len > 16 * 1024 * 1024) return error.InvalidFrameLength;
    const payload = try allocator.alloc(u8, frame_len);
    errdefer allocator.free(payload);
    try self.read(io, payload);
    if (self.obf) |*obf| obf.rx.apply(payload);
    return payload;
}
