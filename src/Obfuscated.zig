// Direct MTProto transport, https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
const std = @import("std");
const Self = @This();
const Aes = std.crypto.core.aes.Aes256;
const Cipher = std.crypto.core.aes.AesEncryptCtx(Aes);

tx: Stream,
rx: Stream,

// The stream position includes frame lengths and can fall between blocks.
const Stream = struct {
    cipher: Cipher,
    iv: [16]u8,
    offset: u64 = 0,

    fn init(seed: *const [64]u8) Stream {
        return .{ .cipher = Aes.initEnc(seed[8..40].*), .iv = seed[40..56].* };
    }

    pub fn apply(self: *Stream, bytes: []u8) void {
        var counter = std.mem.readInt(u128, &self.iv, .big) +% (self.offset / 16);
        const skip: usize = @intCast(self.offset % 16);
        self.offset += bytes.len;
        var iv: [16]u8 = undefined;
        std.mem.writeInt(u128, &iv, counter, .big);
        var rest = bytes;
        if (skip != 0) {
            var mask: [16]u8 = undefined;
            self.cipher.encrypt(&mask, &iv);
            const n = @min(16 - skip, rest.len);
            for (rest[0..n], mask[skip..][0..n]) |*b, k| b.* ^= k;
            rest = rest[n..];
            counter +%= 1;
            std.mem.writeInt(u128, &iv, counter, .big);
        }
        std.crypto.core.modes.ctr(Cipher, self.cipher, rest, rest, iv, .big);
    }
};

fn valid(seed: *const [64]u8) bool {
    if (seed[0] == 0xef or std.mem.readInt(u32, seed[4..8], .little) == 0) return false;
    for ([_][]const u8{ "HEAD", "POST", "GET ", "OPTI", "PUT ", "DELE", "TRAC", "CONN", "PATC", "\x16\x03\x01\x02", "\xdd\xdd\xdd\xdd", "\xee\xee\xee\xee" }) |prefix|
        if (std.mem.startsWith(u8, seed, prefix)) return false;
    return true;
}

pub fn init(io: std.Io, header: *[64]u8) Self {
    while (true) {
        io.random(header);
        if (valid(header)) break;
    }
    @memset(header[56..60], 0xef);
    var reverse = header.*;
    std.mem.reverse(u8, &reverse);
    var state = Self{ .tx = Stream.init(header), .rx = Stream.init(&reverse) };
    var encrypted = header.*;
    state.tx.apply(&encrypted);
    @memcpy(header[56..], encrypted[56..]);
    return state;
}

test "obfuscated abridged header and fragmented stream match continuous CTR" {
    var header: [64]u8 = undefined;
    var state = Self.init(std.testing.io, &header);
    try std.testing.expect(valid(&header));
    var plain = [_]u8{42} ** 511;
    var wire: [64 + plain.len]u8 = undefined;
    @memcpy(wire[0..64], &header);
    state.tx.apply(plain[0..1]);
    state.tx.apply(plain[1..4]);
    state.tx.apply(plain[4..]);
    @memcpy(wire[64..], &plain);
    var peer = Stream.init(&header);
    peer.apply(&wire);
    try std.testing.expectEqualSlices(u8, &@as([4]u8, @splat(0xef)), wire[56..60]);
    try std.testing.expect(std.mem.allEqual(u8, wire[64..], 42));
    std.mem.reverse(u8, &header);
    var inbound = Stream.init(&header);
    @memset(&plain, 42);
    inbound.apply(&plain);
    state.rx.apply(plain[0..13]);
    state.rx.apply(plain[13..]);
    try std.testing.expectEqualSlices(u8, wire[64..], &plain);
}
