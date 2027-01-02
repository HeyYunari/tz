const std = @import("std");
const Io = std.Io;
const Address = Io.net.IpAddress;
const Stream = Io.net.Stream;
const Route = @This();

const Ws = @import("WebSocket.zig");
pub const Protocol = enum { tcp, ws, wss };
pub const Mode = enum { ipv4, auto, ipv6, ipv6_only };
protocol: Protocol = .tcp,
mode: Mode = .ipv4,
proxy: ?Address = null,

// Copy the small candidate set before releasing the client's config lock.
pub const Targets = struct {
    items: [8]Address = undefined,
    len: usize = 0,
    media: [8]bool = @splat(false),

    pub fn addMedia(self: *Targets, addr: Address) void {
        self.add(addr);
        for (self.items[0..self.len], 0..) |item, i| {
            if (item.eql(&addr)) self.media[i] = true;
        }
    }

    pub fn add(self: *Targets, addr: Address) void {
        if (self.len == self.items.len) return;
        for (self.items[0..self.len]) |old| if (old.eql(&addr)) return;
        self.items[self.len] = addr;
        self.len += 1;
    }

    // Production bootstrap addresses from Telegram Desktop mtproto_dc_options.cpp.
    pub fn bootstrap(self: *Targets, id: u8) void {
        const v6 = [_][]const u8{ "2001:b28:f23d:f001::a", "2001:67c:4e8:f002::a", "2001:b28:f23d:f003::a", "2001:67c:4e8:f004::a", "2001:b28:f23f:f005::a" };
        if (id > 0 and id <= v6.len) self.add(Address.parseIp6(v6[id - 1], 443) catch unreachable);
    }
};

// RFC 1928 CONNECT with numeric destinations and no authentication.
fn negotiate(r: *Io.Reader, w: *Io.Writer, target: Address) !void {
    try w.writeAll(&.{ 5, 1, 0 });
    try w.flush();
    if (try r.takeByte() != 5 or try r.takeByte() != 0) return error.ProxyAuthUnsupported;
    try w.writeAll(&.{ 5, 1, 0 });
    switch (target) {
        .ip4 => |ip| {
            try w.writeByte(1);
            try w.writeAll(&ip.bytes);
        },
        .ip6 => |ip| {
            try w.writeByte(4);
            try w.writeAll(&ip.bytes);
        },
    }
    try w.writeInt(u16, target.getPort(), .big);
    try w.flush();
    if (try r.takeByte() != 5) return error.InvalidProxyReply;
    if (try r.takeByte() != 0) return error.ProxyConnectFailed;
    if (try r.takeByte() != 0) return error.InvalidProxyReply;
    const len: usize = switch (try r.takeByte()) {
        1 => 4,
        4 => 16,
        3 => try r.takeByte(),
        else => return error.InvalidProxyReply,
    };
    try r.discardAll(len + 2);
}

pub const Connected = struct { stream: Stream, ipv6: bool, ws: ?*Ws, media: bool };
const Dial = struct { allocator: std.mem.Allocator, dc: u8, test_dc: bool };
fn dial(self: Route, io: Io, target: Address, delay: u32, options: Dial, media: bool) !Connected {
    if (delay != 0) try Io.sleep(io, .fromMilliseconds(delay), .awake);
    const stream = try (self.proxy orelse target).connect(io, .{ .mode = .stream });
    errdefer stream.close(io);
    if (self.proxy != null) {
        var rb: [256]u8 = undefined;
        var wb: [64]u8 = undefined;
        var reader = stream.reader(io, &rb);
        var writer = stream.writer(io, &wb);
        try negotiate(&reader.interface, &writer.interface, target);
    }
    var buf: [100]u8 = undefined;
    const ws = if (self.protocol == .tcp) null else try Ws.open(options.allocator, io, stream, if (self.protocol == .wss) try Ws.hostname(options.dc) else try std.fmt.bufPrint(&buf, "{f}", .{target}), self.protocol == .wss, options.test_dc);
    return .{ .stream = stream, .ipv6 = target == .ip6, .ws = ws, .media = media };
}

fn resolve(io: Io, host: [:0]const u8) !Targets {
    var targets: Targets = .{};
    if (@import("builtin").abi == .android) {
        const C = @cImport({
            @cDefine("_Nonnull", "");
            @cDefine("_Nullable", "");
            @cInclude("netdb.h");
            @cInclude("netinet/in.h");
        });
        var hints = std.mem.zeroes(C.struct_addrinfo);
        hints.ai_socktype = C.SOCK_STREAM;
        var list: [*c]C.struct_addrinfo = null;
        if (C.getaddrinfo(host.ptr, "443", &hints, &list) != 0) return error.UnknownHostName;
        defer C.freeaddrinfo(list);
        var it = list;
        while (it != null) : (it = it.*.ai_next) {
            if (it.*.ai_family == C.AF_INET) {
                const ip: *const C.struct_sockaddr_in = @ptrCast(@alignCast(it.*.ai_addr));
                targets.add(.{ .ip4 = .{ .bytes = @bitCast(ip.sin_addr.s_addr), .port = 443 } });
            } else if (it.*.ai_family == C.AF_INET6) {
                const ip: *const C.struct_sockaddr_in6 = @ptrCast(@alignCast(it.*.ai_addr));
                targets.add(.{ .ip6 = .{ .bytes = @bitCast(ip.sin6_addr), .port = 443 } });
            }
        }
    } else {
        var buf: [32]Io.net.HostName.LookupResult = undefined;
        var queue: Io.Queue(Io.net.HostName.LookupResult) = .init(&buf);
        try (try Io.net.HostName.init(host)).lookup(io, &queue, .{ .port = 443 });
        while (queue.getOne(io)) |result| {
            if (result == .address) targets.add(result.address);
        } else |err| if (err != error.Closed) return err;
    }
    return targets;
}

fn connect(self: Route, io: Io, targets: Targets) !Stream {
    return (try self.open(io, targets, std.testing.allocator, 1, false)).stream;
}

pub fn open(self: Route, io: Io, candidates: Targets, allocator: std.mem.Allocator, dc: u8, test_dc: bool) !Connected {
    var targets = if (self.protocol == .wss) try resolve(io, try Ws.hostname(dc)) else candidates;
    if (self.protocol == .ws) for (targets.items[0..targets.len]) |*a| {
        a.setPort(80);
    };
    if (targets.len == 0) return error.DcNotFound;
    const options: Dial = .{ .allocator = allocator, .dc = dc, .test_dc = test_dc };
    const Result = union(enum) { socket: anyerror!Connected, deadline: Io.Cancelable!void };
    var results: [9]Result = undefined;
    var race = Io.Select(Result).init(io, &results);
    defer while (race.cancel()) |pending| {
        if (pending == .socket) {
            const unused = pending.socket catch continue;
            if (unused.ws) |ws| allocator.destroy(ws);
            unused.stream.close(io);
        }
    };
    const start = Io.Timestamp.now(io, .awake);
    try race.concurrent(.deadline, Io.sleep, .{ io, Io.Duration.fromSeconds(if (self.proxy != null) 25 else 10), .awake });
    var prefer = false;
    var has_media = false;
    for (targets.items[0..targets.len], 0..) |addr, i| {
        if (!self.allowed(addr)) continue;
        if (addr == .ip6 and self.mode == .ipv6) prefer = true;
        if (targets.media[i]) has_media = true;
    }
    var count: usize = 0;
    for (targets.items[0..targets.len], 0..) |addr, i| {
        if (!self.allowed(addr)) continue;
        var delay: u32 = if (prefer and addr == .ip4) 1500 else 0;
        if (has_media and !targets.media[i]) delay += 350;
        try race.concurrent(.socket, dial, .{ self, io, addr, delay, options, targets.media[i] });
        count += 1;
    }
    if (count == 0) return if (self.mode == .ipv4) error.NoIPv4Endpoint else error.NoIPv6Endpoint;
    const eligible = count;
    var last: anyerror = error.DcNotFound;
    while (count != 0) : (count -= 1) switch (try race.await()) {
        .deadline => return error.Timeout,
        .socket => |result| {
            const stream = result catch |err| {
                last = err;
                continue;
            };
            const elapsed = Io.Timestamp.now(io, .awake).toMilliseconds() - start.toMilliseconds();
            std.log.info("Telegram route selected from {} endpoints in {}ms (IPv6={}, proxy={}, media={}, protocol={s})", .{ eligible, elapsed, stream.ipv6, self.proxy != null, stream.media, @tagName(self.protocol) });
            return stream;
        },
    };
    return last;
}

test "SOCKS5 CONNECT encodes IPv4 and IPv6 and rejects failed negotiation" {
    var buf: [64]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    var r = Io.Reader.fixed(&.{ 5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
    const ip = try Address.parseIp4("127.0.0.1", 443);
    try negotiate(&r, &w, ip);
    try std.testing.expectEqualSlices(u8, &.{ 5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 1, 187 }, w.buffered());
    w = Io.Writer.fixed(&buf);
    r = Io.Reader.fixed(&.{ 5, 0, 5, 0, 0, 3, 1, 'x', 0, 0 });
    try negotiate(&r, &w, try Address.parseIp6("::1", 443));
    try std.testing.expectEqual(25, w.buffered().len);
    try std.testing.expectEqual(4, buf[6]);
    r = Io.Reader.fixed(&.{ 5, 2 });
    try std.testing.expectError(error.ProxyAuthUnsupported, negotiate(&r, &w, ip));
    r = Io.Reader.fixed(&.{ 5, 0, 5, 5 });
    try std.testing.expectError(error.ProxyConnectFailed, negotiate(&r, &w, ip));
}

test "auto skips unreachable candidates and never falls back outside SOCKS" {
    const io = std.testing.io;
    var listener = try Address.listen(&.{ .ip4 = .loopback(0) }, io, .{});
    defer listener.deinit(io);
    var targets: Targets = .{};
    targets.add(.{ .ip6 = .loopback(listener.socket.address.getPort()) });
    targets.add(listener.socket.address);
    targets.add(listener.socket.address);
    try std.testing.expectEqual(2, targets.len);
    const direct: Route = .{ .mode = .auto };
    const stream = try direct.connect(io, targets);
    defer stream.close(io);
    const peer = try listener.accept(io);
    defer peer.close(io);
    var closed = try Address.listen(&.{ .ip4 = .loopback(0) }, io, .{});
    const proxy: Route = .{ .mode = .auto, .proxy = closed.socket.address };
    closed.deinit(io);
    try std.testing.expectError(error.ConnectionRefused, proxy.connect(io, targets));
}

test "IPv6 only refuses IPv4 even when IPv4 is available" {
    var targets: Targets = .{};
    targets.add(.{ .ip4 = .loopback(443) });
    const route: Route = .{ .mode = .ipv6_only };
    try std.testing.expectError(error.NoIPv6Endpoint, route.connect(std.testing.io, targets));
}

pub fn allowed(self: Route, addr: Address) bool {
    return switch (self.mode) {
        .ipv4 => addr == .ip4,
        .ipv6_only => addr == .ip6,
        else => true,
    };
}

test "strict IPv4 skips IPv6 even when it is the only candidate" {
    var targets: Targets = .{};
    targets.addMedia(.{ .ip6 = .loopback(443) });
    try std.testing.expectError(error.NoIPv4Endpoint, (Route{ .mode = .ipv4 }).connect(std.testing.io, targets));
}

test "media endpoints win on an equal route, failed media falls back" {
    const io = std.testing.io;
    var regular = try Address.listen(&.{ .ip4 = .loopback(0) }, io, .{});
    defer regular.deinit(io);
    var media = try Address.listen(&.{ .ip4 = .loopback(0) }, io, .{});
    var targets: Targets = .{};
    targets.add(regular.socket.address);
    targets.addMedia(media.socket.address);
    const route = Route{};
    {
        defer media.deinit(io);
        const winner = try route.open(io, targets, std.testing.allocator, 1, false);
        defer winner.stream.close(io);
        try std.testing.expect(winner.media);
    }
    const fallback = try route.open(io, targets, std.testing.allocator, 1, false);
    defer fallback.stream.close(io);
    try std.testing.expect(!fallback.media);
}
