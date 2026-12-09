//! ICMPv6 NDP 状态机与邻居缓存单元测试。
/// Tests for RFC 4861 NDP State Machine and Solicited-Node Multicast

const std = @import("std");
const testing = std.testing;
const core = @import("../core/types.zig");
const ndp = @import("ndp.zig");

test "NDP: Solicited-Node 组播 IPv6 与以太网 MAC 地址计算" {
    // 测试单播地址: 2001:db8::2aa:ff:fe28:9c5a
    // 后 24 位为: 28:9c:5a
    var unicast_ip = [_]u8{0} ** 16;
    unicast_ip[0] = 0x20;
    unicast_ip[1] = 0x01;
    unicast_ip[13] = 0x28;
    unicast_ip[14] = 0x9c;
    unicast_ip[15] = 0x5a;

    // 1. 验证 Solicited-Node 组播 IPv6: FF02::1:FF28:9C5A
    const sol_ip = ndp.computeSolicitedNodeIp(unicast_ip);
    try testing.expectEqual(@as(u8, 0xff), sol_ip[0]);
    try testing.expectEqual(@as(u8, 0x02), sol_ip[1]);
    try testing.expectEqual(@as(u8, 0x01), sol_ip[11]);
    try testing.expectEqual(@as(u8, 0xff), sol_ip[12]);
    try testing.expectEqual(@as(u8, 0x28), sol_ip[13]);
    try testing.expectEqual(@as(u8, 0x9c), sol_ip[14]);
    try testing.expectEqual(@as(u8, 0x5a), sol_ip[15]);

    // 2. 验证组播以太网 MAC: 33:33:FF:28:9C:5A
    const sol_mac = ndp.computeSolicitedNodeMac(unicast_ip);
    try testing.expectEqual(@as(u8, 0x33), sol_mac[0]);
    try testing.expectEqual(@as(u8, 0x33), sol_mac[1]);
    try testing.expectEqual(@as(u8, 0xff), sol_mac[2]);
    try testing.expectEqual(@as(u8, 0x28), sol_mac[3]);
    try testing.expectEqual(@as(u8, 0x9c), sol_mac[4]);
    try testing.expectEqual(@as(u8, 0x5a), sol_mac[5]);
}

test "NDP: 五状态机完整生命周期 (Incomplete -> Reachable -> Stale -> Delay -> Probe -> Failed)" {
    var cache = try ndp.NdpCache.init(testing.allocator, 16);
    defer cache.deinit();

    var target_ip = [_]u8{0} ** 16;
    target_ip[0] = 0xfe;
    target_ip[1] = 0x80;
    target_ip[15] = 0x02;

    const real_mac = [6]u8{ 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };

    var now: u64 = 1_000_000_000; // t = 1s

    // 1. 初次查询，未命中
    try testing.expect(cache.lookup(target_ip, now) == null);

    // 2. 触发发包需求 -> 进入 INCOMPLETE，生成组播 NS 动作
    const act1 = cache.onTransmitNeed(target_ip, now);
    try testing.expect(act1 != null);
    try testing.expectEqual(ndp.NdpActionType.send_multicast_ns, act1.?.action_type);
    try testing.expectEqual(ndp.NdpState.incomplete, cache.entries[0].state);

    // 3. 收到对端的 Solicited NA -> 跃迁至 REACHABLE
    const na_ok = cache.onReceiveNa(target_ip, real_mac, false, true, true, now + 10_000_000);
    try testing.expect(na_ok);
    try testing.expectEqual(ndp.NdpState.reachable, cache.entries[0].state);

    // 4. 在 ReachableTime (30s) 内，lookup 直接命中返回 MAC
    const hit_mac = cache.lookup(target_ip, now + 5 * std.time.ns_per_s);
    try testing.expect(hit_mac != null);
    try testing.expectEqualSlices(u8, &real_mac, &hit_mac.?);

    // 5. 跨越 30s ReachableTime -> 触发发包时由 STALE 立即跃迁至 DELAY
    now += 35 * std.time.ns_per_s;
    const delay_mac = cache.lookup(target_ip, now);
    try testing.expect(delay_mac != null);
    try testing.expectEqual(ndp.NdpState.delay, cache.entries[0].state);

    // 6. 处于 DELAY 超过 5 秒 (DELAY_FIRST_PROBE_TIME) 未确认 -> tick 驱动进入 PROBE 并发第 1 次单播 NS
    now += 6 * std.time.ns_per_s;
    var actions: [8]ndp.NdpAction = undefined;
    var count = cache.tick(now, &actions);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(ndp.NdpActionType.send_unicast_ns, actions[0].action_type);
    try testing.expectEqual(ndp.NdpState.probe, cache.entries[0].state);
    try testing.expectEqual(@as(u8, 1), cache.entries[0].probes_sent);

    // 7. PROBE 探测超时 1s -> 发第 2 次单播 NS
    now += 1 * std.time.ns_per_s;
    count = cache.tick(now, &actions);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(ndp.NdpActionType.send_unicast_ns, actions[0].action_type);
    try testing.expectEqual(@as(u8, 2), cache.entries[0].probes_sent);

    // 8. PROBE 探测超时 1s -> 发第 3 次单播 NS
    now += 1 * std.time.ns_per_s;
    count = cache.tick(now, &actions);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(ndp.NdpActionType.send_unicast_ns, actions[0].action_type);
    try testing.expectEqual(@as(u8, 3), cache.entries[0].probes_sent);

    // 9. 第 3 次仍无响应超时 -> 判定 entry_failed 并移除条目
    now += 1 * std.time.ns_per_s;
    count = cache.tick(now, &actions);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(ndp.NdpActionType.entry_failed, actions[0].action_type);
    try testing.expectEqual(@as(u32, 0), cache.count);
}

test "NDP: 上层确认 (Upper-layer Confirmation) 快速拉回 REACHABLE" {
    var cache = try ndp.NdpCache.init(testing.allocator, 16);
    defer cache.deinit();

    var target_ip = [_]u8{0} ** 16;
    target_ip[15] = 0x99;
    const mac = [6]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };

    var now: u64 = 1_000_000_000;
    _ = cache.onReceiveNa(target_ip, mac, false, true, true, now);
    try testing.expectEqual(ndp.NdpState.reachable, cache.entries[0].state);

    // 进入 STALE 并由于发包转入 DELAY
    now += 35 * std.time.ns_per_s;
    _ = cache.lookup(target_ip, now);
    try testing.expectEqual(ndp.NdpState.delay, cache.entries[0].state);

    // 收到 TCP ACK，调用上层确认
    cache.onUpperLayerConfirm(target_ip, now + 100_000_000);
    try testing.expectEqual(ndp.NdpState.reachable, cache.entries[0].state);
    try testing.expect(cache.entries[0].state_timeout_ns > now);
}
