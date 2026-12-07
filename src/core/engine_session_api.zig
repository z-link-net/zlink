/// Engine 会话公开 API 实现下沉
/// Engine session public API implementation extraction
///
/// 说明：
/// - 该模块承载 Engine 的会话/发送/接收/关闭相关实现体
/// - Engine 结构体中的 pub fn 仅保留薄封装（wrapper）
/// - 通过 `self: anytype` 避免 engine.zig 与本文件的循环依赖
const handles = @import("handles.zig");
const event_mod = @import("event.zig");

pub const ConnHandle = handles.ConnHandle;
pub const ListenerHandle = handles.ListenerHandle;
pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const TxFrameMeta = event_mod.TxFrameMeta;

const open_mod = @import("engine_session_open.zig");
const send_mod = @import("engine_session_send.zig");
const lifecycle_mod = @import("engine_session_lifecycle.zig");
const tx_mod = @import("engine_session_tx.zig");
const event_api = @import("engine_session_event.zig");
const shared_mod = @import("engine_session_shared.zig");

pub const openUdp = open_mod.openUdp;
pub const openUdp6 = open_mod.openUdp6;
pub const listen = open_mod.listen;
pub const listen6 = open_mod.listen6;
pub const createAcceptedTcp = open_mod.createAcceptedTcp;
pub const setTcpRecvNext = open_mod.setTcpRecvNext;
pub const queuePendingAccept = open_mod.queuePendingAccept;
pub const queuePendingAcceptAndNotify = open_mod.queuePendingAcceptAndNotify;
pub const hasPendingAccept = open_mod.hasPendingAccept;
pub const accept = open_mod.accept;
pub const connect = open_mod.connect;
pub const connect6 = open_mod.connect6;

pub const sendBuf = send_mod.sendBuf;
pub const send = send_mod.send;
pub const sendExternal = send_mod.sendExternal;
pub const udpNextHop = send_mod.udpNextHop;
pub const sendTo = send_mod.sendTo;
pub const sendTo6 = send_mod.sendTo6;
pub const recvPacket = send_mod.recvPacket;
pub const recvBatch = send_mod.recvBatch;
pub const releaseRxPacket = send_mod.releaseRxPacket;

pub const deinitEngine = lifecycle_mod.deinitEngine;
pub const handleRawTimerEvent = lifecycle_mod.handleRawTimerEvent;
pub const close = lifecycle_mod.close;
pub const abort = lifecycle_mod.abort;
pub const getSockOpt = lifecycle_mod.getSockOpt;
pub const setSockOpt = lifecycle_mod.setSockOpt;
pub const getSockName = lifecycle_mod.getSockName;
pub const getPeerName = lifecycle_mod.getPeerName;
pub const getTcpState = lifecycle_mod.getTcpState;

pub const queueTxFrameWithSession = tx_mod.queueTxFrameWithSession;
pub const queueTxFrame = tx_mod.queueTxFrame;
pub const setPendingTx = tx_mod.setPendingTx;

pub const pushEvent = event_api.pushEvent;

pub const countActiveNonListenerSessions = shared_mod.countActiveNonListenerSessions;
pub const countActiveTcpConnections = shared_mod.countActiveTcpConnections;
pub const sessionL3Proto = shared_mod.sessionL3Proto;
pub const sessionL4Proto = shared_mod.sessionL4Proto;
pub const clearPartialRxSlot = shared_mod.clearPartialRxSlot;
pub const releaseSessionTcpBuffers = shared_mod.releaseSessionTcpBuffers;
pub const closeTimedOutTcpSession = shared_mod.closeTimedOutTcpSession;
pub const drainRing = shared_mod.drainRing;

test {
    _ = @import("engine_session_event.zig");
}
