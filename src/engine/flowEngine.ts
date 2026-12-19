import { getProtocolRank } from './dissector';
import {
  DetectionAlert,
  DissectedPacket,
  FlowRecord,
  ProtocolName,
  ProtocolStat,
  TcpState,
} from './types';

function makeBidirectionalKey(pkt: DissectedPacket): { key: string; flipped: boolean } {
  const ipA = pkt.srcIp ?? pkt.srcMac ?? 'unknown';
  const ipB = pkt.dstIp ?? pkt.dstMac ?? 'unknown';
  const portA = pkt.srcPort ?? 0;
  const portB = pkt.dstPort ?? 0;
  const transport = pkt.l4Protocol ?? pkt.protocol;
  const sideA = `${ipA}:${portA}`;
  const sideB = `${ipB}:${portB}`;
  if (sideA <= sideB) {
    return { key: `${transport}|${sideA}|${sideB}`, flipped: false };
  }
  return { key: `${transport}|${sideB}|${sideA}`, flipped: true };
}

function advanceTcpState(current: TcpState, flags: string[] | undefined): TcpState {
  if (!flags) return current;
  const hasSyn = flags.includes('SYN');
  const hasAck = flags.includes('ACK');
  const hasFin = flags.includes('FIN');
  const hasRst = flags.includes('RST');
  if (hasRst) return 'RESET';
  if (hasFin && hasAck) return current === 'FIN_WAIT' ? 'CLOSED' : 'FIN_WAIT';
  if (hasFin) return 'FIN_WAIT';
  if (hasSyn && hasAck) return 'SYN_ACK';
  if (hasSyn && current === 'ACTIVE') return 'SYN_SENT';
  if (hasAck && (current === 'SYN_ACK' || current === 'SYN_SENT')) return 'ESTABLISHED';
  return current;
}

export function buildFlows(
  packets: DissectedPacket[],
  alerts: DetectionAlert[] = [],
): { flows: FlowRecord[]; packetFlowMap: Map<number, string> } {
  const flowMap = new Map<string, FlowRecord>();
  const keyToId = new Map<string, string>();
  const packetFlowMap = new Map<number, string>();
  let seq = 1;

  for (const pkt of packets) {
    const { key } = makeBidirectionalKey(pkt);
    let flow = flowMap.get(key);
    if (!flow) {
      const id = `F-${String(seq++).padStart(4, '0')}`;
      keyToId.set(key, id);
      const isTcp = pkt.l4Protocol === 'TCP';
      flow = {
        id,
        srcIp: pkt.srcIp ?? pkt.srcMac ?? '0.0.0.0',
        dstIp: pkt.dstIp ?? pkt.dstMac ?? '0.0.0.0',
        srcPort: pkt.srcPort ?? 0,
        dstPort: pkt.dstPort ?? 0,
        transport: pkt.l4Protocol ?? pkt.protocol,
        protocol: pkt.protocol,
        interfaceName: pkt.interfaceName,
        packets: 0,
        bytes: 0,
        firstSeenMs: pkt.timestampMs,
        lastSeenMs: pkt.timestampMs,
        durationMs: 0,
        tcpState: isTcp ? 'ACTIVE' : 'STATELESS',
        packetIds: [],
        alertCount: 0,
      };
      flowMap.set(key, flow);
    }

    flow.packets += 1;
    flow.bytes += pkt.originalLength;
    flow.firstSeenMs = Math.min(flow.firstSeenMs, pkt.timestampMs);
    flow.lastSeenMs = Math.max(flow.lastSeenMs, pkt.timestampMs);
    flow.durationMs = Math.max(0, flow.lastSeenMs - flow.firstSeenMs);
    flow.packetIds.push(pkt.id);

    // Promote L7 protocol over bare TCP/UDP
    if (getProtocolRank(pkt.protocol) < getProtocolRank(flow.protocol)) {
      flow.protocol = pkt.protocol;
    }

    if (pkt.l4Protocol === 'TCP') {
      flow.tcpState = advanceTcpState(flow.tcpState, pkt.tcpFlags);
    }
    if (pkt.tls?.sni && !flow.sni) flow.sni = pkt.tls.sni;
    if (pkt.tls?.ja3 && !flow.ja3) flow.ja3 = pkt.tls.ja3;
    if (pkt.dns?.queries[0]?.name && !flow.dnsQuery) flow.dnsQuery = pkt.dns.queries[0].name;
    if (pkt.http?.host && !flow.httpHost) flow.httpHost = pkt.http.host;

    packetFlowMap.set(pkt.id, flow.id);
  }

  const flows = Array.from(flowMap.values());
  if (alerts.length > 0) {
    const byId = new Map(flows.map((f) => [f.id, f]));
    for (const alert of alerts) {
      if (alert.flowId) {
        const f = byId.get(alert.flowId);
        if (f) f.alertCount += 1;
      }
    }
  }

  flows.sort((a, b) => b.bytes - a.bytes);
  return { flows, packetFlowMap };
}

export function computeProtocolStats(packets: DissectedPacket[]): ProtocolStat[] {
  if (packets.length === 0) return [];
  const counts = new Map<ProtocolName, { packets: number; bytes: number }>();
  for (const pkt of packets) {
    const entry = counts.get(pkt.protocol) ?? { packets: 0, bytes: 0 };
    entry.packets += 1;
    entry.bytes += pkt.originalLength;
    counts.set(pkt.protocol, entry);
  }
  const total = packets.length;
  return Array.from(counts.entries())
    .map(([protocol, data]) => ({
      protocol,
      packets: data.packets,
      bytes: data.bytes,
      percentage: (data.packets / total) * 100,
    }))
    .sort((a, b) => b.packets - a.packets);
}
