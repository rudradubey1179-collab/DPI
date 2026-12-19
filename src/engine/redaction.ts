import { fnv1aHex } from './hash';
import {
  DetectionAlert,
  DissectedPacket,
  FlowRecord,
  RedactionOptions,
} from './types';

export function redactIp(ip: string | undefined, mode: RedactionOptions['ipMode']): string {
  if (!ip) return '—';
  if (mode === 'none') return ip;
  if (mode === 'hash') {
    return `ip-${fnv1aHex(ip)}`;
  }
  // Prefix masking
  if (ip.includes(':')) {
    const parts = ip.split(':').filter((p, idx) => idx < 3 || p !== '');
    return `${parts.slice(0, 3).join(':')}::/48`;
  }
  const octets = ip.split('.');
  if (octets.length === 4) {
    return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
  }
  return ip;
}

export function redactMac(mac: string | undefined, zeroMac: boolean): string {
  if (!mac) return '—';
  return zeroMac ? '00:00:00:00:00:00' : mac;
}

export function getDisplayBytes(
  packet: DissectedPacket,
  stripPayload: boolean,
): Uint8Array {
  if (!stripPayload || packet.payloadOffset >= packet.raw.length) {
    return packet.raw;
  }
  const copy = new Uint8Array(packet.raw.length);
  copy.set(packet.raw.slice(0, packet.payloadOffset), 0);
  // Remainder stays zeroed
  return copy;
}

function escapeCsvCell(value: string | number | undefined): string {
  const str = value === undefined ? '' : String(value);
  const formulaSafe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(formulaSafe)) {
    return `"${formulaSafe.replace(/"/g, '""')}"`;
  }
  return formulaSafe;
}

export function exportSanitizedJson(
  packets: DissectedPacket[],
  flows: FlowRecord[],
  alerts: DetectionAlert[],
  redaction: RedactionOptions,
): string {
  const payload = {
    schema: 'dpi-analyzer.export.v1',
    redaction,
    summary: {
      packets: packets.length,
      flows: flows.length,
      alerts: alerts.length,
      bytes: packets.reduce((sum, p) => sum + p.originalLength, 0),
    },
    flows: flows.map((f) => ({
      id: f.id,
      srcIp: redactIp(f.srcIp, redaction.ipMode),
      dstIp: redactIp(f.dstIp, redaction.ipMode),
      srcPort: f.srcPort,
      dstPort: f.dstPort,
      transport: f.transport,
      protocol: f.protocol,
      packets: f.packets,
      bytes: f.bytes,
      durationMs: Math.round(f.durationMs),
      tcpState: f.tcpState,
      sni: f.sni,
      dnsQuery: f.dnsQuery,
      ja3: f.ja3,
    })),
    alerts: alerts.map((a) => ({
      ruleId: a.ruleId,
      severity: a.severity,
      title: a.title,
      summary: a.summary,
      timestampMs: a.timestampMs,
      flowId: a.flowId,
      srcIp: a.srcIp ? redactIp(a.srcIp, redaction.ipMode) : undefined,
      dstIp: a.dstIp ? redactIp(a.dstIp, redaction.ipMode) : undefined,
    })),
    packets: packets.map((p) => ({
      id: p.id,
      timestampMs: p.timestampMs,
      protocol: p.protocol,
      interfaceName: p.interfaceName,
      length: p.originalLength,
      srcMac: p.srcMac ? redactMac(p.srcMac, redaction.zeroMac) : undefined,
      dstMac: p.dstMac ? redactMac(p.dstMac, redaction.zeroMac) : undefined,
      srcIp: p.srcIp ? redactIp(p.srcIp, redaction.ipMode) : undefined,
      dstIp: p.dstIp ? redactIp(p.dstIp, redaction.ipMode) : undefined,
      srcPort: p.srcPort,
      dstPort: p.dstPort,
      info: redaction.stripPayload ? `${p.protocol} metadata stripped` : p.info,
      payloadStripped: redaction.stripPayload,
    })),
  };
  return JSON.stringify(payload, null, 2);
}

export function exportSanitizedCsv(
  flows: FlowRecord[],
  redaction: RedactionOptions,
): string {
  const header = [
    'flow_id',
    'protocol',
    'transport',
    'src_ip',
    'src_port',
    'dst_ip',
    'dst_port',
    'packets',
    'bytes',
    'duration_ms',
    'tcp_state',
    'metadata',
  ].join(',');

  const rows = flows.map((f) => {
    const meta = f.sni ?? f.dnsQuery ?? f.httpHost ?? '';
    return [
      f.id,
      f.protocol,
      f.transport,
      redactIp(f.srcIp, redaction.ipMode),
      f.srcPort,
      redactIp(f.dstIp, redaction.ipMode),
      f.dstPort,
      f.packets,
      f.bytes,
      Math.round(f.durationMs),
      f.tcpState,
      redaction.stripPayload ? '' : meta,
    ]
      .map(escapeCsvCell)
      .join(',');
  });

  return [header, ...rows].join('\n');
}
