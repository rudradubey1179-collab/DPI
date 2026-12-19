import { DetectionAlert, DissectedPacket } from './types';

export function detectAnomalies(
  packets: DissectedPacket[],
  packetFlowMap: Map<number, string>,
): DetectionAlert[] {
  const alerts: DetectionAlert[] = [];
  const portScanTracker = new Map<string, { ports: Set<number>; pktIds: number[]; firstTs: number }>();
  const dnsVolumeTracker = new Map<string, { count: number; lastPkt: DissectedPacket }>();
  const flaggedMalformed = new Set<number>();
  const flaggedDowngrade = new Set<string>();
  const flaggedHttp = new Set<string>();
  const flaggedXmas = new Set<string>();

  for (const pkt of packets) {
    const flowId = packetFlowMap.get(pkt.id);

    // DPI-101: Malformed or truncated frame
    if (pkt.malformed && !flaggedMalformed.has(pkt.id)) {
      flaggedMalformed.add(pkt.id);
      alerts.push({
        id: `A-101-${pkt.id}`,
        ruleId: 'DPI-101',
        severity: 'critical',
        title: 'Malformed frame header',
        summary: pkt.malformedReason ?? 'Header failed bounds validation',
        timestampMs: pkt.timestampMs,
        flowId,
        packetId: pkt.id,
        srcIp: pkt.srcIp,
        dstIp: pkt.dstIp,
        protocol: pkt.protocol,
      });
    }

    // DPI-201: Horizontal/vertical port scan heuristic (SYN to >= 5 distinct dst ports from same src)
    if (
      pkt.l4Protocol === 'TCP' &&
      pkt.srcIp &&
      pkt.dstPort !== undefined &&
      pkt.tcpFlags?.includes('SYN') &&
      !pkt.tcpFlags?.includes('ACK')
    ) {
      const entry = portScanTracker.get(pkt.srcIp) ?? {
        ports: new Set<number>(),
        pktIds: [],
        firstTs: pkt.timestampMs,
      };
      entry.ports.add(pkt.dstPort);
      entry.pktIds.push(pkt.id);
      portScanTracker.set(pkt.srcIp, entry);
    }

    // DPI-301: Cleartext HTTP usage
    if (pkt.protocol === 'HTTP' && pkt.http && !pkt.http.isResponse && flowId && !flaggedHttp.has(flowId)) {
      flaggedHttp.add(flowId);
      const isSensitivePath = /\/(login|auth|token|admin|api\/key)/i.test(pkt.http.path ?? '');
      alerts.push({
        id: `A-301-${pkt.id}`,
        ruleId: 'DPI-301',
        severity: isSensitivePath ? 'warning' : 'info',
        title: isSensitivePath ? 'Cleartext HTTP on auth path' : 'Cleartext HTTP traffic',
        summary: `${pkt.http.method} ${pkt.http.path}${pkt.http.host ? ` · ${pkt.http.host}` : ''}`,
        timestampMs: pkt.timestampMs,
        flowId,
        packetId: pkt.id,
        srcIp: pkt.srcIp,
        dstIp: pkt.dstIp,
        protocol: 'HTTP',
      });
    }

    // DPI-401: DNS query volume / unusually long label
    if (pkt.protocol === 'DNS' && pkt.dns && !pkt.dns.isResponse && pkt.srcIp) {
      const entry = dnsVolumeTracker.get(pkt.srcIp) ?? { count: 0, lastPkt: pkt };
      entry.count += 1;
      entry.lastPkt = pkt;
      dnsVolumeTracker.set(pkt.srcIp, entry);

      const qName = pkt.dns.queries[0]?.name ?? '';
      if (qName.length >= 44) {
        alerts.push({
          id: `A-402-${pkt.id}`,
          ruleId: 'DPI-402',
          severity: 'warning',
          title: 'Unusually long DNS query',
          summary: `${qName.length} chars · ${qName.slice(0, 36)}…`,
          timestampMs: pkt.timestampMs,
          flowId,
          packetId: pkt.id,
          srcIp: pkt.srcIp,
          dstIp: pkt.dstIp,
          protocol: 'DNS',
        });
      }
    }

    // DPI-501: TLS version downgrade indicator
    if (pkt.protocol === 'TLS' && pkt.tls) {
      const ver = pkt.tls.version;
      const isLegacy = ver === 'SSL 3.0' || ver === 'TLS 1.0' || ver === 'TLS 1.1';
      const dedupeKey = flowId ?? String(pkt.id);
      if (isLegacy && !flaggedDowngrade.has(dedupeKey)) {
        flaggedDowngrade.add(dedupeKey);
        alerts.push({
          id: `A-501-${pkt.id}`,
          ruleId: 'DPI-501',
          severity: 'critical',
          title: 'TLS downgrade indicator',
          summary: `${ver}${pkt.tls.sni ? ` · ${pkt.tls.sni}` : ''}`,
          timestampMs: pkt.timestampMs,
          flowId,
          packetId: pkt.id,
          srcIp: pkt.srcIp,
          dstIp: pkt.dstIp,
          protocol: 'TLS',
        });
      }
    }

    // DPI-601: Abnormal TCP flag combination (SYN+FIN or FIN+PSH+URG)
    if (pkt.l4Protocol === 'TCP' && pkt.tcpFlags) {
      const hasSynFin = pkt.tcpFlags.includes('SYN') && pkt.tcpFlags.includes('FIN');
      const isXmas =
        pkt.tcpFlags.includes('FIN') &&
        pkt.tcpFlags.includes('PSH') &&
        pkt.tcpFlags.includes('URG');
      const key = `${pkt.srcIp}-${pkt.dstIp}`;
      if ((hasSynFin || isXmas) && !flaggedXmas.has(key)) {
        flaggedXmas.add(key);
        alerts.push({
          id: `A-601-${pkt.id}`,
          ruleId: 'DPI-601',
          severity: 'warning',
          title: 'Abnormal TCP flags',
          summary: `[${pkt.tcpFlags.join(', ')}] ${pkt.srcIp ?? '?'} → ${pkt.dstIp ?? '?'}`,
          timestampMs: pkt.timestampMs,
          flowId,
          packetId: pkt.id,
          srcIp: pkt.srcIp,
          dstIp: pkt.dstIp,
          protocol: 'TCP',
        });
      }
    }
  }

  for (const [srcIp, info] of portScanTracker.entries()) {
    if (info.ports.size >= 5) {
      const lastPktId = info.pktIds[info.pktIds.length - 1];
      alerts.push({
        id: `A-201-${srcIp}`,
        ruleId: 'DPI-201',
        severity: 'critical',
        title: 'Port scan pattern',
        summary: `${srcIp} probed ${info.ports.size} distinct TCP ports`,
        timestampMs: info.firstTs,
        flowId: packetFlowMap.get(lastPktId),
        packetId: lastPktId,
        srcIp,
        protocol: 'TCP',
      });
    }
  }

  for (const [srcIp, info] of dnsVolumeTracker.entries()) {
    if (info.count >= 8) {
      alerts.push({
        id: `A-401-${srcIp}`,
        ruleId: 'DPI-401',
        severity: 'info',
        title: 'Elevated DNS query volume',
        summary: `${srcIp} issued ${info.count} DNS queries`,
        timestampMs: info.lastPkt.timestampMs,
        flowId: packetFlowMap.get(info.lastPkt.id),
        packetId: info.lastPkt.id,
        srcIp,
        protocol: 'DNS',
      });
    }
  }

  const order = { critical: 0, warning: 1, info: 2 };
  alerts.sort((a, b) => order[a.severity] - order[b.severity] || b.timestampMs - a.timestampMs);
  return alerts;
}
