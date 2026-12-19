import { dissectPacket } from './dissector';
import { DissectedPacket } from './types';

/**
 * Test-only deterministic binary frame builder using strictly RFC 5737 (IPv4),
 * RFC 3849 (IPv6), locally-administered MACs (02:00:00:xx:xx:xx),
 * and RFC 2606 example.com domains.
 *
 * NOT imported by the production application UI.
 */

function macBytes(mac: string): Uint8Array {
  return new Uint8Array(mac.split(':').map((h) => parseInt(h, 16)));
}

function ipv4Bytes(ip: string): Uint8Array {
  return new Uint8Array(ip.split('.').map((o) => Number(o)));
}

function ipv6Bytes(groups: number[]): Uint8Array {
  const out = new Uint8Array(16);
  const view = new DataView(out.buffer);
  groups.forEach((g, i) => view.setUint16(i * 2, g, false));
  return out;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function ethHeader(srcMac: string, dstMac: string, etherType: number, vlanId?: number): Uint8Array {
  const parts = [macBytes(dstMac), macBytes(srcMac)];
  if (vlanId !== undefined) {
    const vlan = new Uint8Array(4);
    const vv = new DataView(vlan.buffer);
    vv.setUint16(0, 0x8100, false);
    vv.setUint16(2, vlanId & 0x0fff, false);
    parts.push(vlan);
  }
  const et = new Uint8Array(2);
  new DataView(et.buffer).setUint16(0, etherType, false);
  parts.push(et);
  return concatBytes(...parts);
}

function buildIpv4Packet(srcIp: string, dstIp: string, proto: number, payload: Uint8Array, ttl = 64): Uint8Array {
  const hdr = new Uint8Array(20);
  const view = new DataView(hdr.buffer);
  hdr[0] = 0x45;
  view.setUint16(2, 20 + payload.length, false);
  hdr[8] = ttl;
  hdr[9] = proto;
  hdr.set(ipv4Bytes(srcIp), 12);
  hdr.set(ipv4Bytes(dstIp), 16);
  return concatBytes(hdr, payload);
}

function buildIpv6Packet(src: number[], dst: number[], nextHeader: number, payload: Uint8Array): Uint8Array {
  const hdr = new Uint8Array(40);
  const view = new DataView(hdr.buffer);
  view.setUint32(0, 0x60000000, false);
  view.setUint16(4, payload.length, false);
  hdr[6] = nextHeader;
  hdr[7] = 64;
  hdr.set(ipv6Bytes(src), 8);
  hdr.set(ipv6Bytes(dst), 24);
  return concatBytes(hdr, payload);
}

function buildTcpSegment(
  srcPort: number,
  dstPort: number,
  seq: number,
  ack: number,
  flags: number,
  payload: Uint8Array = new Uint8Array(0),
  win = 65535,
): Uint8Array {
  const hdr = new Uint8Array(20);
  const view = new DataView(hdr.buffer);
  view.setUint16(0, srcPort, false);
  view.setUint16(2, dstPort, false);
  view.setUint32(4, seq, false);
  view.setUint32(8, ack, false);
  hdr[12] = 0x50;
  hdr[13] = flags;
  view.setUint16(14, win, false);
  return concatBytes(hdr, payload);
}

function buildUdpDatagram(srcPort: number, dstPort: number, payload: Uint8Array): Uint8Array {
  const hdr = new Uint8Array(8);
  const view = new DataView(hdr.buffer);
  view.setUint16(0, srcPort, false);
  view.setUint16(2, dstPort, false);
  view.setUint16(4, 8 + payload.length, false);
  return concatBytes(hdr, payload);
}

function encodeDnsName(domain: string): Uint8Array {
  const parts = domain.split('.').filter(Boolean);
  const chunks: Uint8Array[] = [];
  for (const label of parts) {
    const enc = new TextEncoder().encode(label);
    chunks.push(new Uint8Array([enc.length]), enc);
  }
  chunks.push(new Uint8Array([0]));
  return concatBytes(...chunks);
}

function buildDnsPayload(txId: number, domain: string, qtype: number, isResponse: boolean, answerIp?: string): Uint8Array {
  const hdr = new Uint8Array(12);
  const view = new DataView(hdr.buffer);
  view.setUint16(0, txId, false);
  view.setUint16(2, isResponse ? 0x8180 : 0x0100, false);
  view.setUint16(4, 1, false);
  view.setUint16(6, isResponse && answerIp ? 1 : 0, false);

  const qTail = new Uint8Array(4);
  const qv = new DataView(qTail.buffer);
  qv.setUint16(0, qtype, false);
  qv.setUint16(2, 1, false);
  const question = concatBytes(encodeDnsName(domain), qTail);

  if (!isResponse || !answerIp) {
    return concatBytes(hdr, question);
  }
  const ans = new Uint8Array(16);
  const av = new DataView(ans.buffer);
  av.setUint16(0, 0xc00c, false);
  av.setUint16(2, 1, false);
  av.setUint16(4, 1, false);
  av.setUint32(6, 300, false);
  av.setUint16(10, 4, false);
  ans.set(ipv4Bytes(answerIp), 12);
  return concatBytes(hdr, question, ans);
}

function buildTlsClientHello(
  sni: string,
  version: number,
  ciphers: number[],
  alpn: string[],
  supportedVersions?: number[],
): Uint8Array {
  const sniBytes = new TextEncoder().encode(sni);
  const sniExtBody = new Uint8Array(5 + sniBytes.length);
  const sv = new DataView(sniExtBody.buffer);
  sv.setUint16(0, 3 + sniBytes.length, false);
  sniExtBody[2] = 0;
  sv.setUint16(3, sniBytes.length, false);
  sniExtBody.set(sniBytes, 5);

  const sniExt = new Uint8Array(4 + sniExtBody.length);
  const sev = new DataView(sniExt.buffer);
  sev.setUint16(0, 0, false);
  sev.setUint16(2, sniExtBody.length, false);
  sniExt.set(sniExtBody, 4);

  const extParts: Uint8Array[] = [sniExt];

  if (alpn.length > 0) {
    const alpnItems = concatBytes(
      ...alpn.map((p) => {
        const b = new TextEncoder().encode(p);
        return concatBytes(new Uint8Array([b.length]), b);
      }),
    );
    const alpnExt = new Uint8Array(6 + alpnItems.length);
    const av = new DataView(alpnExt.buffer);
    av.setUint16(0, 16, false);
    av.setUint16(2, 2 + alpnItems.length, false);
    av.setUint16(4, alpnItems.length, false);
    alpnExt.set(alpnItems, 6);
    extParts.push(alpnExt);
  }

  const sgExt = new Uint8Array([0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
  extParts.push(sgExt);

  if (supportedVersions && supportedVersions.length > 0) {
    const body = new Uint8Array(1 + supportedVersions.length * 2);
    body[0] = supportedVersions.length * 2;
    const bv = new DataView(body.buffer);
    supportedVersions.forEach((v, idx) => bv.setUint16(1 + idx * 2, v, false));
    const svExt = new Uint8Array(4 + body.length);
    const svv = new DataView(svExt.buffer);
    svv.setUint16(0, 43, false);
    svv.setUint16(2, body.length, false);
    svExt.set(body, 4);
    extParts.push(svExt);
  }

  const exts = concatBytes(...extParts);
  const cipherBuf = new Uint8Array(2 + ciphers.length * 2);
  const cv = new DataView(cipherBuf.buffer);
  cv.setUint16(0, ciphers.length * 2, false);
  ciphers.forEach((c, idx) => cv.setUint16(2 + idx * 2, c, false));

  const random = new Uint8Array(32).fill(0x42);
  const verBuf = new Uint8Array(2);
  new DataView(verBuf.buffer).setUint16(0, version, false);
  const extLenBuf = new Uint8Array(2);
  new DataView(extLenBuf.buffer).setUint16(0, exts.length, false);

  const hsBody = concatBytes(
    verBuf,
    random,
    new Uint8Array([0]),
    cipherBuf,
    new Uint8Array([1, 0]),
    extLenBuf,
    exts,
  );

  const hsHdr = new Uint8Array(4);
  hsHdr[0] = 1;
  hsHdr[1] = (hsBody.length >> 16) & 0xff;
  hsHdr[2] = (hsBody.length >> 8) & 0xff;
  hsHdr[3] = hsBody.length & 0xff;

  const rec = concatBytes(hsHdr, hsBody);
  const recHdr = new Uint8Array(5);
  const rv = new DataView(recHdr.buffer);
  recHdr[0] = 22;
  rv.setUint16(1, 0x0301, false);
  rv.setUint16(3, rec.length, false);
  return concatBytes(recHdr, rec);
}

function buildTlsServerHello(version: number, cipher: number, negotiated?: number): Uint8Array {
  const verBuf = new Uint8Array(2);
  new DataView(verBuf.buffer).setUint16(0, version, false);
  const random = new Uint8Array(32).fill(0x7a);
  const tail = new Uint8Array(3);
  const tv = new DataView(tail.buffer);
  tv.setUint16(0, cipher, false);
  tail[2] = 0;

  let ext = new Uint8Array(0);
  if (negotiated) {
    ext = new Uint8Array([0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, (negotiated >> 8) & 0xff, negotiated & 0xff]);
  }
  const body = concatBytes(verBuf, random, new Uint8Array([0]), tail, ext);
  const hsHdr = new Uint8Array([2, (body.length >> 16) & 0xff, (body.length >> 8) & 0xff, body.length & 0xff]);
  const rec = concatBytes(hsHdr, body);
  const recHdr = new Uint8Array(5);
  const rv = new DataView(recHdr.buffer);
  recHdr[0] = 22;
  rv.setUint16(1, 0x0303, false);
  rv.setUint16(3, rec.length, false);
  return concatBytes(recHdr, rec);
}

function buildTlsAppData(len: number): Uint8Array {
  const rec = new Uint8Array(5 + len);
  const rv = new DataView(rec.buffer);
  rec[0] = 23;
  rv.setUint16(1, 0x0303, false);
  rv.setUint16(3, len, false);
  for (let i = 0; i < len; i++) rec[5 + i] = (i * 37 + 13) & 0xff;
  return rec;
}

function buildQuicInitial(): Uint8Array {
  const pkt = new Uint8Array(48);
  const view = new DataView(pkt.buffer);
  pkt[0] = 0xc3;
  view.setUint32(1, 0x00000001, false);
  pkt[5] = 8;
  for (let i = 0; i < 8; i++) pkt[6 + i] = 0xa0 + i;
  pkt[14] = 8;
  for (let i = 0; i < 8; i++) pkt[15 + i] = 0xb0 + i;
  return pkt;
}

function buildDhcpAck(assignedIp: string, serverIp: string): Uint8Array {
  const pkt = new Uint8Array(256);
  const view = new DataView(pkt.buffer);
  pkt[0] = 2;
  pkt[1] = 1;
  pkt[2] = 6;
  view.setUint32(4, 0x3903f326, false);
  pkt.set(ipv4Bytes(assignedIp), 16);
  view.setUint32(236, 0x63825363, false);
  pkt[240] = 53; pkt[241] = 1; pkt[242] = 5;
  pkt[243] = 54; pkt[244] = 4; pkt.set(ipv4Bytes(serverIp), 245);
  pkt[249] = 255;
  return pkt;
}

function buildNtpPacket(mode: number, stratum: number): Uint8Array {
  const pkt = new Uint8Array(48);
  pkt[0] = (4 << 3) | mode;
  pkt[1] = stratum;
  return pkt;
}

function buildIcmpEcho(type: number, seq: number): Uint8Array {
  const pkt = new Uint8Array(12);
  const view = new DataView(pkt.buffer);
  pkt[0] = type;
  pkt[1] = 0;
  view.setUint16(4, 0x0001, false);
  view.setUint16(6, seq, false);
  return pkt;
}

function buildArpFrame(srcMac: string, spa: string, tpa: string, op: number): Uint8Array {
  const eth = ethHeader(srcMac, op === 1 ? 'ff:ff:ff:ff:ff:ff' : '02:00:00:00:00:01', 0x0806);
  const arp = new Uint8Array(28);
  const av = new DataView(arp.buffer);
  av.setUint16(0, 1, false);
  av.setUint16(2, 0x0800, false);
  arp[4] = 6;
  arp[5] = 4;
  av.setUint16(6, op, false);
  arp.set(macBytes(srcMac), 8);
  arp.set(ipv4Bytes(spa), 14);
  arp.set(ipv4Bytes(tpa), 24);
  return concatBytes(eth, arp);
}

export function buildTestFixturePackets(
  baseTimestampMs = Date.UTC(2026, 0, 1, 0, 0, 0, 0),
): DissectedPacket[] {
  const frames: Array<{ dt: number; iface: string; raw: Uint8Array }> = [];
  const clientMac = '02:00:00:00:00:10';
  const gwMac = '02:00:00:00:00:01';
  const clientIp = '192.0.2.14';
  const dnsIp = '198.51.100.53';
  const apiIp = '198.51.100.24';
  const cdnIp = '203.0.113.80';
  const legacyIp = '203.0.113.45';
  const scannerIp = '192.0.2.99';
  const targetIp = '198.51.100.12';
  const dhcpIp = '192.0.2.1';
  const ntpIp = '203.0.113.123';

  const push = (dt: number, raw: Uint8Array, iface = 'if0') => {
    frames.push({ dt, iface, raw });
  };

  push(0, buildArpFrame(clientMac, clientIp, dhcpIp, 1));
  push(8, buildArpFrame(gwMac, dhcpIp, clientIp, 2));
  push(40, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(dhcpIp, clientIp, 17, buildUdpDatagram(67, 68, buildDhcpAck(clientIp, dhcpIp)))));
  push(95, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, dnsIp, 17, buildUdpDatagram(51234, 53, buildDnsPayload(0x1041, 'api.example.com', 1, false)))));
  push(118, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(dnsIp, clientIp, 17, buildUdpDatagram(53, 51234, buildDnsPayload(0x1041, 'api.example.com', 1, true, apiIp)))));
  push(145, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, dnsIp, 17, buildUdpDatagram(51235, 53, buildDnsPayload(0x1042, 'cdn.example.com', 1, false)))));
  push(166, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(dnsIp, clientIp, 17, buildUdpDatagram(53, 51235, buildDnsPayload(0x1042, 'cdn.example.com', 1, true, cdnIp)))));
  push(205, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, dnsIp, 17, buildUdpDatagram(51236, 53, buildDnsPayload(0x1043, 'long-label-test-segment-000111222333444.sub.example.com', 16, false)))));

  push(240, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, apiIp, 6, buildTcpSegment(54102, 443, 1000, 0, 0x02))));
  push(262, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(apiIp, clientIp, 6, buildTcpSegment(443, 54102, 2000, 1001, 0x12))));
  push(274, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, apiIp, 6, buildTcpSegment(54102, 443, 1001, 2001, 0x10))));
  push(290, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, apiIp, 6, buildTcpSegment(54102, 443, 1001, 2001, 0x18, buildTlsClientHello('api.example.com', 0x0303, [0x1301, 0x1302, 0x1303, 0xc02b], ['h2', 'http/1.1'], [0x0304, 0x0303])))));
  push(320, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(apiIp, clientIp, 6, buildTcpSegment(443, 54102, 2001, 1120, 0x18, buildTlsServerHello(0x0303, 0x1301, 0x0304)))));
  push(348, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, apiIp, 6, buildTcpSegment(54102, 443, 1120, 2080, 0x18, buildTlsAppData(180)))));
  push(380, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(apiIp, clientIp, 6, buildTcpSegment(443, 54102, 2080, 1300, 0x18, buildTlsAppData(420)))));
  push(420, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, apiIp, 6, buildTcpSegment(54102, 443, 1300, 2500, 0x11))));
  push(442, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(apiIp, clientIp, 6, buildTcpSegment(443, 54102, 2500, 1301, 0x11))));

  push(490, concatBytes(ethHeader(clientMac, gwMac, 0x0800, 20), buildIpv4Packet(clientIp, cdnIp, 17, buildUdpDatagram(58900, 443, buildQuicInitial()))), 'vlan20');
  push(525, concatBytes(ethHeader(gwMac, clientMac, 0x0800, 20), buildIpv4Packet(cdnIp, clientIp, 17, buildUdpDatagram(443, 58900, buildQuicInitial()))), 'vlan20');

  const httpReq = new TextEncoder().encode('POST /auth/login HTTP/1.1\r\nHost: legacy.example.com\r\nContent-Type: application/json\r\nContent-Length: 18\r\n\r\n{"user":"test-01"}');
  const httpRes = new TextEncoder().encode('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{"status":"ok"}');
  push(590, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, legacyIp, 6, buildTcpSegment(55100, 80, 500, 0, 0x02))));
  push(610, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(legacyIp, clientIp, 6, buildTcpSegment(80, 55100, 900, 501, 0x12))));
  push(625, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, legacyIp, 6, buildTcpSegment(55100, 80, 501, 901, 0x18, httpReq))));
  push(655, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(legacyIp, clientIp, 6, buildTcpSegment(80, 55100, 901, 640, 0x18, httpRes))));

  push(720, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, legacyIp, 6, buildTcpSegment(55210, 443, 800, 0, 0x02))));
  push(735, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(legacyIp, clientIp, 6, buildTcpSegment(443, 55210, 1200, 801, 0x12))));
  push(760, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, legacyIp, 6, buildTcpSegment(55210, 443, 801, 1201, 0x18, buildTlsClientHello('compat.example.com', 0x0302, [0x002f, 0x0035, 0x000a], ['http/1.1'])))));
  push(782, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(legacyIp, clientIp, 6, buildTcpSegment(443, 55210, 1201, 900, 0x18, buildTlsServerHello(0x0302, 0x002f)))));

  const src6 = [0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0010];
  const dst6 = [0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0020];
  push(830, concatBytes(ethHeader(clientMac, gwMac, 0x86dd), buildIpv6Packet(src6, dst6, 58, buildIcmpEcho(128, 1))));
  push(852, concatBytes(ethHeader(gwMac, clientMac, 0x86dd), buildIpv6Packet(dst6, src6, 58, buildIcmpEcho(129, 1))));

  push(900, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, ntpIp, 17, buildUdpDatagram(51900, 123, buildNtpPacket(3, 0)))));
  push(924, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet(ntpIp, clientIp, 17, buildUdpDatagram(123, 51900, buildNtpPacket(4, 2)))));

  push(980, concatBytes(ethHeader(clientMac, gwMac, 0x0800), buildIpv4Packet(clientIp, '203.0.113.1', 1, buildIcmpEcho(8, 1))));
  push(994, concatBytes(ethHeader(gwMac, clientMac, 0x0800), buildIpv4Packet('203.0.113.1', clientIp, 1, buildIcmpEcho(0, 1))));

  const scanPorts = [21, 22, 23, 25, 80, 443, 3389];
  scanPorts.forEach((port, idx) => {
    push(1050 + idx * 14, concatBytes(ethHeader('02:00:00:00:00:99', gwMac, 0x0800), buildIpv4Packet(scannerIp, targetIp, 6, buildTcpSegment(49000 + idx, port, 100 + idx, 0, 0x02))), 'if1');
    push(1058 + idx * 14, concatBytes(ethHeader(gwMac, '02:00:00:00:00:99', 0x0800), buildIpv4Packet(targetIp, scannerIp, 6, buildTcpSegment(port, 49000 + idx, 0, 101 + idx, 0x14))), 'if1');
  });

  push(1210, concatBytes(ethHeader('02:00:00:00:00:99', gwMac, 0x0800), buildIpv4Packet(scannerIp, targetIp, 6, buildTcpSegment(49500, 8080, 900, 0, 0x29))), 'if1');
  push(1280, new Uint8Array([0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00]), 'if1');

  return frames.map((f, idx) =>
    dissectPacket({
      id: idx + 1,
      timestampMs: baseTimestampMs + f.dt,
      originalLength: f.raw.length,
      interfaceName: f.iface,
      raw: f.raw,
    }),
  );
}
