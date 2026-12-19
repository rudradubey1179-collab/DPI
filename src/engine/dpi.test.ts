import test from 'node:test';
import assert from 'node:assert/strict';
import { compileBpfFilter } from './bpf';
import { detectAnomalies } from './detector';
import { dissectPacket } from './dissector';
import { buildFlows, computeProtocolStats } from './flowEngine';
import { md5Hex } from './hash';
import { encodePcapFile, parseCaptureFile } from './pcapParser';
import {
  exportSanitizedCsv,
  exportSanitizedJson,
  getDisplayBytes,
  redactIp,
  redactMac,
} from './redaction';
import { buildTestFixturePackets } from './testFixtures';

test('md5Hex matches RFC 1321 test vectors', () => {
  assert.equal(md5Hex(''), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(md5Hex('abc'), '900150983cd24fb0d6963f7d28e17f72');
});

test('test fixture dissects L2-L7 protocols and detects expected anomalies', () => {
  const packets = buildTestFixturePackets();
  assert.ok(packets.length >= 35, `Expected >= 35 packets, got ${packets.length}`);

  const protos = new Set(packets.map((p) => p.protocol));
  for (const expected of ['ARP', 'DHCP', 'DNS', 'TLS', 'QUIC', 'HTTP', 'ICMP', 'ICMPv6', 'NTP', 'TCP', 'Malformed']) {
    assert.ok(protos.has(expected as never), `Missing protocol ${expected}`);
  }

  const tls13 = packets.find((p) => p.tls?.sni === 'api.example.com');
  assert.ok(tls13, 'Expected TLS ClientHello with SNI api.example.com');
  assert.equal(tls13.tls?.version, 'TLS 1.3');
  assert.deepEqual(tls13.tls?.alpn, ['h2', 'http/1.1']);
  assert.equal(tls13.tls?.ja3?.length, 32);

  const vlanPkt = packets.find((p) => p.vlanId === 20);
  assert.ok(vlanPkt, 'Expected VLAN 802.1Q tagged packet');
  assert.equal(vlanPkt.protocol, 'QUIC');

  const { flows, packetFlowMap } = buildFlows(packets);
  assert.ok(flows.length >= 8);
  const apiFlow = flows.find((f) => f.sni === 'api.example.com');
  assert.ok(apiFlow);
  assert.equal(apiFlow.tcpState, 'CLOSED');

  const alerts = detectAnomalies(packets, packetFlowMap);
  const ruleIds = new Set(alerts.map((a) => a.ruleId));
  assert.ok(ruleIds.has('DPI-101'), 'Expected malformed frame alert');
  assert.ok(ruleIds.has('DPI-201'), 'Expected port scan alert');
  assert.ok(ruleIds.has('DPI-301'), 'Expected cleartext HTTP alert');
  assert.ok(ruleIds.has('DPI-402'), 'Expected long DNS query alert');
  assert.ok(ruleIds.has('DPI-501'), 'Expected TLS downgrade alert');
  assert.ok(ruleIds.has('DPI-601'), 'Expected abnormal TCP flag alert');

  const stats = computeProtocolStats(packets);
  const pctSum = stats.reduce((s, item) => s + item.percentage, 0);
  assert.ok(Math.abs(pctSum - 100) < 0.01);
});

test('PCAP encode and parse roundtrip preserves frame count and metadata', () => {
  const packets = buildTestFixturePackets().slice(0, 12);
  const rawPcap = encodePcapFile(
    packets.map((p) => ({ timestampMs: p.timestampMs, raw: p.raw })),
  );
  const ab = rawPcap.buffer.slice(rawPcap.byteOffset, rawPcap.byteOffset + rawPcap.byteLength) as ArrayBuffer;
  const parsed = parseCaptureFile(ab, 'file0');
  assert.equal(parsed.error, undefined);
  assert.equal(parsed.format, 'pcap');
  assert.equal(parsed.packets.length, 12);
  assert.equal(parsed.packets[0].protocol, packets[0].protocol);
});

test('PCAP parser and dissector fail gracefully on truncated/corrupt input', () => {
  const bad = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
  const res = parseCaptureFile(bad.buffer);
  assert.ok(res.error);
  assert.equal(res.packets.length, 0);

  const tinyFrame = dissectPacket({
    id: 99,
    timestampMs: 0,
    originalLength: 4,
    interfaceName: 'en0',
    raw: new Uint8Array([1, 2, 3, 4]),
  });
  assert.equal(tinyFrame.malformed, true);
  assert.equal(tinyFrame.protocol, 'Malformed');
});

test('BPF compiler matches valid filters and reports syntax errors', () => {
  const packets = buildTestFixturePackets();
  const tlsFilter = compileBpfFilter('tcp and port 443');
  assert.equal(tlsFilter.valid, true);
  const matched = packets.filter(tlsFilter.match);
  assert.ok(matched.length > 0);
  assert.ok(matched.every((p) => p.l4Protocol === 'TCP' && (p.srcPort === 443 || p.dstPort === 443)));

  const cidrFilter = compileBpfFilter('net 198.51.100.0/24 and dns');
  assert.equal(cidrFilter.valid, true);
  assert.ok(packets.filter(cidrFilter.match).length >= 3);

  const invalid = compileBpfFilter('tcp and (port abc');
  assert.equal(invalid.valid, false);
  assert.ok(invalid.error);
});

test('redaction masks/hashes IPs, zeroes MACs, strips payloads, and escapes CSV', () => {
  assert.equal(redactIp('192.0.2.14', 'none'), '192.0.2.14');
  assert.equal(redactIp('192.0.2.14', 'mask'), '192.0.2.0/24');
  assert.match(redactIp('192.0.2.14', 'hash'), /^ip-[0-9a-f]{8}$/);
  assert.equal(redactIp('192.0.2.14', 'hash'), redactIp('192.0.2.14', 'hash'));
  assert.equal(redactMac('02:00:00:00:00:10', true), '00:00:00:00:00:00');

  const packets = buildTestFixturePackets();
  const httpPkt = packets.find((p) => p.protocol === 'HTTP')!;
  const stripped = getDisplayBytes(httpPkt, true);
  for (let i = httpPkt.payloadOffset; i < stripped.length; i++) {
    assert.equal(stripped[i], 0);
  }

  const { flows, packetFlowMap } = buildFlows(packets);
  const alerts = detectAnomalies(packets, packetFlowMap);
  const json = JSON.parse(
    exportSanitizedJson(packets, flows, alerts, {
      ipMode: 'mask',
      zeroMac: true,
      stripPayload: true,
    }),
  );
  assert.equal(json.packets[0].srcMac, '00:00:00:00:00:00');
  assert.equal(json.packets[0].srcIp, '192.0.2.0/24');

  const csv = exportSanitizedCsv(flows, {
    ipMode: 'mask',
    zeroMac: true,
    stripPayload: true,
  });
  assert.ok(csv.startsWith('flow_id,protocol,transport,src_ip'));
  assert.ok(csv.includes('192.0.2.0/24'));
});
