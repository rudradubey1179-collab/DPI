import { md5Hex } from './hash';
import {
  DhcpMetadata,
  DissectedPacket,
  DissectionField,
  DissectionLayer,
  DnsMetadata,
  HttpMetadata,
  NtpMetadata,
  ProtocolName,
  QuicMetadata,
  TlsMetadata,
} from './types';

const GREASE_VALUES = new Set([
  0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
  0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
]);

const CIPHER_SUITE_NAMES: Record<number, string> = {
  0x1301: 'TLS_AES_128_GCM_SHA256',
  0x1302: 'TLS_AES_256_GCM_SHA384',
  0x1303: 'TLS_CHACHA20_POLY1305_SHA256',
  0xc02b: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  0xc02c: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  0xc02f: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  0xc030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  0xcca8: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  0xcca9: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
  0x002f: 'TLS_RSA_WITH_AES_128_CBC_SHA',
  0x0035: 'TLS_RSA_WITH_AES_256_CBC_SHA',
  0x000a: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
  0x0005: 'TLS_RSA_WITH_RC4_128_SHA',
};

const TLS_VERSIONS: Record<number, string> = {
  0x0300: 'SSL 3.0',
  0x0301: 'TLS 1.0',
  0x0302: 'TLS 1.1',
  0x0303: 'TLS 1.2',
  0x0304: 'TLS 1.3',
};

const DNS_TYPES: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  65: 'HTTPS',
};

const DNS_RCODES: Record<number, string> = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  5: 'REFUSED',
};

const DHCP_MSG_TYPES: Record<number, string> = {
  1: 'DISCOVER',
  2: 'OFFER',
  3: 'REQUEST',
  4: 'DECLINE',
  5: 'ACK',
  6: 'NAK',
  7: 'RELEASE',
  8: 'INFORM',
};

const NTP_MODES: Record<number, string> = {
  0: 'Reserved',
  1: 'Symmetric Active',
  2: 'Symmetric Passive',
  3: 'Client',
  4: 'Server',
  5: 'Broadcast',
};

const ICMP_TYPES: Record<number, string> = {
  0: 'Echo Reply',
  3: 'Destination Unreachable',
  8: 'Echo Request',
  11: 'Time Exceeded',
};

const ICMPV6_TYPES: Record<number, string> = {
  1: 'Destination Unreachable',
  128: 'Echo Request',
  129: 'Echo Reply',
  133: 'Router Solicitation',
  134: 'Router Advertisement',
  135: 'Neighbor Solicitation',
  136: 'Neighbor Advertisement',
};

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'];

function readU16(data: Uint8Array, offset: number): number {
  return ((data[offset] << 8) | data[offset + 1]) >>> 0;
}

function readU32(data: Uint8Array, offset: number): number {
  return (
    ((data[offset] << 24) |
      (data[offset + 1] << 16) |
      (data[offset + 2] << 8) |
      data[offset + 3]) >>>
    0
  );
}

function formatMac(data: Uint8Array, offset: number): string {
  const parts: string[] = [];
  for (let i = 0; i < 6; i++) {
    parts.push(data[offset + i].toString(16).padStart(2, '0'));
  }
  return parts.join(':');
}

function formatIpv4(data: Uint8Array, offset: number): string {
  return `${data[offset]}.${data[offset + 1]}.${data[offset + 2]}.${data[offset + 3]}`;
}

function formatIpv6(data: Uint8Array, offset: number): string {
  const groups: string[] = [];
  for (let i = 0; i < 8; i++) {
    groups.push(readU16(data, offset + i * 2).toString(16));
  }
  // Compress longest run of zero groups (RFC 5952 style)
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === '0') {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen >= 2) {
    const before = groups.slice(0, bestStart).join(':');
    const after = groups.slice(bestStart + bestLen).join(':');
    return `${before}::${after}`;
  }
  return groups.join(':');
}

function readDnsName(
  data: Uint8Array,
  startOffset: number,
  dnsStart: number,
  maxEnd: number,
): { name: string; nextOffset: number } {
  const labels: string[] = [];
  let offset = startOffset;
  let jumped = false;
  let nextOffset = startOffset;
  let guard = 0;

  while (offset < maxEnd && guard++ < 64) {
    const len = data[offset];
    if (len === 0) {
      if (!jumped) nextOffset = offset + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= maxEnd) break;
      const ptr = ((len & 0x3f) << 8) | data[offset + 1];
      if (!jumped) nextOffset = offset + 2;
      jumped = true;
      offset = dnsStart + ptr;
      if (offset < dnsStart || offset >= maxEnd) break;
      continue;
    }
    offset++;
    if (offset + len > maxEnd) break;
    let label = '';
    for (let i = 0; i < len; i++) {
      const ch = data[offset + i];
      label += ch >= 32 && ch <= 126 ? String.fromCharCode(ch) : '?';
    }
    labels.push(label);
    offset += len;
    if (!jumped) nextOffset = offset;
  }

  return { name: labels.join('.') || '.', nextOffset };
}

function parseDns(
  data: Uint8Array,
  offset: number,
  end: number,
): { meta: DnsMetadata; layer: DissectionLayer; summary: string } | null {
  if (end - offset < 12) return null;
  const txId = readU16(data, offset);
  const flags = readU16(data, offset + 2);
  const isResponse = (flags & 0x8000) !== 0;
  const rcode = flags & 0x000f;
  const qdCount = readU16(data, offset + 4);
  const anCount = readU16(data, offset + 6);

  const queries: DnsMetadata['queries'] = [];
  let cursor = offset + 12;
  const safeQd = Math.min(qdCount, 8);
  for (let i = 0; i < safeQd && cursor < end; i++) {
    const parsed = readDnsName(data, cursor, offset, end);
    cursor = parsed.nextOffset;
    if (cursor + 4 > end) break;
    const qtype = readU16(data, cursor);
    const qclass = readU16(data, cursor + 2);
    cursor += 4;
    queries.push({
      name: parsed.name,
      type: DNS_TYPES[qtype] ?? `TYPE${qtype}`,
      class: qclass === 1 ? 'IN' : `CLASS${qclass}`,
    });
  }

  const rcodeLabel = DNS_RCODES[rcode] ?? `RCODE${rcode}`;
  const fields: DissectionField[] = [
    { label: 'Transaction ID', value: `0x${txId.toString(16).padStart(4, '0')}`, byteStart: offset, byteEnd: offset + 2 },
    { label: 'Flags', value: isResponse ? `Response · ${rcodeLabel}` : 'Standard Query', byteStart: offset + 2, byteEnd: offset + 4 },
    { label: 'Questions', value: String(qdCount), byteStart: offset + 4, byteEnd: offset + 6 },
    { label: 'Answers', value: String(anCount), byteStart: offset + 6, byteEnd: offset + 8 },
  ];
  queries.forEach((q, idx) => {
    fields.push({
      label: `Query ${idx + 1}`,
      value: `${q.type} ${q.name}`,
      byteStart: offset + 12,
      byteEnd: Math.min(cursor, end),
    });
  });

  const first = queries[0];
  const summary = first
    ? `${isResponse ? 'Response' : 'Query'} ${first.type} ${first.name}${isResponse ? ` (${rcodeLabel})` : ''}`
    : `${isResponse ? 'Response' : 'Query'} (${qdCount}Q/${anCount}A)`;

  return {
    meta: {
      transactionId: `0x${txId.toString(16).padStart(4, '0')}`,
      isResponse,
      queryCount: qdCount,
      answerCount: anCount,
      queries,
      rcode: rcodeLabel,
    },
    layer: {
      level: 'L7',
      title: 'DNS',
      summary,
      byteStart: offset,
      byteEnd: end,
      fields,
    },
    summary,
  };
}

function parseTls(
  data: Uint8Array,
  offset: number,
  end: number,
): { meta: TlsMetadata; layer: DissectionLayer; summary: string } | null {
  if (end - offset < 5) return null;
  const contentType = data[offset];
  const legacyVersion = readU16(data, offset + 1);
  const recordLen = readU16(data, offset + 3);
  if (legacyVersion < 0x0300 || legacyVersion > 0x0304) return null;
  if (![20, 21, 22, 23].includes(contentType)) return null;

  const recordTypeNames: Record<number, string> = {
    20: 'Change Cipher Spec',
    21: 'Alert',
    22: 'Handshake',
    23: 'Application Data',
  };

  const fields: DissectionField[] = [
    { label: 'Content Type', value: `${recordTypeNames[contentType]} (${contentType})`, byteStart: offset, byteEnd: offset + 1 },
    { label: 'Record Version', value: TLS_VERSIONS[legacyVersion] ?? `0x${legacyVersion.toString(16)}`, byteStart: offset + 1, byteEnd: offset + 3 },
    { label: 'Length', value: `${recordLen} bytes`, byteStart: offset + 3, byteEnd: offset + 5 },
  ];

  const meta: TlsMetadata = {
    version: TLS_VERSIONS[legacyVersion] ?? `0x${legacyVersion.toString(16)}`,
    recordType: recordTypeNames[contentType],
    handshakeType: contentType === 23 ? 'Application Data' : recordTypeNames[contentType],
    alpn: [],
    cipherSuites: [],
  };

  let summary = `${meta.version} ${recordTypeNames[contentType]}`;

  if (contentType === 22 && end - offset >= 9) {
    const hsType = data[offset + 5];
    const hsOffset = offset + 5;
    if (hsType === 1 && end - hsOffset >= 38) {
      // ClientHello
      meta.handshakeType = 'Client Hello';
      const clientVer = readU16(data, hsOffset + 4);
      meta.version = TLS_VERSIONS[clientVer] ?? meta.version;
      fields.push({ label: 'Handshake Type', value: 'Client Hello (1)', byteStart: hsOffset, byteEnd: hsOffset + 1 });
      fields.push({ label: 'Client Version', value: meta.version, byteStart: hsOffset + 4, byteEnd: hsOffset + 6 });

      let pos = hsOffset + 38; // 4 hdr + 2 ver + 32 random
      if (pos < end) {
        const sidLen = data[pos];
        pos += 1 + sidLen;
      }
      const cipherIds: number[] = [];
      if (pos + 2 <= end) {
        const csLen = readU16(data, pos);
        const csStart = pos + 2;
        pos += 2;
        const csEnd = Math.min(pos + csLen, end);
        for (let c = pos; c + 2 <= csEnd; c += 2) {
          const cid = readU16(data, c);
          if (!GREASE_VALUES.has(cid)) {
            cipherIds.push(cid);
            meta.cipherSuites.push(CIPHER_SUITE_NAMES[cid] ?? `0x${cid.toString(16).padStart(4, '0')}`);
          }
        }
        if (meta.cipherSuites.length > 0) {
          fields.push({
            label: 'Cipher Suites',
            value: `${meta.cipherSuites.length} offered (${meta.cipherSuites[0]})`,
            byteStart: csStart,
            byteEnd: csEnd,
          });
        }
        pos = csEnd;
      }
      if (pos < end) {
        const compLen = data[pos];
        pos += 1 + compLen;
      }

      const extIds: number[] = [];
      const ellipticCurves: number[] = [];
      const pointFormats: number[] = [];

      if (pos + 2 <= end) {
        const extTotalLen = readU16(data, pos);
        pos += 2;
        const extEnd = Math.min(pos + extTotalLen, end);
        while (pos + 4 <= extEnd) {
          const extType = readU16(data, pos);
          const extLen = readU16(data, pos + 2);
          const extDataStart = pos + 4;
          const extDataEnd = Math.min(extDataStart + extLen, extEnd);

          if (!GREASE_VALUES.has(extType)) {
            extIds.push(extType);
          }

          if (extType === 0 && extDataEnd - extDataStart >= 5) {
            // SNI
            const nameLen = readU16(data, extDataStart + 3);
            const nameStart = extDataStart + 5;
            if (nameStart + nameLen <= extDataEnd) {
              const sniBytes = data.slice(nameStart, nameStart + nameLen);
              meta.sni = new TextDecoder().decode(sniBytes);
              fields.push({ label: 'Server Name (SNI)', value: meta.sni, byteStart: nameStart, byteEnd: nameStart + nameLen });
            }
          } else if (extType === 16 && extDataEnd - extDataStart >= 3) {
            // ALPN
            let aPos = extDataStart + 2;
            while (aPos < extDataEnd) {
              const pLen = data[aPos++];
              if (aPos + pLen > extDataEnd) break;
              meta.alpn.push(new TextDecoder().decode(data.slice(aPos, aPos + pLen)));
              aPos += pLen;
            }
            if (meta.alpn.length > 0) {
              fields.push({ label: 'ALPN', value: meta.alpn.join(', '), byteStart: extDataStart, byteEnd: extDataEnd });
            }
          } else if (extType === 43 && extDataEnd - extDataStart >= 3) {
            // Supported Versions
            const svLen = data[extDataStart];
            let bestVer = clientVer;
            for (let v = extDataStart + 1; v + 2 <= Math.min(extDataStart + 1 + svLen, extDataEnd); v += 2) {
              const ver = readU16(data, v);
              if (!GREASE_VALUES.has(ver) && ver > bestVer) bestVer = ver;
            }
            if (TLS_VERSIONS[bestVer]) {
              meta.version = TLS_VERSIONS[bestVer];
              fields.push({ label: 'Supported Version', value: meta.version, byteStart: extDataStart, byteEnd: extDataEnd });
            }
          } else if (extType === 10 && extDataEnd - extDataStart >= 2) {
            const gLen = readU16(data, extDataStart);
            for (let g = extDataStart + 2; g + 2 <= Math.min(extDataStart + 2 + gLen, extDataEnd); g += 2) {
              const gid = readU16(data, g);
              if (!GREASE_VALUES.has(gid)) ellipticCurves.push(gid);
            }
          } else if (extType === 11 && extDataEnd - extDataStart >= 1) {
            const pLen = data[extDataStart];
            for (let p = extDataStart + 1; p < Math.min(extDataStart + 1 + pLen, extDataEnd); p++) {
              pointFormats.push(data[p]);
            }
          }

          pos = extDataEnd;
        }
      }

      const ja3Raw = `${clientVer},${cipherIds.join('-')},${extIds.join('-')},${ellipticCurves.join('-')},${pointFormats.join('-')}`;
      meta.ja3Raw = ja3Raw;
      meta.ja3 = md5Hex(ja3Raw);
      meta.ja4 = `t13d${String(cipherIds.length).padStart(2, '0')}${String(extIds.length).padStart(2, '0')}${meta.alpn[0]?.slice(0, 2) ?? '00'}_${meta.ja3.slice(0, 12)}`;
      fields.push({ label: 'JA3 Fingerprint', value: meta.ja3, byteStart: hsOffset, byteEnd: Math.min(offset + 5 + recordLen, end) });
      fields.push({ label: 'JA4 Hint', value: meta.ja4, byteStart: hsOffset, byteEnd: Math.min(offset + 5 + recordLen, end) });

      summary = `${meta.version} Client Hello${meta.sni ? ` · ${meta.sni}` : ''}`;
    } else if (hsType === 2 && end - hsOffset >= 38) {
      // ServerHello
      meta.handshakeType = 'Server Hello';
      const srvVer = readU16(data, hsOffset + 4);
      meta.version = TLS_VERSIONS[srvVer] ?? meta.version;
      let pos = hsOffset + 38;
      if (pos < end) {
        const sidLen = data[pos];
        pos += 1 + sidLen;
      }
      if (pos + 2 <= end) {
        const selected = readU16(data, pos);
        meta.selectedCipher = CIPHER_SUITE_NAMES[selected] ?? `0x${selected.toString(16).padStart(4, '0')}`;
        fields.push({ label: 'Selected Cipher', value: meta.selectedCipher, byteStart: pos, byteEnd: pos + 2 });
        pos += 3; // cipher + compression
      }
      if (pos + 2 <= end) {
        const extTotalLen = readU16(data, pos);
        pos += 2;
        const extEnd = Math.min(pos + extTotalLen, end);
        while (pos + 4 <= extEnd) {
          const extType = readU16(data, pos);
          const extLen = readU16(data, pos + 2);
          const extDataStart = pos + 4;
          const extDataEnd = Math.min(extDataStart + extLen, extEnd);
          if (extType === 43 && extDataEnd - extDataStart >= 2) {
            const ver = readU16(data, extDataStart);
            if (TLS_VERSIONS[ver]) meta.version = TLS_VERSIONS[ver];
          }
          pos = extDataEnd;
        }
      }
      fields.push({ label: 'Handshake Type', value: 'Server Hello (2)', byteStart: hsOffset, byteEnd: hsOffset + 1 });
      fields.push({ label: 'Negotiated Version', value: meta.version, byteStart: hsOffset + 4, byteEnd: hsOffset + 6 });
      summary = `${meta.version} Server Hello${meta.selectedCipher ? ` · ${meta.selectedCipher}` : ''}`;
    } else {
      summary = `${meta.version} Handshake`;
    }
  }

  return {
    meta,
    layer: {
      level: 'L7',
      title: 'TLS',
      summary,
      byteStart: offset,
      byteEnd: end,
      fields,
    },
    summary,
  };
}

function parseHttp(
  data: Uint8Array,
  offset: number,
  end: number,
): { meta: HttpMetadata; layer: DissectionLayer; summary: string } | null {
  if (end - offset < 12) return null;
  const text = new TextDecoder('ascii', { fatal: false }).decode(data.slice(offset, Math.min(end, offset + 1024)));
  const headerEnd = text.indexOf('\r\n\r\n');
  const head = headerEnd >= 0 ? text.slice(0, headerEnd) : text;
  const lines = head.split('\r\n');
  if (lines.length === 0) return null;
  const startLine = lines[0];

  let meta: HttpMetadata | null = null;
  if (startLine.startsWith('HTTP/1.')) {
    const match = startLine.match(/^(HTTP\/1\.\d)\s+(\d{3})\s*(.*)$/);
    if (!match) return null;
    meta = {
      isResponse: true,
      version: match[1],
      statusCode: Number(match[2]),
      statusText: match[3].trim(),
      headers: {},
    };
  } else {
    const parts = startLine.split(' ');
    if (parts.length < 3 || !HTTP_METHODS.includes(parts[0]) || !parts[2].startsWith('HTTP/1.')) {
      return null;
    }
    meta = {
      isResponse: false,
      method: parts[0],
      path: parts[1],
      version: parts[2],
      headers: {},
    };
  }

  const fields: DissectionField[] = [
    {
      label: meta.isResponse ? 'Status Line' : 'Request Line',
      value: startLine,
      byteStart: offset,
      byteEnd: Math.min(offset + startLine.length, end),
    },
  ];

  let cursor = offset + startLine.length + 2;
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    const colon = line.indexOf(':');
    if (colon > 0) {
      const k = line.slice(0, colon).trim();
      const v = line.slice(colon + 1).trim();
      const lower = k.toLowerCase();
      meta.headers[lower] = v;
      if (lower === 'host') meta.host = v;
      if (lower === 'content-type') meta.contentType = v;
      if (lower === 'content-length') meta.contentLength = Number(v);
      fields.push({
        label: k,
        value: v,
        byteStart: Math.min(cursor, end),
        byteEnd: Math.min(cursor + line.length, end),
      });
    }
    cursor += line.length + 2;
  }

  const summary = meta.isResponse
    ? `${meta.version} ${meta.statusCode} ${meta.statusText ?? ''}`.trim()
    : `${meta.method} ${meta.path}${meta.host ? ` (${meta.host})` : ''}`;

  return {
    meta,
    layer: {
      level: 'L7',
      title: 'HTTP/1.x',
      summary,
      byteStart: offset,
      byteEnd: end,
      fields,
    },
    summary,
  };
}

function parseQuic(
  data: Uint8Array,
  offset: number,
  end: number,
): { meta: QuicMetadata; layer: DissectionLayer; summary: string } | null {
  if (end - offset < 7) return null;
  const first = data[offset];
  const isLong = (first & 0x80) !== 0;
  const fixedBit = (first & 0x40) !== 0;
  if (!fixedBit) return null;

  if (isLong) {
    const version = readU32(data, offset + 1);
    const dcidLen = data[offset + 5];
    if (offset + 6 + dcidLen >= end) return null;
    const scidLenOffset = offset + 6 + dcidLen;
    const scidLen = data[scidLenOffset];
    const typeBits = (first >> 4) & 0x03;
    const types = ['Initial', '0-RTT', 'Handshake', 'Retry'];
    const versionStr = version === 1 ? 'QUIC v1 (0x00000001)' : version === 0x6b3343cf ? 'QUIC v2' : `0x${version.toString(16).padStart(8, '0')}`;
    const meta: QuicMetadata = {
      headerForm: 'Long',
      version: versionStr,
      packetType: types[typeBits],
      dcidLength: dcidLen,
      scidLength: scidLen,
    };
    const summary = `${types[typeBits]} · ${versionStr}`;
    return {
      meta,
      layer: {
        level: 'L7',
        title: 'QUIC',
        summary,
        byteStart: offset,
        byteEnd: end,
        fields: [
          { label: 'Header Form', value: 'Long Header', byteStart: offset, byteEnd: offset + 1 },
          { label: 'Packet Type', value: types[typeBits], byteStart: offset, byteEnd: offset + 1 },
          { label: 'Version', value: versionStr, byteStart: offset + 1, byteEnd: offset + 5 },
          { label: 'DCID Length', value: `${dcidLen} bytes`, byteStart: offset + 5, byteEnd: offset + 6 },
          { label: 'SCID Length', value: `${scidLen} bytes`, byteStart: scidLenOffset, byteEnd: scidLenOffset + 1 },
        ],
      },
      summary,
    };
  }

  return {
    meta: { headerForm: 'Short', dcidLength: 8 },
    layer: {
      level: 'L7',
      title: 'QUIC',
      summary: 'Protected Payload (Short Header)',
      byteStart: offset,
      byteEnd: end,
      fields: [
        { label: 'Header Form', value: 'Short Header (1-RTT)', byteStart: offset, byteEnd: offset + 1 },
      ],
    },
    summary: '1-RTT Protected Payload',
  };
}

function parseDhcp(
  data: Uint8Array,
  offset: number,
  end: number,
): { meta: DhcpMetadata; layer: DissectionLayer; summary: string } | null {
  if (end - offset < 240) return null;
  const cookie = readU32(data, offset + 236);
  if (cookie !== 0x63825363) return null;
  const op = data[offset] === 1 ? 'Boot Request' : 'Boot Reply';
  const xid = `0x${readU32(data, offset + 4).toString(16).padStart(8, '0')}`;
  const yiaddr = formatIpv4(data, offset + 16);
  let msgType = 'UNKNOWN';
  let serverIp: string | undefined;

  let pos = offset + 240;
  while (pos < end) {
    const opt = data[pos++];
    if (opt === 255) break;
    if (opt === 0) continue;
    if (pos >= end) break;
    const len = data[pos++];
    if (pos + len > end) break;
    if (opt === 53 && len === 1) {
      msgType = DHCP_MSG_TYPES[data[pos]] ?? `TYPE${data[pos]}`;
    } else if (opt === 54 && len === 4) {
      serverIp = formatIpv4(data, pos);
    }
    pos += len;
  }

  const assignedIp = yiaddr !== '0.0.0.0' ? yiaddr : undefined;
  const summary = `DHCP ${msgType}${assignedIp ? ` · ${assignedIp}` : ''}`;
  const fields: DissectionField[] = [
    { label: 'Operation', value: op, byteStart: offset, byteEnd: offset + 1 },
    { label: 'Transaction ID', value: xid, byteStart: offset + 4, byteEnd: offset + 8 },
    { label: 'Message Type', value: msgType, byteStart: offset + 240, byteEnd: Math.min(pos, end) },
  ];
  if (assignedIp) {
    fields.push({ label: 'Your IP Address', value: assignedIp, byteStart: offset + 16, byteEnd: offset + 20 });
  }
  if (serverIp) {
    fields.push({ label: 'Server Identifier', value: serverIp, byteStart: offset + 240, byteEnd: Math.min(pos, end) });
  }

  return {
    meta: { messageType: msgType, op, transactionId: xid, assignedIp, serverIp },
    layer: { level: 'L7', title: 'DHCP', summary, byteStart: offset, byteEnd: end, fields },
    summary,
  };
}

function parseNtp(
  data: Uint8Array,
  offset: number,
  end: number,
): { meta: NtpMetadata; layer: DissectionLayer; summary: string } | null {
  if (end - offset < 48) return null;
  const liVnMode = data[offset];
  const version = (liVnMode >> 3) & 0x07;
  const mode = liVnMode & 0x07;
  const stratum = data[offset + 1];
  const modeName = NTP_MODES[mode] ?? `Mode ${mode}`;
  const summary = `NTPv${version} ${modeName}${stratum > 0 ? ` · stratum ${stratum}` : ''}`;

  return {
    meta: { version, mode: modeName, stratum },
    layer: {
      level: 'L7',
      title: 'NTP',
      summary,
      byteStart: offset,
      byteEnd: end,
      fields: [
        { label: 'Version', value: `NTPv${version}`, byteStart: offset, byteEnd: offset + 1 },
        { label: 'Mode', value: modeName, byteStart: offset, byteEnd: offset + 1 },
        { label: 'Stratum', value: String(stratum), byteStart: offset + 1, byteEnd: offset + 2 },
      ],
    },
    summary,
  };
}

export interface DissectInput {
  id: number;
  timestampMs: number;
  originalLength: number;
  interfaceName: string;
  raw: Uint8Array;
}

export function dissectPacket(input: DissectInput): DissectedPacket {
  const { id, timestampMs, originalLength, interfaceName, raw } = input;
  const len = raw.length;
  const layers: DissectionLayer[] = [];

  const pkt: DissectedPacket = {
    id,
    timestampMs,
    captureLength: len,
    originalLength,
    interfaceName,
    raw,
    payloadOffset: len,
    protocol: 'Ethernet',
    info: 'Frame',
    layers,
  };

  if (len < 14) {
    pkt.protocol = 'Malformed';
    pkt.malformed = true;
    pkt.malformedReason = `Truncated Ethernet frame (${len} bytes < 14)`;
    pkt.info = pkt.malformedReason;
    layers.push({
      level: 'ERR',
      title: 'Malformed Frame',
      summary: pkt.malformedReason,
      byteStart: 0,
      byteEnd: len,
      fields: [{ label: 'Error', value: pkt.malformedReason, byteStart: 0, byteEnd: len }],
    });
    return pkt;
  }

  // L2: Ethernet II
  const dstMac = formatMac(raw, 0);
  const srcMac = formatMac(raw, 6);
  let etherTypeNum = readU16(raw, 12);
  let l3Offset = 14;
  pkt.dstMac = dstMac;
  pkt.srcMac = srcMac;

  const ethFields: DissectionField[] = [
    { label: 'Destination MAC', value: dstMac, byteStart: 0, byteEnd: 6 },
    { label: 'Source MAC', value: srcMac, byteStart: 6, byteEnd: 12 },
    { label: 'EtherType', value: `0x${etherTypeNum.toString(16).padStart(4, '0')}`, byteStart: 12, byteEnd: 14 },
  ];

  // Handle 802.1Q VLAN tag
  if (etherTypeNum === 0x8100 && len >= 18) {
    const tci = readU16(raw, 14);
    const vlanId = tci & 0x0fff;
    const innerType = readU16(raw, 16);
    pkt.vlanId = vlanId;
    ethFields.push({ label: 'VLAN (802.1Q)', value: `ID ${vlanId}`, byteStart: 14, byteEnd: 16 });
    ethFields.push({ label: 'Inner EtherType', value: `0x${innerType.toString(16).padStart(4, '0')}`, byteStart: 16, byteEnd: 18 });
    etherTypeNum = innerType;
    l3Offset = 18;
  }

  pkt.etherType = `0x${etherTypeNum.toString(16).padStart(4, '0')}`;
  layers.push({
    level: 'L2',
    title: pkt.vlanId !== undefined ? `Ethernet II · VLAN ${pkt.vlanId}` : 'Ethernet II',
    summary: `${srcMac} → ${dstMac}`,
    byteStart: 0,
    byteEnd: l3Offset,
    fields: ethFields,
  });

  // ARP
  if (etherTypeNum === 0x0806) {
    if (len < l3Offset + 28) {
      pkt.protocol = 'Malformed';
      pkt.malformed = true;
      pkt.malformedReason = 'Truncated ARP packet';
      pkt.info = pkt.malformedReason;
      return pkt;
    }
    const op = readU16(raw, l3Offset + 6);
    const spa = formatIpv4(raw, l3Offset + 14);
    const tpa = formatIpv4(raw, l3Offset + 24);
    pkt.protocol = 'ARP';
    pkt.srcIp = spa;
    pkt.dstIp = tpa;
    pkt.payloadOffset = l3Offset + 28;
    const opLabel = op === 1 ? 'Request' : op === 2 ? 'Reply' : `Op ${op}`;
    pkt.info = op === 1 ? `Who has ${tpa}? Tell ${spa}` : `${spa} is at ${formatMac(raw, l3Offset + 8)}`;
    layers.push({
      level: 'L3',
      title: 'ARP',
      summary: pkt.info,
      byteStart: l3Offset,
      byteEnd: l3Offset + 28,
      fields: [
        { label: 'Operation', value: opLabel, byteStart: l3Offset + 6, byteEnd: l3Offset + 8 },
        { label: 'Sender IP', value: spa, byteStart: l3Offset + 14, byteEnd: l3Offset + 18 },
        { label: 'Target IP', value: tpa, byteStart: l3Offset + 24, byteEnd: l3Offset + 28 },
      ],
    });
    return pkt;
  }

  let l4Proto = 0;
  let l4Offset = l3Offset;
  let l3End = len;

  if (etherTypeNum === 0x0800) {
    // IPv4
    if (len < l3Offset + 20) {
      pkt.protocol = 'Malformed';
      pkt.malformed = true;
      pkt.malformedReason = 'Truncated IPv4 header';
      pkt.info = pkt.malformedReason;
      layers.push({
        level: 'ERR',
        title: 'IPv4 Error',
        summary: pkt.malformedReason,
        byteStart: l3Offset,
        byteEnd: len,
        fields: [{ label: 'Error', value: pkt.malformedReason, byteStart: l3Offset, byteEnd: len }],
      });
      return pkt;
    }
    const verIhl = raw[l3Offset];
    const ver = verIhl >> 4;
    const ihl = (verIhl & 0x0f) * 4;
    if (ver !== 4 || ihl < 20 || l3Offset + ihl > len) {
      pkt.protocol = 'Malformed';
      pkt.malformed = true;
      pkt.malformedReason = `Invalid IPv4 header length (${ihl} bytes)`;
      pkt.info = pkt.malformedReason;
      layers.push({
        level: 'ERR',
        title: 'IPv4 Error',
        summary: pkt.malformedReason,
        byteStart: l3Offset,
        byteEnd: len,
        fields: [{ label: 'Error', value: pkt.malformedReason, byteStart: l3Offset, byteEnd: len }],
      });
      return pkt;
    }
    const totalLen = readU16(raw, l3Offset + 2);
    const ttl = raw[l3Offset + 8];
    l4Proto = raw[l3Offset + 9];
    const srcIp = formatIpv4(raw, l3Offset + 12);
    const dstIp = formatIpv4(raw, l3Offset + 16);
    pkt.ipVersion = 4;
    pkt.ttl = ttl;
    pkt.srcIp = srcIp;
    pkt.dstIp = dstIp;
    l4Offset = l3Offset + ihl;
    l3End = Math.min(len, l3Offset + Math.max(totalLen, ihl));

    layers.push({
      level: 'L3',
      title: 'IPv4',
      summary: `${srcIp} → ${dstIp}`,
      byteStart: l3Offset,
      byteEnd: l4Offset,
      fields: [
        { label: 'Version / IHL', value: `IPv4 · ${ihl} bytes`, byteStart: l3Offset, byteEnd: l3Offset + 1 },
        { label: 'Total Length', value: `${totalLen} bytes`, byteStart: l3Offset + 2, byteEnd: l3Offset + 4 },
        { label: 'TTL', value: String(ttl), byteStart: l3Offset + 8, byteEnd: l3Offset + 9 },
        { label: 'Protocol', value: l4Proto === 6 ? 'TCP (6)' : l4Proto === 17 ? 'UDP (17)' : l4Proto === 1 ? 'ICMP (1)' : String(l4Proto), byteStart: l3Offset + 9, byteEnd: l3Offset + 10 },
        { label: 'Source IP', value: srcIp, byteStart: l3Offset + 12, byteEnd: l3Offset + 16 },
        { label: 'Destination IP', value: dstIp, byteStart: l3Offset + 16, byteEnd: l3Offset + 20 },
      ],
    });
  } else if (etherTypeNum === 0x86dd) {
    // IPv6
    if (len < l3Offset + 40) {
      pkt.protocol = 'Malformed';
      pkt.malformed = true;
      pkt.malformedReason = 'Truncated IPv6 header';
      pkt.info = pkt.malformedReason;
      return pkt;
    }
    const payloadLen = readU16(raw, l3Offset + 4);
    l4Proto = raw[l3Offset + 6];
    const hopLimit = raw[l3Offset + 7];
    const srcIp = formatIpv6(raw, l3Offset + 8);
    const dstIp = formatIpv6(raw, l3Offset + 24);
    pkt.ipVersion = 6;
    pkt.ttl = hopLimit;
    pkt.srcIp = srcIp;
    pkt.dstIp = dstIp;
    l4Offset = l3Offset + 40;
    l3End = Math.min(len, l4Offset + payloadLen);

    layers.push({
      level: 'L3',
      title: 'IPv6',
      summary: `${srcIp} → ${dstIp}`,
      byteStart: l3Offset,
      byteEnd: l4Offset,
      fields: [
        { label: 'Payload Length', value: `${payloadLen} bytes`, byteStart: l3Offset + 4, byteEnd: l3Offset + 6 },
        { label: 'Next Header', value: l4Proto === 6 ? 'TCP (6)' : l4Proto === 17 ? 'UDP (17)' : l4Proto === 58 ? 'ICMPv6 (58)' : String(l4Proto), byteStart: l3Offset + 6, byteEnd: l3Offset + 7 },
        { label: 'Hop Limit', value: String(hopLimit), byteStart: l3Offset + 7, byteEnd: l3Offset + 8 },
        { label: 'Source IP', value: srcIp, byteStart: l3Offset + 8, byteEnd: l3Offset + 24 },
        { label: 'Destination IP', value: dstIp, byteStart: l3Offset + 24, byteEnd: l3Offset + 40 },
      ],
    });
  } else {
    pkt.info = `EtherType 0x${etherTypeNum.toString(16).padStart(4, '0')}`;
    return pkt;
  }

  // L4: ICMP / ICMPv6
  if (l4Proto === 1 && l3End - l4Offset >= 4) {
    const type = raw[l4Offset];
    const code = raw[l4Offset + 1];
    pkt.protocol = 'ICMP';
    pkt.l4Protocol = 'ICMP';
    pkt.payloadOffset = l4Offset + 4;
    pkt.info = `${ICMP_TYPES[type] ?? `Type ${type}`} (code ${code})`;
    layers.push({
      level: 'L4',
      title: 'ICMP',
      summary: pkt.info,
      byteStart: l4Offset,
      byteEnd: l3End,
      fields: [
        { label: 'Type', value: `${ICMP_TYPES[type] ?? 'Other'} (${type})`, byteStart: l4Offset, byteEnd: l4Offset + 1 },
        { label: 'Code', value: String(code), byteStart: l4Offset + 1, byteEnd: l4Offset + 2 },
      ],
    });
    return pkt;
  }

  if (l4Proto === 58 && l3End - l4Offset >= 4) {
    const type = raw[l4Offset];
    const code = raw[l4Offset + 1];
    pkt.protocol = 'ICMPv6';
    pkt.l4Protocol = 'ICMPv6';
    pkt.payloadOffset = l4Offset + 4;
    pkt.info = `${ICMPV6_TYPES[type] ?? `Type ${type}`} (code ${code})`;
    layers.push({
      level: 'L4',
      title: 'ICMPv6',
      summary: pkt.info,
      byteStart: l4Offset,
      byteEnd: l3End,
      fields: [
        { label: 'Type', value: `${ICMPV6_TYPES[type] ?? 'Other'} (${type})`, byteStart: l4Offset, byteEnd: l4Offset + 1 },
        { label: 'Code', value: String(code), byteStart: l4Offset + 1, byteEnd: l4Offset + 2 },
      ],
    });
    return pkt;
  }

  // L4: TCP
  if (l4Proto === 6) {
    if (l3End - l4Offset < 20) {
      pkt.protocol = 'Malformed';
      pkt.malformed = true;
      pkt.malformedReason = 'Truncated TCP header';
      pkt.info = pkt.malformedReason;
      layers.push({
        level: 'ERR',
        title: 'TCP Error',
        summary: pkt.malformedReason,
        byteStart: l4Offset,
        byteEnd: l3End,
        fields: [{ label: 'Error', value: pkt.malformedReason, byteStart: l4Offset, byteEnd: l3End }],
      });
      return pkt;
    }
    const srcPort = readU16(raw, l4Offset);
    const dstPort = readU16(raw, l4Offset + 2);
    const seq = readU32(raw, l4Offset + 4);
    const ack = readU32(raw, l4Offset + 8);
    const dataOff = ((raw[l4Offset + 12] >> 4) & 0x0f) * 4;
    const flagByte = raw[l4Offset + 13];
    const windowSize = readU16(raw, l4Offset + 14);

    if (dataOff < 20 || l4Offset + dataOff > l3End) {
      pkt.protocol = 'Malformed';
      pkt.malformed = true;
      pkt.malformedReason = `Invalid TCP data offset (${dataOff} bytes)`;
      pkt.info = pkt.malformedReason;
      return pkt;
    }

    const flags: string[] = [];
    if (flagByte & 0x02) flags.push('SYN');
    if (flagByte & 0x10) flags.push('ACK');
    if (flagByte & 0x08) flags.push('PSH');
    if (flagByte & 0x01) flags.push('FIN');
    if (flagByte & 0x04) flags.push('RST');
    if (flagByte & 0x20) flags.push('URG');

    pkt.protocol = 'TCP';
    pkt.l4Protocol = 'TCP';
    pkt.srcPort = srcPort;
    pkt.dstPort = dstPort;
    pkt.tcpSeq = seq;
    pkt.tcpAck = ack;
    pkt.tcpWindow = windowSize;
    pkt.tcpFlags = flags;
    const appOffset = l4Offset + dataOff;
    pkt.payloadOffset = appOffset;

    layers.push({
      level: 'L4',
      title: 'TCP',
      summary: `${srcPort} → ${dstPort} [${flags.join(', ') || 'NONE'}]`,
      byteStart: l4Offset,
      byteEnd: appOffset,
      fields: [
        { label: 'Source Port', value: String(srcPort), byteStart: l4Offset, byteEnd: l4Offset + 2 },
        { label: 'Destination Port', value: String(dstPort), byteStart: l4Offset + 2, byteEnd: l4Offset + 4 },
        { label: 'Sequence', value: String(seq), byteStart: l4Offset + 4, byteEnd: l4Offset + 8 },
        { label: 'Acknowledgment', value: String(ack), byteStart: l4Offset + 8, byteEnd: l4Offset + 12 },
        { label: 'Flags', value: flags.join(', ') || 'NONE', byteStart: l4Offset + 13, byteEnd: l4Offset + 14 },
        { label: 'Window Size', value: String(windowSize), byteStart: l4Offset + 14, byteEnd: l4Offset + 16 },
      ],
    });

    pkt.info = `${srcPort} → ${dstPort} [${flags.join(', ') || 'NONE'}] Win=${windowSize} Len=${l3End - appOffset}`;

    // L7 Inspection over TCP
    if (l3End > appOffset) {
      const tls = parseTls(raw, appOffset, l3End);
      if (tls) {
        pkt.protocol = 'TLS';
        pkt.tls = tls.meta;
        pkt.info = tls.summary;
        layers.push(tls.layer);
        return pkt;
      }
      const http = parseHttp(raw, appOffset, l3End);
      if (http) {
        pkt.protocol = 'HTTP';
        pkt.http = http.meta;
        pkt.info = http.summary;
        layers.push(http.layer);
        return pkt;
      }
      if (srcPort === 443 || dstPort === 443) {
        pkt.protocol = 'TLS';
      }
    }
    return pkt;
  }

  // L4: UDP
  if (l4Proto === 17) {
    if (l3End - l4Offset < 8) {
      pkt.protocol = 'Malformed';
      pkt.malformed = true;
      pkt.malformedReason = 'Truncated UDP header';
      pkt.info = pkt.malformedReason;
      return pkt;
    }
    const srcPort = readU16(raw, l4Offset);
    const dstPort = readU16(raw, l4Offset + 2);
    const udpLen = readU16(raw, l4Offset + 4);
    const appOffset = l4Offset + 8;
    const appEnd = Math.min(l3End, l4Offset + Math.max(udpLen, 8));

    pkt.protocol = 'UDP';
    pkt.l4Protocol = 'UDP';
    pkt.srcPort = srcPort;
    pkt.dstPort = dstPort;
    pkt.payloadOffset = appOffset;

    layers.push({
      level: 'L4',
      title: 'UDP',
      summary: `${srcPort} → ${dstPort} · ${udpLen} bytes`,
      byteStart: l4Offset,
      byteEnd: appOffset,
      fields: [
        { label: 'Source Port', value: String(srcPort), byteStart: l4Offset, byteEnd: l4Offset + 2 },
        { label: 'Destination Port', value: String(dstPort), byteStart: l4Offset + 2, byteEnd: l4Offset + 4 },
        { label: 'Length', value: `${udpLen} bytes`, byteStart: l4Offset + 4, byteEnd: l4Offset + 6 },
      ],
    });

    pkt.info = `${srcPort} → ${dstPort} Len=${Math.max(0, appEnd - appOffset)}`;

    if (appEnd > appOffset) {
      if (srcPort === 53 || dstPort === 53) {
        const dns = parseDns(raw, appOffset, appEnd);
        if (dns) {
          pkt.protocol = 'DNS';
          pkt.dns = dns.meta;
          pkt.info = dns.summary;
          layers.push(dns.layer);
          return pkt;
        }
      }
      if ((srcPort === 67 || dstPort === 67 || srcPort === 68 || dstPort === 68)) {
        const dhcp = parseDhcp(raw, appOffset, appEnd);
        if (dhcp) {
          pkt.protocol = 'DHCP';
          pkt.dhcp = dhcp.meta;
          pkt.info = dhcp.summary;
          layers.push(dhcp.layer);
          return pkt;
        }
      }
      if (srcPort === 123 || dstPort === 123) {
        const ntp = parseNtp(raw, appOffset, appEnd);
        if (ntp) {
          pkt.protocol = 'NTP';
          pkt.ntp = ntp.meta;
          pkt.info = ntp.summary;
          layers.push(ntp.layer);
          return pkt;
        }
      }
      if (srcPort === 443 || dstPort === 443) {
        const quic = parseQuic(raw, appOffset, appEnd);
        if (quic) {
          pkt.protocol = 'QUIC';
          pkt.quic = quic.meta;
          pkt.info = quic.summary;
          layers.push(quic.layer);
          return pkt;
        }
      }
    }
    return pkt;
  }

  return pkt;
}

export function getProtocolRank(protocol: ProtocolName): number {
  const order: ProtocolName[] = [
    'TLS', 'HTTP', 'DNS', 'QUIC', 'DHCP', 'NTP',
    'TCP', 'UDP', 'ICMP', 'ICMPv6', 'ARP', 'Ethernet', 'Malformed',
  ];
  const idx = order.indexOf(protocol);
  return idx === -1 ? 99 : idx;
}
