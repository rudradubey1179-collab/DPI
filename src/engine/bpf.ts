import { DissectedPacket } from './types';

export interface BpfCompileResult {
  valid: boolean;
  error?: string;
  match: (packet: DissectedPacket) => boolean;
}

type Token =
  | { type: 'and' | 'or' | 'not' | 'lparen' | 'rparen' }
  | { type: 'word'; value: string };

function tokenize(input: string): Token[] {
  const tokens: Token[] = [];
  const regex = /\(|\)|[^\s()]+/g;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(input)) !== null) {
    const raw = m[0];
    const lower = raw.toLowerCase();
    if (raw === '(') tokens.push({ type: 'lparen' });
    else if (raw === ')') tokens.push({ type: 'rparen' });
    else if (lower === 'and' || lower === '&&') tokens.push({ type: 'and' });
    else if (lower === 'or' || lower === '||') tokens.push({ type: 'or' });
    else if (lower === 'not' || lower === '!') tokens.push({ type: 'not' });
    else tokens.push({ type: 'word', value: raw });
  }
  return tokens;
}

function ipToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    val = (val << 8) | n;
  }
  return val >>> 0;
}

function matchesCidr(ip: string | undefined, cidr: string): boolean {
  if (!ip) return false;
  if (!cidr.includes('/')) return ip === cidr;
  const [base, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  const ipNum = ipToUint32(ip);
  const baseNum = ipToUint32(base);
  if (ipNum === null || baseNum === null || !Number.isInteger(bits) || bits < 0 || bits > 32) {
    return ip.toLowerCase().startsWith(base.toLowerCase());
  }
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

const KNOWN_PROTOCOLS = new Set([
  'tcp', 'udp', 'icmp', 'icmpv6', 'arp', 'dns', 'tls', 'http', 'quic', 'dhcp', 'ntp', 'ip', 'ip6', 'ipv6', 'ipv4', 'malformed',
]);

export function compileBpfFilter(expression: string): BpfCompileResult {
  const trimmed = expression.trim();
  if (!trimmed) {
    return { valid: true, match: () => true };
  }

  const tokens = tokenize(trimmed);
  let pos = 0;

  function peek(): Token | undefined {
    return tokens[pos];
  }

  function consume(): Token | undefined {
    return tokens[pos++];
  }

  function parseOr(): (pkt: DissectedPacket) => boolean {
    let left = parseAnd();
    while (peek()?.type === 'or') {
      consume();
      const right = parseAnd();
      const prev = left;
      left = (pkt) => prev(pkt) || right(pkt);
    }
    return left;
  }

  function parseAnd(): (pkt: DissectedPacket) => boolean {
    let left = parseUnary();
    while (peek()?.type === 'and' || (peek()?.type === 'word' || peek()?.type === 'not' || peek()?.type === 'lparen')) {
      if (peek()?.type === 'and') consume();
      const right = parseUnary();
      const prev = left;
      left = (pkt) => prev(pkt) && right(pkt);
    }
    return left;
  }

  function parseUnary(): (pkt: DissectedPacket) => boolean {
    if (peek()?.type === 'not') {
      consume();
      const inner = parseUnary();
      return (pkt) => !inner(pkt);
    }
    return parsePrimary();
  }

  function parsePrimary(): (pkt: DissectedPacket) => boolean {
    const tok = peek();
    if (!tok) {
      throw new Error('Unexpected end of BPF expression');
    }
    if (tok.type === 'lparen') {
      consume();
      const inner = parseOr();
      if (peek()?.type !== 'rparen') {
        throw new Error('Missing closing parenthesis');
      }
      consume();
      return inner;
    }
    if (tok.type !== 'word') {
      throw new Error(`Unexpected token "${tok.type}"`);
    }

    consume();
    const key = tok.value.toLowerCase();

    // Direction qualifiers: src/dst
    if (key === 'src' || key === 'dst') {
      const next = consume();
      if (!next || next.type !== 'word') {
        throw new Error(`Expected qualifier after "${key}"`);
      }
      const qual = next.value.toLowerCase();
      if (qual === 'port') {
        const portTok = consume();
        const port = portTok?.type === 'word' ? Number(portTok.value) : NaN;
        if (!Number.isInteger(port) || port < 0 || port > 65535) {
          throw new Error(`Invalid port value "${portTok?.type === 'word' ? portTok.value : ''}"`);
        }
        return (pkt) => (key === 'src' ? pkt.srcPort === port : pkt.dstPort === port);
      }
      if (qual === 'host') {
        const hostTok = consume();
        if (!hostTok || hostTok.type !== 'word') throw new Error(`Expected host after "${key} host"`);
        return (pkt) => (key === 'src' ? pkt.srcIp === hostTok.value : pkt.dstIp === hostTok.value);
      }
      if (qual === 'net') {
        const netTok = consume();
        if (!netTok || netTok.type !== 'word') throw new Error(`Expected CIDR after "${key} net"`);
        return (pkt) => matchesCidr(key === 'src' ? pkt.srcIp : pkt.dstIp, netTok.value);
      }
      throw new Error(`Unsupported qualifier "${key} ${qual}"`);
    }

    if (key === 'port') {
      const portTok = consume();
      const port = portTok?.type === 'word' ? Number(portTok.value) : NaN;
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        throw new Error(`Invalid port value`);
      }
      return (pkt) => pkt.srcPort === port || pkt.dstPort === port;
    }

    if (key === 'host') {
      const hostTok = consume();
      if (!hostTok || hostTok.type !== 'word') throw new Error('Expected IP address after "host"');
      return (pkt) => pkt.srcIp === hostTok.value || pkt.dstIp === hostTok.value;
    }

    if (key === 'net') {
      const netTok = consume();
      if (!netTok || netTok.type !== 'word') throw new Error('Expected network CIDR after "net"');
      return (pkt) => matchesCidr(pkt.srcIp, netTok.value) || matchesCidr(pkt.dstIp, netTok.value);
    }

    if (key === 'vlan') {
      return (pkt) => pkt.vlanId !== undefined;
    }

    if (KNOWN_PROTOCOLS.has(key)) {
      return (pkt) => {
        const p = pkt.protocol.toLowerCase();
        const l4 = pkt.l4Protocol?.toLowerCase();
        if (key === 'ip' || key === 'ipv4') return pkt.ipVersion === 4;
        if (key === 'ip6' || key === 'ipv6') return pkt.ipVersion === 6;
        if (key === 'tcp') return l4 === 'tcp' || p === 'tcp';
        if (key === 'udp') return l4 === 'udp' || p === 'udp';
        return p === key;
      };
    }

    throw new Error(`Unknown BPF keyword "${tok.value}"`);
  }

  try {
    const matcher = parseOr();
    if (pos < tokens.length) {
      throw new Error('Unexpected trailing tokens in BPF expression');
    }
    return { valid: true, match: matcher };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Invalid BPF syntax',
      match: () => true,
    };
  }
}
