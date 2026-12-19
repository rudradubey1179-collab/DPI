export type ProtocolName =
  | 'TLS'
  | 'HTTP'
  | 'DNS'
  | 'QUIC'
  | 'DHCP'
  | 'NTP'
  | 'TCP'
  | 'UDP'
  | 'ICMP'
  | 'ICMPv6'
  | 'ARP'
  | 'Ethernet'
  | 'Malformed';

export type LayerLevel = 'L2' | 'L3' | 'L4' | 'L7' | 'ERR';

export type AlertSeverity = 'critical' | 'warning' | 'info';

export type TcpState =
  | 'SYN_SENT'
  | 'SYN_ACK'
  | 'ESTABLISHED'
  | 'FIN_WAIT'
  | 'CLOSED'
  | 'RESET'
  | 'STATELESS'
  | 'ACTIVE';

export interface DissectionField {
  label: string;
  value: string;
  byteStart: number;
  byteEnd: number;
}

export interface DissectionLayer {
  level: LayerLevel;
  title: string;
  summary: string;
  byteStart: number;
  byteEnd: number;
  fields: DissectionField[];
}

export interface TlsMetadata {
  version: string;
  recordType: string;
  handshakeType: string;
  sni?: string;
  alpn: string[];
  cipherSuites: string[];
  selectedCipher?: string;
  ja3?: string;
  ja3Raw?: string;
  ja4?: string;
}

export interface DnsMetadata {
  transactionId: string;
  isResponse: boolean;
  queryCount: number;
  answerCount: number;
  queries: Array<{ name: string; type: string; class: string }>;
  rcode: string;
}

export interface HttpMetadata {
  isResponse: boolean;
  method?: string;
  path?: string;
  host?: string;
  statusCode?: number;
  statusText?: string;
  version: string;
  contentType?: string;
  contentLength?: number;
  headers: Record<string, string>;
}

export interface QuicMetadata {
  headerForm: 'Long' | 'Short';
  version?: string;
  packetType?: string;
  dcidLength: number;
  scidLength?: number;
}

export interface DhcpMetadata {
  messageType: string;
  op: string;
  transactionId: string;
  assignedIp?: string;
  serverIp?: string;
}

export interface NtpMetadata {
  version: number;
  mode: string;
  stratum: number;
}

export interface DissectedPacket {
  id: number;
  timestampMs: number;
  captureLength: number;
  originalLength: number;
  interfaceName: string;
  raw: Uint8Array;
  payloadOffset: number;
  protocol: ProtocolName;
  l4Protocol?: 'TCP' | 'UDP' | 'ICMP' | 'ICMPv6';
  srcMac?: string;
  dstMac?: string;
  vlanId?: number;
  etherType?: string;
  srcIp?: string;
  dstIp?: string;
  ipVersion?: 4 | 6;
  ttl?: number;
  srcPort?: number;
  dstPort?: number;
  tcpFlags?: string[];
  tcpSeq?: number;
  tcpAck?: number;
  tcpWindow?: number;
  info: string;
  malformed?: boolean;
  malformedReason?: string;
  layers: DissectionLayer[];
  flowId?: string;
  tls?: TlsMetadata;
  dns?: DnsMetadata;
  http?: HttpMetadata;
  quic?: QuicMetadata;
  dhcp?: DhcpMetadata;
  ntp?: NtpMetadata;
}

export interface FlowRecord {
  id: string;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  transport: string;
  protocol: ProtocolName;
  interfaceName: string;
  packets: number;
  bytes: number;
  firstSeenMs: number;
  lastSeenMs: number;
  durationMs: number;
  tcpState: TcpState;
  sni?: string;
  dnsQuery?: string;
  httpHost?: string;
  ja3?: string;
  packetIds: number[];
  alertCount: number;
}

export interface DetectionAlert {
  id: string;
  ruleId: string;
  severity: AlertSeverity;
  title: string;
  summary: string;
  timestampMs: number;
  flowId?: string;
  packetId?: number;
  srcIp?: string;
  dstIp?: string;
  protocol?: ProtocolName;
}

export type IpRedactionMode = 'none' | 'mask' | 'hash';

export interface RedactionOptions {
  ipMode: IpRedactionMode;
  zeroMac: boolean;
  stripPayload: boolean;
}

export interface CaptureSettings {
  interfaceName: string;
  bpfFilter: string;
  retentionLimit: number;
  redaction: RedactionOptions;
}

export interface ProtocolStat {
  protocol: ProtocolName;
  packets: number;
  bytes: number;
  percentage: number;
}

export type ActiveTab = 'overview' | 'flows' | 'packets' | 'alerts' | 'settings';
