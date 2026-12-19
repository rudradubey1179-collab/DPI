# DPI Analyzer

A local-first Deep Packet Inspection (DPI) analyzer for offline `.pcap` and `.pcapng` capture dissection, protocol classification, bidirectional flow reconstruction, anomaly detection, and privacy-safe report exports.

Everything runs entirely inside the browser. Packet data is never uploaded to external services, and the application starts with an empty buffer—zero pre-loaded captures or synthetic demo data are shown in the UI.

## Privacy & No Personal Information Notice

This repository contains no private or personal information (PII). No real packet captures (`.pcap`/`.pcapng`/`.cap`), personal IP or MAC addresses, hostnames, DNS histories, credentials, API keys, local filesystem paths, or user-identifiable logs are committed. Automated unit tests use RFC-reserved example ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and `example.com` exclusively.

## Features

- **Offline Capture Parsing**: Client-side binary parser for `.pcap` (microsecond/nanosecond, little/big endian) and `.pcapng` (SHB, IDB, EPB) files with bounds checks for malformed or truncated frames.
- **Multi-Layer Dissection (L2–L7)**:
  - **L2–L3**: Ethernet II, VLAN (802.1Q), ARP, IPv4, IPv6, ICMP, ICMPv6.
  - **L4**: TCP (flags, window, sequence/ack tracking), UDP.
  - **L7**: DNS, HTTP/1.x, TLS handshake metadata (SNI, ALPN, version, cipher suites, JA3 MD5 fingerprint, JA4 hint), DHCP, NTP, QUIC header metadata.
- **Interactive Hex View**: Click any dissected layer or field to highlight its exact byte range in the synchronized Hex + ASCII view.
- **Flow & Session Engine**: Bidirectional 5-tuple tracking, byte/packet counters, duration calculation, TCP state progression, and protocol distribution breakdown.
- **Rule & Heuristic Detection**:
  - `DPI-101`: Malformed or truncated frame headers.
  - `DPI-201`: Potential port scan pattern (SYN probes across distinct TCP ports).
  - `DPI-301`: Cleartext HTTP usage (elevated severity on authentication paths).
  - `DPI-401` / `DPI-402`: High DNS query volume and unusually long DNS query names.
  - `DPI-501`: Legacy TLS version downgrade indicators (SSL 3.0, TLS 1.0, TLS 1.1).
  - `DPI-601`: Abnormal TCP flag combinations (`SYN+FIN`, Xmas scan flags).
- **BPF-Subset Filtering**: Filter packets by protocol, port, direction, host, CIDR subnet, and boolean operators (`and`, `or`, `not`, parentheses) with live syntax validation.
- **Privacy Redaction & Export**: Optional IP prefix masking (`/24` / `/48`) or deterministic FNV-1a pseudonymization, MAC address zeroing, and payload byte stripping applied across both the UI and exported JSON/CSV reports. Standard `.pcap` export is also supported.
- **Dual Theme Interface**: OLED dark mode (default) and crisp light mode with tabular numeric alignment and full keyboard focus visibility.

## Views

- **Overview**: Capture status bar (`Open file`, `Clear`), summary metrics (`Packets`, `Bytes`, `Flows`, `Alerts`), protocol distribution, top flows, and recent alerts.
- **Flows**: Searchable and filterable bidirectional flow table with interface and protocol filters.
- **Packets**: Split packet list with expandable L2–L7 dissection tree and synchronized byte-range hex inspector.
- **Alerts**: Severity-grouped anomalies (`Critical`, `Warning`, `Info`) with rule IDs, timestamps, and clickable flow references.
- **Settings**: Theme toggle, interface selector (populated from loaded files), BPF filter, retention limit, redaction toggles, and JSON/CSV/PCAP export actions.

## Getting Started

### Prerequisites

- Node.js 20+

### Install & Run

```bash
npm install
npm run dev
```

Open `http://localhost:3000` and click **Open file** to inspect a local `.pcap`, `.pcapng`, or `.cap` capture.

### Available Scripts

```bash
npm run dev      # Start local Vite dev server on port 3000
npm run build    # Create production build in dist/
npm run preview  # Preview production build locally
npm run lint     # Run TypeScript type checks (tsc --noEmit)
```

### Unit Tests

Unit tests use Node's built-in test runner via `tsx` and rely exclusively on isolated RFC-5737 test fixtures (`src/engine/testFixtures.ts`, never imported by the UI):

```bash
npx tsx --test src/engine/dpi.test.ts
```

## Example BPF Filters

```text
tcp and port 443
net 198.51.100.0/24 and dns
(http or tls) and not arp
src host 192.0.2.14 and dst port 53
```

## Project Structure

```text
src/
├── components/
│   ├── AlertsView.tsx
│   ├── EmptyState.tsx
│   ├── FlowsView.tsx
│   ├── OverviewView.tsx
│   ├── PacketsView.tsx
│   ├── SegmentedControl.tsx
│   └── SettingsView.tsx
├── engine/
│   ├── bpf.ts             # BPF-subset tokenizer, parser, and evaluator
│   ├── detector.ts        # Heuristic & signature anomaly detection
│   ├── dissector.ts       # Binary L2–L7 frame dissector
│   ├── dpi.test.ts        # Unit tests (node:test)
│   ├── flowEngine.ts      # Bidirectional 5-tuple flow & TCP state tracker
│   ├── format.ts          # Byte, timestamp, duration, and hex row formatters
│   ├── hash.ts            # Pure JS MD5 (JA3) and FNV-1a (IP hashing)
│   ├── pcapParser.ts      # .pcap / .pcapng parser & .pcap encoder
│   ├── redaction.ts       # IP mask/hash, MAC zeroing, payload strip, JSON/CSV export
│   ├── testFixtures.ts    # Test-only RFC-5737 fixture builder (unused by app UI)
│   └── types.ts
├── App.tsx
├── index.css
└── main.tsx
```

## Limitations

Web browsers cannot attach directly to raw network interfaces (`libpcap`/`Npcap`), so live interface capture is not available in the browser build. Capture files are parsed locally via the File API.

## Pre-Push Privacy Checklist

Before pushing changes to a public repository:

1. Confirm no `.pcap`, `.pcapng`, `.cap`, `.log`, `.db`, `.sqlite*`, `.env`, or exported CSV/JSON files are tracked (`git status`, `git ls-files`).
2. Verify any added test fixtures use only reserved documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and `example.com`.
3. Ensure no personal usernames, emails, hostnames, MAC addresses, or secrets appear in code or commit history.

## Responsible Use

Intended strictly for authorized network diagnostics, educational study, and defensive troubleshooting on networks you own or have explicit permission to monitor. This tool performs read-only passive file inspection only.
