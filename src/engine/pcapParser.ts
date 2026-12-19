import { dissectPacket } from './dissector';
import { DissectedPacket } from './types';

export interface ParsedCapture {
  format: 'pcap' | 'pcapng';
  packets: DissectedPacket[];
  skipped: number;
  error?: string;
}

export function parseCaptureFile(
  buffer: ArrayBuffer,
  interfaceName = 'offline0',
  maxPackets = 5000,
): ParsedCapture {
  const bytes = new Uint8Array(buffer);
  if (bytes.length < 12) {
    return { format: 'pcap', packets: [], skipped: 0, error: 'File too small to be a valid PCAP or PCAPNG capture.' };
  }

  const view = new DataView(buffer);
  const magicBE = view.getUint32(0, false);
  const magicLE = view.getUint32(0, true);

  // PCAPNG Section Header Block magic: 0x0A0D0D0A
  if (magicBE === 0x0a0d0d0a) {
    return parsePcapNg(view, bytes, interfaceName, maxPackets);
  }

  // Classic PCAP magic numbers
  let littleEndian: boolean;
  let nanos = false;
  if (magicLE === 0xa1b2c3d4) {
    littleEndian = true;
  } else if (magicBE === 0xa1b2c3d4) {
    littleEndian = false;
  } else if (magicLE === 0xa1b23c4d) {
    littleEndian = true;
    nanos = true;
  } else if (magicBE === 0xa1b23c4d) {
    littleEndian = false;
    nanos = true;
  } else {
    return {
      format: 'pcap',
      packets: [],
      skipped: 0,
      error: 'Unrecognized capture magic header. Expected .pcap or .pcapng.',
    };
  }

  if (bytes.length < 24) {
    return { format: 'pcap', packets: [], skipped: 0, error: 'Truncated PCAP global header.' };
  }

  const packets: DissectedPacket[] = [];
  let offset = 24;
  let skipped = 0;
  let id = 1;

  while (offset + 16 <= bytes.length && packets.length < maxPackets) {
    const tsSec = view.getUint32(offset, littleEndian);
    const tsSub = view.getUint32(offset + 4, littleEndian);
    const inclLen = view.getUint32(offset + 8, littleEndian);
    const origLen = view.getUint32(offset + 12, littleEndian);
    offset += 16;

    if (inclLen > 262144 || offset + inclLen > bytes.length) {
      skipped++;
      break;
    }

    const raw = bytes.slice(offset, offset + inclLen);
    offset += inclLen;

    const timestampMs = tsSec * 1000 + (nanos ? tsSub / 1e6 : tsSub / 1e3);
    packets.push(
      dissectPacket({
        id: id++,
        timestampMs,
        originalLength: origLen,
        interfaceName,
        raw,
      }),
    );
  }

  return { format: 'pcap', packets, skipped };
}

function parsePcapNg(
  view: DataView,
  bytes: Uint8Array,
  interfaceName: string,
  maxPackets: number,
): ParsedCapture {
  const packets: DissectedPacket[] = [];
  let offset = 0;
  let littleEndian = true;
  let skipped = 0;
  let id = 1;
  const ifNames = new Map<number, string>();
  let nextIfIndex = 0;

  while (offset + 12 <= bytes.length && packets.length < maxPackets) {
    // Check SHB byte order magic
    const peekTypeBE = view.getUint32(offset, false);
    if (peekTypeBE === 0x0a0d0d0a && offset + 12 <= bytes.length) {
      const bomLE = view.getUint32(offset + 8, true);
      littleEndian = bomLE === 0x1a2b3c4d;
    }

    const blockType = view.getUint32(offset, littleEndian);
    const blockLen = view.getUint32(offset + 4, littleEndian);

    if (blockLen < 12 || offset + blockLen > bytes.length) {
      skipped++;
      break;
    }

    if (blockType === 0x00000001) {
      // Interface Description Block
      let name = `${interfaceName}-${nextIfIndex}`;
      let optOff = offset + 16;
      const optEnd = offset + blockLen - 4;
      while (optOff + 4 <= optEnd) {
        const optCode = view.getUint16(optOff, littleEndian);
        const optLen = view.getUint16(optOff + 2, littleEndian);
        optOff += 4;
        if (optCode === 0) break;
        if (optOff + optLen > optEnd) break;
        if (optCode === 2 && optLen > 0) {
          name = new TextDecoder().decode(bytes.slice(optOff, optOff + optLen));
        }
        optOff += Math.ceil(optLen / 4) * 4;
      }
      ifNames.set(nextIfIndex++, name);
    } else if (blockType === 0x00000006 && blockLen >= 32) {
      // Enhanced Packet Block
      const ifId = view.getUint32(offset + 8, littleEndian);
      const tsHigh = view.getUint32(offset + 12, littleEndian);
      const tsLow = view.getUint32(offset + 16, littleEndian);
      const capLen = view.getUint32(offset + 20, littleEndian);
      const origLen = view.getUint32(offset + 24, littleEndian);
      const dataStart = offset + 28;
      if (dataStart + capLen <= offset + blockLen - 4 && capLen <= 262144) {
        const raw = bytes.slice(dataStart, dataStart + capLen);
        const tsUs = tsHigh * 0x100000000 + tsLow;
        packets.push(
          dissectPacket({
            id: id++,
            timestampMs: tsUs / 1000,
            originalLength: origLen,
            interfaceName: ifNames.get(ifId) ?? interfaceName,
            raw,
          }),
        );
      } else {
        skipped++;
      }
    }

    offset += blockLen;
  }

  return { format: 'pcapng', packets, skipped };
}

/**
 * Serialize raw Ethernet frames into a standard little-endian PCAP binary.
 */
export function encodePcapFile(
  frames: Array<{ timestampMs: number; raw: Uint8Array }>,
): Uint8Array {
  let totalSize = 24;
  for (const frame of frames) {
    totalSize += 16 + frame.raw.length;
  }
  const buffer = new ArrayBuffer(totalSize);
  const view = new DataView(buffer);
  const out = new Uint8Array(buffer);

  // Global Header
  view.setUint32(0, 0xa1b2c3d4, true); // magic (little-endian, microseconds)
  view.setUint16(4, 2, true); // major version
  view.setUint16(6, 4, true); // minor version
  view.setInt32(8, 0, true); // thiszone
  view.setUint32(12, 0, true); // sigfigs
  view.setUint32(16, 65535, true); // snaplen
  view.setUint32(20, 1, true); // LINKTYPE_ETHERNET

  let offset = 24;
  for (const frame of frames) {
    const sec = Math.floor(frame.timestampMs / 1000);
    const usec = Math.round((frame.timestampMs - sec * 1000) * 1000);
    view.setUint32(offset, sec >>> 0, true);
    view.setUint32(offset + 4, usec >>> 0, true);
    view.setUint32(offset + 8, frame.raw.length, true);
    view.setUint32(offset + 12, frame.raw.length, true);
    offset += 16;
    out.set(frame.raw, offset);
    offset += frame.raw.length;
  }

  return out;
}
