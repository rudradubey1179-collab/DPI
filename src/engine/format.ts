export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex++;
  }
  return `${value >= 100 ? value.toFixed(0) : value >= 10 ? value.toFixed(1) : value.toFixed(2)} ${units[unitIndex]}`;
}

export function formatCount(value: number): string {
  return value.toLocaleString('en-US');
}

export function formatTimestamp(ms: number): string {
  const date = new Date(ms);
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mm = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  const frac = String(date.getUTCMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${frac}`;
}

export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '0 ms';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(2)} s`;
  const mins = Math.floor(ms / 60000);
  const secs = ((ms % 60000) / 1000).toFixed(0).padStart(2, '0');
  return `${mins}m ${secs}s`;
}

export interface HexRow {
  offset: string;
  offsetNum: number;
  bytes: Array<{ index: number; hex: string; ascii: string }>;
}

export function buildHexRows(data: Uint8Array, bytesPerRow = 16): HexRow[] {
  const rows: HexRow[] = [];
  for (let offset = 0; offset < data.length; offset += bytesPerRow) {
    const bytes: HexRow['bytes'] = [];
    for (let i = 0; i < bytesPerRow; i++) {
      const idx = offset + i;
      if (idx >= data.length) break;
      const b = data[idx];
      bytes.push({
        index: idx,
        hex: b.toString(16).padStart(2, '0'),
        ascii: b >= 32 && b <= 126 ? String.fromCharCode(b) : '.',
      });
    }
    rows.push({
      offset: offset.toString(16).padStart(4, '0'),
      offsetNum: offset,
      bytes,
    });
  }
  return rows;
}
