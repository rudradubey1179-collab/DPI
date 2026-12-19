import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Search, X } from 'lucide-react';
import { buildHexRows, formatTimestamp } from '../engine/format';
import { getDisplayBytes, redactIp, redactMac } from '../engine/redaction';
import { DissectedPacket, RedactionOptions } from '../engine/types';
import { EmptyState } from './EmptyState';

interface PacketsViewProps {
  packets: DissectedPacket[];
  packetFlowMap: Map<number, string>;
  activeFlowFilter: string | null;
  redaction: RedactionOptions;
  onClearFlowFilter: () => void;
  onOpenFile: () => void;
}

export function PacketsView({
  packets,
  packetFlowMap,
  activeFlowFilter,
  redaction,
  onClearFlowFilter,
  onOpenFile,
}: PacketsViewProps) {
  const [query, setQuery] = useState('');
  const [protocolFilter, setProtocolFilter] = useState('all');
  const [selectedPacketId, setSelectedPacketId] = useState<number | null>(null);
  const [expandedLayers, setExpandedLayers] = useState<Record<string, boolean>>({
    L2: true,
    L3: true,
    L4: true,
    L7: true,
    ERR: true,
  });
  const [highlightRange, setHighlightRange] = useState<[number, number] | null>(null);

  const protocols = useMemo(() => {
    return Array.from(new Set(packets.map((p) => p.protocol))).sort();
  }, [packets]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return packets.filter((p) => {
      if (activeFlowFilter && packetFlowMap.get(p.id) !== activeFlowFilter) return false;
      if (protocolFilter !== 'all' && p.protocol !== protocolFilter) return false;
      if (!q) return true;
      const hay = [
        p.id,
        p.protocol,
        p.srcIp ?? '',
        p.dstIp ?? '',
        redactIp(p.srcIp, redaction.ipMode),
        redactIp(p.dstIp, redaction.ipMode),
        p.info,
        p.tls?.sni ?? '',
        p.dns?.queries[0]?.name ?? '',
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [packets, packetFlowMap, activeFlowFilter, protocolFilter, query, redaction.ipMode]);

  const selectedPacket = useMemo(() => {
    if (filtered.length === 0) return null;
    if (selectedPacketId !== null) {
      const found = filtered.find((p) => p.id === selectedPacketId);
      if (found) return found;
    }
    return filtered[0];
  }, [filtered, selectedPacketId]);

  const hexRows = useMemo(() => {
    if (!selectedPacket) return [];
    const bytes = getDisplayBytes(selectedPacket, redaction.stripPayload);
    return buildHexRows(bytes, 16);
  }, [selectedPacket, redaction.stripPayload]);

  const toggleLayer = (key: string) => {
    setExpandedLayers((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  if (packets.length === 0) {
    return (
      <EmptyState
        message="No packets captured"
        actionLabel="Open file"
        onAction={onOpenFile}
      />
    );
  }

  return (
    <div className="space-y-4">
      {/* Search & Filter */}
      <section className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] p-2">
        <div className="flex flex-col sm:flex-row gap-2">
          <div className="relative flex-1">
            <Search
              className="w-4 h-4 text-[var(--ink-tertiary)] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
              strokeWidth={1.75}
            />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search"
              aria-label="Search packets"
              className="w-full h-11 pl-10 pr-4 rounded-[16px] squircle bg-[var(--surface-2)] text-[14px] text-[var(--ink-primary)] placeholder:text-[var(--ink-tertiary)] border border-transparent focus:border-[var(--hairline-active)] outline-none"
            />
          </div>
          <div className="relative sm:w-44">
            <select
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value)}
              aria-label="Protocol filter"
              className="appearance-none w-full h-11 pl-3.5 pr-9 rounded-[16px] squircle bg-[var(--surface-2)] text-[14px] text-[var(--ink-primary)] border border-transparent focus:border-[var(--hairline-active)] outline-none cursor-pointer"
            >
              <option value="all">Protocol</option>
              {protocols.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
            <ChevronDown
              className="w-4 h-4 text-[var(--ink-tertiary)] pointer-events-none absolute right-3.5 top-1/2 -translate-y-1/2"
              strokeWidth={1.75}
            />
          </div>
          {activeFlowFilter && (
            <button
              type="button"
              onClick={onClearFlowFilter}
              className="inline-flex items-center justify-center gap-1.5 h-11 px-4 rounded-[16px] squircle bg-[var(--accent-soft)] text-[var(--accent)] text-[13px] font-medium whitespace-nowrap shrink-0 cursor-pointer active:scale-[0.97]"
            >
              <span className="font-mono-tabular">{activeFlowFilter}</span>
              <X className="w-3.5 h-3.5" strokeWidth={1.75} />
            </button>
          )}
        </div>
      </section>

      {filtered.length === 0 ? (
        <EmptyState message="No matching packets" />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          {/* Left: Packet list */}
          <section className="xl:col-span-6 rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] overflow-hidden">
            <div className="max-h-[640px] overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 z-10 bg-[var(--surface-1)] border-b border-[var(--hairline)] text-[12px] font-medium text-[var(--ink-secondary)]">
                  <tr>
                    <th className="py-2.5 pl-4 pr-2 w-12">No</th>
                    <th className="py-2.5 px-2 w-24">Time</th>
                    <th className="py-2.5 px-2 w-20">Protocol</th>
                    <th className="py-2.5 px-2">Summary</th>
                    <th className="py-2.5 pl-2 pr-4 text-right w-16">Len</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((pkt, idx) => {
                    const selected = selectedPacket?.id === pkt.id;
                    return (
                      <tr
                        key={pkt.id}
                        onClick={() => {
                          setSelectedPacketId(pkt.id);
                          setHighlightRange(null);
                        }}
                        className={`cursor-pointer transition-colors duration-150 ${
                          selected
                            ? 'bg-[var(--accent-soft)]'
                            : 'hover:bg-[var(--surface-2)]'
                        } ${idx < filtered.length - 1 ? 'border-b border-[var(--hairline)]' : ''}`}
                      >
                        <td className="py-2.5 pl-4 pr-2 text-[12px] font-mono-tabular text-[var(--ink-secondary)]">
                          {pkt.id}
                        </td>
                        <td className="py-2.5 px-2 text-[12px] font-mono-tabular text-[var(--ink-secondary)] whitespace-nowrap">
                          {formatTimestamp(pkt.timestampMs)}
                        </td>
                        <td
                          className={`py-2.5 px-2 text-[12px] font-medium whitespace-nowrap ${
                            pkt.malformed
                              ? 'text-[var(--semantic-red)]'
                              : selected
                                ? 'text-[var(--accent)]'
                                : 'text-[var(--ink-primary)]'
                          }`}
                        >
                          {pkt.protocol}
                        </td>
                        <td className="py-2.5 px-2 text-[12px] text-[var(--ink-primary)] max-w-[260px] truncate">
                          {redaction.stripPayload ? `${pkt.protocol} metadata` : pkt.info}
                        </td>
                        <td className="py-2.5 pl-2 pr-4 text-[12px] font-mono-tabular text-right text-[var(--ink-secondary)]">
                          {pkt.originalLength}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          {/* Right: Layered Dissection + Hex View */}
          {selectedPacket && (
            <section className="xl:col-span-6 space-y-4">
              {/* Layer Tree */}
              <div className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] p-2">
                <div className="px-3 pt-2 pb-2.5 flex items-baseline justify-between gap-3">
                  <div className="flex items-center gap-2 text-[14px]">
                    <span className="font-semibold text-[var(--ink-primary)] tabular-nums">
                      Frame {selectedPacket.id}
                    </span>
                    <span className="text-[var(--ink-tertiary)]" aria-hidden="true">·</span>
                    <span className="text-[var(--ink-secondary)] tabular-nums">
                      {selectedPacket.originalLength} bytes
                    </span>
                    <span className="text-[var(--ink-tertiary)]" aria-hidden="true">·</span>
                    <span className="text-[var(--ink-secondary)] font-mono-tabular">
                      {selectedPacket.interfaceName}
                    </span>
                  </div>
                  {packetFlowMap.get(selectedPacket.id) && (
                    <span className="text-[12px] font-mono-tabular text-[var(--ink-secondary)]">
                      {packetFlowMap.get(selectedPacket.id)}
                    </span>
                  )}
                </div>

                <div className="space-y-1.5">
                  {selectedPacket.layers.map((layer) => {
                    const key = `${layer.level}-${layer.title}`;
                    const open = expandedLayers[layer.level] ?? true;
                    const activeLayer =
                      highlightRange &&
                      highlightRange[0] === layer.byteStart &&
                      highlightRange[1] === layer.byteEnd;

                    return (
                      <div
                        key={key}
                        className="rounded-[16px] squircle bg-[var(--surface-2)] overflow-hidden"
                      >
                        <button
                          type="button"
                          onClick={() => {
                            toggleLayer(layer.level);
                            setHighlightRange([layer.byteStart, layer.byteEnd]);
                          }}
                          className={`w-full text-left flex items-center justify-between gap-3 px-3.5 py-2.5 transition-colors cursor-pointer ${
                            activeLayer ? 'bg-[var(--accent-soft)]' : 'hover:bg-[var(--surface-3)]'
                          }`}
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            {open ? (
                              <ChevronDown className="w-3.5 h-3.5 text-[var(--ink-tertiary)] shrink-0" strokeWidth={1.75} />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5 text-[var(--ink-tertiary)] shrink-0" strokeWidth={1.75} />
                            )}
                            <span
                              className={`text-[12px] font-mono-tabular font-medium shrink-0 ${
                                layer.level === 'ERR' ? 'text-[var(--semantic-red)]' : 'text-[var(--accent)]'
                              }`}
                            >
                              {layer.level}
                            </span>
                            <span className="text-[13px] font-medium text-[var(--ink-primary)] whitespace-nowrap">
                              {layer.title}
                            </span>
                          </div>
                          <span className="text-[12px] text-[var(--ink-secondary)] truncate font-mono-tabular">
                            {redaction.stripPayload && layer.level === 'L7'
                              ? 'Redacted'
                              : layer.level === 'L2' && redaction.zeroMac
                                ? '00:00:00:00:00:00'
                                : layer.summary}
                          </span>
                        </button>

                        {open && (
                          <div className="px-3.5 pb-2.5 pt-0.5 space-y-1">
                            {layer.fields.map((field, fIdx) => {
                              const isHighlighted =
                                highlightRange &&
                                highlightRange[0] === field.byteStart &&
                                highlightRange[1] === field.byteEnd;

                              let displayValue = field.value;
                              if (redaction.zeroMac && field.label.includes('MAC')) {
                                displayValue = redactMac(field.value, true);
                              } else if (redaction.ipMode !== 'none' && field.label.includes('IP')) {
                                displayValue = redactIp(field.value, redaction.ipMode);
                              } else if (redaction.stripPayload && layer.level === 'L7') {
                                displayValue = 'Redacted';
                              }

                              return (
                                <button
                                  key={`${field.label}-${fIdx}`}
                                  type="button"
                                  onClick={() => setHighlightRange([field.byteStart, field.byteEnd])}
                                  className={`w-full text-left flex items-baseline justify-between gap-4 px-2.5 py-1.5 rounded-[10px] text-[12px] transition-colors cursor-pointer ${
                                    isHighlighted
                                      ? 'bg-[var(--accent-soft)] text-[var(--ink-primary)]'
                                      : 'hover:bg-[var(--surface-3)] text-[var(--ink-secondary)]'
                                  }`}
                                >
                                  <span className="shrink-0">{field.label}</span>
                                  <span className="font-mono-tabular text-[var(--ink-primary)] text-right break-all">
                                    {displayValue}
                                  </span>
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Hex + ASCII Inspector */}
              <div className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] p-2">
                <div className="rounded-[16px] squircle bg-[var(--surface-2)] p-4">
                  <div className="flex items-center justify-between mb-3">
                    <span className="text-[13px] font-medium text-[var(--ink-primary)]">
                      Hex view
                    </span>
                    <span className="text-[12px] font-mono-tabular text-[var(--ink-secondary)]">
                      {redaction.stripPayload ? 'Payload zeroed' : `${selectedPacket.raw.length} bytes`}
                    </span>
                  </div>
                  <div className="overflow-x-auto max-h-[260px] overflow-y-auto">
                    <div className="font-mono-tabular text-[12px] leading-[1.65] min-w-[520px]">
                      {hexRows.map((row) => (
                        <div key={row.offset} className="flex items-center gap-4">
                          <span className="text-[var(--ink-tertiary)] w-10 shrink-0 select-none">
                            {row.offset}
                          </span>
                          <div className="flex items-center gap-1 flex-1">
                            {row.bytes.map((b) => {
                              const inRange =
                                highlightRange !== null &&
                                b.index >= highlightRange[0] &&
                                b.index < highlightRange[1];
                              const isStripped =
                                redaction.stripPayload && b.index >= selectedPacket.payloadOffset;
                              return (
                                <span
                                  key={b.index}
                                  className={`px-0.5 rounded-[4px] ${
                                    inRange
                                      ? 'bg-[var(--accent-soft)] text-[var(--accent)] font-medium'
                                      : isStripped
                                        ? 'text-[var(--ink-tertiary)]'
                                        : 'text-[var(--ink-primary)]'
                                  }`}
                                >
                                  {b.hex}
                                </span>
                              );
                            })}
                          </div>
                          <div className="text-[var(--ink-secondary)] tracking-normal w-28 shrink-0">
                            {row.bytes.map((b) => b.ascii).join('')}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
