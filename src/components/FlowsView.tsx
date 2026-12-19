import React, { useMemo, useState } from 'react';
import { Search, ChevronDown, ChevronRight } from 'lucide-react';
import { formatBytes, formatCount, formatDuration } from '../engine/format';
import { redactIp } from '../engine/redaction';
import { FlowRecord, RedactionOptions } from '../engine/types';
import { EmptyState } from './EmptyState';

interface FlowsViewProps {
  flows: FlowRecord[];
  interfaces: string[];
  redaction: RedactionOptions;
  onSelectFlow: (flowId: string) => void;
  onOpenFile: () => void;
}

export function FlowsView({
  flows,
  interfaces,
  redaction,
  onSelectFlow,
  onOpenFile,
}: FlowsViewProps) {
  const [query, setQuery] = useState('');
  const [protocolFilter, setProtocolFilter] = useState('all');
  const [ifaceFilter, setIfaceFilter] = useState('all');

  const protocols = useMemo(() => {
    const set = new Set<string>(flows.map((f) => f.protocol));
    return Array.from(set).sort();
  }, [flows]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return flows.filter((f) => {
      if (protocolFilter !== 'all' && f.protocol !== protocolFilter) return false;
      if (ifaceFilter !== 'all' && f.interfaceName !== ifaceFilter) return false;
      if (!q) return true;
      const haystack = [
        f.id,
        f.srcIp,
        redactIp(f.srcIp, redaction.ipMode),
        f.dstIp,
        redactIp(f.dstIp, redaction.ipMode),
        String(f.srcPort),
        String(f.dstPort),
        f.protocol,
        f.tcpState,
        f.sni ?? '',
        f.dnsQuery ?? '',
        f.httpHost ?? '',
        f.ja3 ?? '',
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [flows, query, protocolFilter, ifaceFilter, redaction.ipMode]);

  if (flows.length === 0) {
    return (
      <EmptyState
        message="No flows reconstructed"
        actionLabel="Open file"
        onAction={onOpenFile}
      />
    );
  }

  return (
    <div className="space-y-4">
      {/* Filter bar */}
      <section className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] p-2">
        <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
          <div className="sm:col-span-6 relative">
            <Search
              className="w-4 h-4 text-[var(--ink-tertiary)] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
              strokeWidth={1.75}
            />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search"
              aria-label="Search flows"
              className="w-full h-11 pl-10 pr-4 rounded-[16px] squircle bg-[var(--surface-2)] text-[14px] text-[var(--ink-primary)] placeholder:text-[var(--ink-tertiary)] border border-transparent focus:border-[var(--hairline-active)] outline-none transition-colors"
            />
          </div>
          <div className="sm:col-span-3 relative">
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
          <div className="sm:col-span-3 relative">
            <select
              value={ifaceFilter}
              onChange={(e) => setIfaceFilter(e.target.value)}
              aria-label="Interface filter"
              className="appearance-none w-full h-11 pl-3.5 pr-9 rounded-[16px] squircle bg-[var(--surface-2)] text-[14px] text-[var(--ink-primary)] border border-transparent focus:border-[var(--hairline-active)] outline-none cursor-pointer"
            >
              <option value="all">Interface</option>
              {interfaces.map((iface) => (
                <option key={iface} value={iface}>
                  {iface}
                </option>
              ))}
            </select>
            <ChevronDown
              className="w-4 h-4 text-[var(--ink-tertiary)] pointer-events-none absolute right-3.5 top-1/2 -translate-y-1/2"
              strokeWidth={1.75}
            />
          </div>
        </div>
      </section>

      {/* Flow table */}
      {filtered.length === 0 ? (
        <EmptyState message="No matching flows" />
      ) : (
        <section className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse min-w-[760px]">
              <thead>
                <tr className="border-b border-[var(--hairline)] text-[12px] font-medium text-[var(--ink-secondary)]">
                  <th className="py-3 pl-5 pr-3">Flow</th>
                  <th className="py-3 px-3">Endpoints</th>
                  <th className="py-3 px-3">Protocol</th>
                  <th className="py-3 px-3">State</th>
                  <th className="py-3 px-3 text-right">Packets</th>
                  <th className="py-3 px-3 text-right">Bytes</th>
                  <th className="py-3 px-3 text-right">Duration</th>
                  <th className="py-3 pl-3 pr-5">Metadata</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((flow, idx) => (
                  <tr
                    key={flow.id}
                    onClick={() => onSelectFlow(flow.id)}
                    className={`group cursor-pointer hover:bg-[var(--surface-2)] transition-colors duration-150 ${
                      idx < filtered.length - 1 ? 'border-b border-[var(--hairline)]' : ''
                    }`}
                  >
                    <td className="py-3 pl-5 pr-3 text-[13px] font-mono-tabular text-[var(--ink-secondary)] whitespace-nowrap">
                      {flow.id}
                    </td>
                    <td className="py-3 px-3 text-[13px] font-mono-tabular text-[var(--ink-primary)] whitespace-nowrap">
                      <span>{redactIp(flow.srcIp, redaction.ipMode)}</span>
                      <span className="text-[var(--ink-tertiary)]">:{flow.srcPort}</span>
                      <span className="mx-1.5 text-[var(--ink-tertiary)]">→</span>
                      <span>{redactIp(flow.dstIp, redaction.ipMode)}</span>
                      <span className="text-[var(--ink-tertiary)]">:{flow.dstPort}</span>
                    </td>
                    <td className="py-3 px-3 text-[13px] font-medium text-[var(--ink-primary)] whitespace-nowrap">
                      {flow.protocol}
                    </td>
                    <td className="py-3 px-3 text-[12px] text-[var(--ink-secondary)] whitespace-nowrap">
                      {flow.tcpState}
                    </td>
                    <td className="py-3 px-3 text-[13px] text-right font-mono-tabular text-[var(--ink-primary)]">
                      {formatCount(flow.packets)}
                    </td>
                    <td className="py-3 px-3 text-[13px] text-right font-mono-tabular text-[var(--ink-primary)]">
                      {formatBytes(flow.bytes)}
                    </td>
                    <td className="py-3 px-3 text-[13px] text-right font-mono-tabular text-[var(--ink-secondary)] whitespace-nowrap">
                      {formatDuration(flow.durationMs)}
                    </td>
                    <td className="py-3 pl-3 pr-5 text-[13px] text-[var(--ink-secondary)]">
                      <div className="flex items-center justify-between gap-2 max-w-[220px]">
                        <span className="truncate">
                          {redaction.stripPayload
                            ? 'Stripped'
                            : flow.sni ?? flow.dnsQuery ?? flow.httpHost ?? flow.interfaceName}
                        </span>
                        <ChevronRight
                          className="w-3.5 h-3.5 text-[var(--ink-tertiary)] group-hover:text-[var(--ink-primary)] shrink-0 transition-colors"
                          strokeWidth={1.75}
                        />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
