import React from 'react';
import { FolderOpen, Trash2, ChevronRight } from 'lucide-react';
import { formatBytes, formatCount, formatDuration, formatTimestamp } from '../engine/format';
import { redactIp } from '../engine/redaction';
import {
  CaptureSettings,
  DetectionAlert,
  FlowRecord,
  ProtocolStat,
} from '../engine/types';
import { EmptyState } from './EmptyState';

interface OverviewViewProps {
  packetCount: number;
  totalBytes: number;
  flowCount: number;
  alertCount: number;
  protocolStats: ProtocolStat[];
  recentAlerts: DetectionAlert[];
  topFlows: FlowRecord[];
  sourceLabel: string;
  settings: CaptureSettings;
  onOpenFile: () => void;
  onClear: () => void;
  onSelectFlow: (flowId: string) => void;
  onNavigateAlerts: () => void;
  onNavigateFlows: () => void;
}

export function OverviewView({
  packetCount,
  totalBytes,
  flowCount,
  alertCount,
  protocolStats,
  recentAlerts,
  topFlows,
  sourceLabel,
  settings,
  onOpenFile,
  onClear,
  onSelectFlow,
  onNavigateAlerts,
  onNavigateFlows,
}: OverviewViewProps) {
  const kpis = [
    { label: 'Packets', value: formatCount(packetCount) },
    { label: 'Bytes', value: formatBytes(totalBytes) },
    { label: 'Flows', value: formatCount(flowCount) },
    { label: 'Alerts', value: formatCount(alertCount) },
  ];

  const isEmpty = packetCount === 0;

  return (
    <div className="space-y-4">
      {/* Capture control bar */}
      <section className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] p-2">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-[16px] squircle bg-[var(--surface-2)] px-4 py-3">
          <div className="flex items-center gap-3 min-w-0">
            <span
              className={`h-2 w-2 rounded-full shrink-0 ${
                packetCount > 0
                  ? 'bg-[var(--semantic-green)]'
                  : 'bg-[var(--ink-tertiary)]'
              }`}
              aria-hidden="true"
            />
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[14px] min-w-0">
              <span className="font-medium text-[var(--ink-primary)] whitespace-nowrap">
                {packetCount > 0 ? 'Loaded' : 'Idle'}
              </span>
              <span className="text-[var(--ink-tertiary)]" aria-hidden="true">·</span>
              <span className="text-[var(--ink-secondary)] font-mono-tabular truncate max-w-[220px]">
                {settings.interfaceName}
              </span>
              <span className="text-[var(--ink-tertiary)]" aria-hidden="true">·</span>
              <span className="text-[var(--ink-secondary)] truncate max-w-[220px]">
                {sourceLabel}
              </span>
              {settings.bpfFilter.trim() && (
                <>
                  <span className="text-[var(--ink-tertiary)]" aria-hidden="true">·</span>
                  <span className="text-[var(--accent)] font-mono-tabular truncate max-w-[180px]">
                    {settings.bpfFilter}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onOpenFile}
              className="inline-flex items-center gap-2 h-10 px-4 rounded-full bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-white text-[13px] font-medium whitespace-nowrap shrink-0 transition-all duration-150 cursor-pointer active:scale-[0.97]"
            >
              <FolderOpen className="w-3.5 h-3.5" strokeWidth={1.75} />
              <span>Open file</span>
            </button>
            {packetCount > 0 && (
              <button
                type="button"
                onClick={onClear}
                aria-label="Clear captured packets"
                className="inline-flex items-center justify-center h-10 w-10 rounded-full border border-[var(--hairline)] bg-[var(--surface-1)] hover:bg-[var(--surface-3)] text-[var(--ink-secondary)] hover:text-[var(--semantic-red)] transition-all duration-150 cursor-pointer active:scale-[0.97] shrink-0"
              >
                <Trash2 className="w-4 h-4" strokeWidth={1.75} />
              </button>
            )}
          </div>
        </div>
      </section>

      {/* Summary KPIs (label + value only) */}
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-3" aria-label="Capture summary">
        {kpis.map((item) => (
          <div
            key={item.label}
            className="rounded-[20px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] px-5 py-4"
          >
            <div className="text-[13px] text-[var(--ink-secondary)]">{item.label}</div>
            <div className="mt-1.5 text-[28px] font-semibold tracking-[-0.025em] leading-[1.15] text-[var(--ink-primary)] tabular-nums">
              {item.value}
            </div>
          </div>
        ))}
      </section>

      {isEmpty ? (
        <EmptyState
          message="No packets captured"
          actionLabel="Open file"
          onAction={onOpenFile}
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
          {/* Protocol Distribution */}
          <section className="lg:col-span-5 rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] p-5 flex flex-col">
            <div className="flex items-baseline justify-between mb-4">
              <h2 className="text-[16px] font-semibold tracking-[-0.015em] text-[var(--ink-primary)]">
                Protocols
              </h2>
              <span className="text-[12px] text-[var(--ink-secondary)] tabular-nums">
                {protocolStats.length} active
              </span>
            </div>
            <div className="space-y-2.5 flex-1">
              {protocolStats.slice(0, 11).map((stat, idx) => (
                <div key={stat.protocol} className="space-y-1.5">
                  <div className="flex items-center justify-between text-[13px]">
                    <span className="font-medium text-[var(--ink-primary)]">{stat.protocol}</span>
                    <div className="flex items-center gap-2 tabular-nums text-[var(--ink-secondary)]">
                      <span>{formatCount(stat.packets)}</span>
                      <span className="text-[var(--ink-tertiary)]" aria-hidden="true">·</span>
                      <span className="w-12 text-right">{stat.percentage.toFixed(1)}%</span>
                    </div>
                  </div>
                  <div className="h-2 w-full rounded-full bg-[var(--surface-3)] overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all duration-300 spring-fluid"
                      style={{
                        width: `${Math.max(stat.percentage, 2)}%`,
                        backgroundColor:
                          stat.protocol === 'Malformed'
                            ? 'var(--semantic-red)'
                            : idx === 0
                              ? 'var(--accent)'
                              : `rgba(${idx < 3 ? '10, 132, 255' : '152, 152, 159'}, ${Math.max(0.28, 0.72 - idx * 0.1)})`,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Right column: Recent Alerts & Top Flows */}
          <div className="lg:col-span-7 flex flex-col gap-4">
            <section className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] overflow-hidden">
              <div className="flex items-center justify-between px-5 pt-4 pb-3">
                <h2 className="text-[16px] font-semibold tracking-[-0.015em] text-[var(--ink-primary)]">
                  Top flows
                </h2>
                <button
                  type="button"
                  onClick={onNavigateFlows}
                  className="inline-flex items-center gap-1 text-[13px] font-medium text-[var(--accent)] hover:opacity-80 transition-opacity cursor-pointer"
                >
                  <span>View all</span>
                  <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.75} />
                </button>
              </div>
              <div>
                {topFlows.slice(0, 4).map((flow, idx, arr) => (
                  <button
                    key={flow.id}
                    type="button"
                    onClick={() => onSelectFlow(flow.id)}
                    className={`w-full text-left flex items-center justify-between gap-4 px-5 py-3 hover:bg-[var(--surface-2)] transition-colors duration-150 cursor-pointer ${
                      idx < arr.length - 1 ? 'relative' : ''
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 text-[13px]">
                        <span className="font-medium text-[var(--ink-primary)] font-mono-tabular truncate">
                          {redactIp(flow.srcIp, settings.redaction.ipMode)}:{flow.srcPort}
                        </span>
                        <span className="text-[var(--ink-tertiary)]">→</span>
                        <span className="font-medium text-[var(--ink-primary)] font-mono-tabular truncate">
                          {redactIp(flow.dstIp, settings.redaction.ipMode)}:{flow.dstPort}
                        </span>
                      </div>
                      <div className="mt-0.5 flex items-center gap-1.5 text-[12px] text-[var(--ink-secondary)]">
                        <span>{flow.protocol}</span>
                        <span aria-hidden="true">·</span>
                        <span>{flow.tcpState}</span>
                        {(flow.sni || flow.dnsQuery || flow.httpHost) && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="truncate">{flow.sni ?? flow.dnsQuery ?? flow.httpHost}</span>
                          </>
                        )}
                      </div>
                    </div>
                    <div className="text-right shrink-0 tabular-nums">
                      <div className="text-[13px] font-medium text-[var(--ink-primary)]">
                        {formatBytes(flow.bytes)}
                      </div>
                      <div className="text-[12px] text-[var(--ink-secondary)]">
                        {formatDuration(flow.durationMs)}
                      </div>
                    </div>
                    {idx < arr.length - 1 && (
                      <span
                        aria-hidden="true"
                        className="absolute bottom-0 left-5 right-5 h-px bg-[var(--hairline)]"
                      />
                    )}
                  </button>
                ))}
              </div>
            </section>

            <section className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] overflow-hidden flex-1">
              <div className="flex items-center justify-between px-5 pt-4 pb-3">
                <h2 className="text-[16px] font-semibold tracking-[-0.015em] text-[var(--ink-primary)]">
                  Recent alerts
                </h2>
                <button
                  type="button"
                  onClick={onNavigateAlerts}
                  className="inline-flex items-center gap-1 text-[13px] font-medium text-[var(--accent)] hover:opacity-80 transition-opacity cursor-pointer"
                >
                  <span>View all</span>
                  <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.75} />
                </button>
              </div>
              {recentAlerts.length === 0 ? (
                <div className="px-5 pb-6 pt-2 text-[14px] text-[var(--ink-secondary)]">
                  No anomalies detected
                </div>
              ) : (
                <div>
                  {recentAlerts.slice(0, 3).map((alert, idx, arr) => {
                    const sevColor =
                      alert.severity === 'critical'
                        ? 'var(--semantic-red)'
                        : alert.severity === 'warning'
                          ? 'var(--semantic-amber)'
                          : 'var(--accent)';
                    return (
                      <button
                        key={alert.id}
                        type="button"
                        onClick={() => (alert.flowId ? onSelectFlow(alert.flowId) : onNavigateAlerts())}
                        className="relative w-full text-left flex items-center justify-between gap-4 px-5 py-3 hover:bg-[var(--surface-2)] transition-colors duration-150 cursor-pointer"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2 text-[13px]">
                            <span
                              className="font-medium capitalize"
                              style={{ color: sevColor }}
                            >
                              {alert.severity}
                            </span>
                            <span className="text-[var(--ink-tertiary)]" aria-hidden="true">·</span>
                            <span className="font-medium text-[var(--ink-primary)] truncate">
                              {alert.title}
                            </span>
                          </div>
                          <div className="mt-0.5 text-[12px] text-[var(--ink-secondary)] truncate">
                            {alert.ruleId} · {alert.summary}
                          </div>
                        </div>
                        <span className="text-[12px] text-[var(--ink-secondary)] font-mono-tabular shrink-0">
                          {formatTimestamp(alert.timestampMs)}
                        </span>
                        {idx < arr.length - 1 && (
                          <span
                            aria-hidden="true"
                            className="absolute bottom-0 left-5 right-5 h-px bg-[var(--hairline)]"
                          />
                        )}
                      </button>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
