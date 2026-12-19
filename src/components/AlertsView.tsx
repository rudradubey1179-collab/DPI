import React, { useMemo } from 'react';
import { ChevronRight } from 'lucide-react';
import { formatTimestamp } from '../engine/format';
import { redactIp } from '../engine/redaction';
import { AlertSeverity, DetectionAlert, RedactionOptions } from '../engine/types';
import { EmptyState } from './EmptyState';

interface AlertsViewProps {
  alerts: DetectionAlert[];
  redaction: RedactionOptions;
  onSelectFlow: (flowId: string) => void;
}

const SEVERITY_GROUPS: Array<{ key: AlertSeverity; label: string; colorVar: string }> = [
  { key: 'critical', label: 'Critical', colorVar: 'var(--semantic-red)' },
  { key: 'warning', label: 'Warning', colorVar: 'var(--semantic-amber)' },
  { key: 'info', label: 'Info', colorVar: 'var(--accent)' },
];

export function AlertsView({ alerts, redaction, onSelectFlow }: AlertsViewProps) {
  const grouped = useMemo(() => {
    const map: Record<AlertSeverity, DetectionAlert[]> = {
      critical: [],
      warning: [],
      info: [],
    };
    for (const a of alerts) {
      map[a.severity].push(a);
    }
    return map;
  }, [alerts]);

  if (alerts.length === 0) {
    return <EmptyState message="No alerts triggered" />;
  }

  return (
    <div className="space-y-4">
      {SEVERITY_GROUPS.map((group) => {
        const items = grouped[group.key];
        if (items.length === 0) return null;

        return (
          <section
            key={group.key}
            className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] overflow-hidden"
          >
            <div className="flex items-center justify-between px-5 pt-4 pb-3">
              <h2
                className="text-[16px] font-semibold tracking-[-0.015em]"
                style={{ color: group.colorVar }}
              >
                {group.label}
              </h2>
              <span className="text-[13px] font-mono-tabular text-[var(--ink-secondary)]">
                {items.length}
              </span>
            </div>

            <div>
              {items.map((alert, idx) => (
                <div
                  key={alert.id}
                  className="relative flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-3.5 hover:bg-[var(--surface-2)] transition-colors duration-150"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[14px]">
                      <span className="font-medium text-[var(--ink-primary)]">
                        {alert.title}
                      </span>
                      <span className="text-[var(--ink-tertiary)]" aria-hidden="true">·</span>
                      <span className="text-[12px] font-mono-tabular text-[var(--ink-secondary)]">
                        {alert.ruleId}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[13px] text-[var(--ink-secondary)]">
                      <span>{alert.summary}</span>
                      {alert.srcIp && (
                        <>
                          <span className="text-[var(--ink-tertiary)]" aria-hidden="true">·</span>
                          <span className="font-mono-tabular">
                            {redactIp(alert.srcIp, redaction.ipMode)}
                          </span>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-4 shrink-0">
                    <span className="text-[12px] font-mono-tabular text-[var(--ink-secondary)]">
                      {formatTimestamp(alert.timestampMs)}
                    </span>
                    {alert.flowId && (
                      <button
                        type="button"
                        onClick={() => onSelectFlow(alert.flowId!)}
                        className="inline-flex items-center gap-1 h-8 px-3 rounded-full bg-[var(--accent-soft)] text-[var(--accent)] text-[12px] font-mono-tabular font-medium whitespace-nowrap shrink-0 hover:opacity-85 transition-opacity cursor-pointer active:scale-[0.97]"
                      >
                        <span>{alert.flowId}</span>
                        <ChevronRight className="w-3 h-3" strokeWidth={1.75} />
                      </button>
                    )}
                  </div>

                  {idx < items.length - 1 && (
                    <span
                      aria-hidden="true"
                      className="absolute bottom-0 left-5 right-5 h-px bg-[var(--hairline)]"
                    />
                  )}
                </div>
              ))}
            </div>
          </section>
        );
      })}
    </div>
  );
}
