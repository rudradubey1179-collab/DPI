import React from 'react';
import { ChevronDown, Download } from 'lucide-react';
import { compileBpfFilter } from '../engine/bpf';
import { CaptureSettings, IpRedactionMode } from '../engine/types';
import { SegmentedControl } from './SegmentedControl';

interface SettingsViewProps {
  settings: CaptureSettings;
  interfaces: string[];
  theme: 'dark' | 'light';
  onChangeTheme: (theme: 'dark' | 'light') => void;
  onUpdateSettings: (patch: Partial<CaptureSettings>) => void;
  onExportJson: () => void;
  onExportCsv: () => void;
  onExportPcap: () => void;
  packetCount: number;
}

interface ToggleRowProps {
  id: string;
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  divider?: boolean;
}

function ToggleRow({ id, label, checked, onChange, divider = false }: ToggleRowProps) {
  return (
    <div className="relative flex items-center justify-between gap-4 px-5 py-3.5 min-h-[52px]">
      <label htmlFor={id} className="text-[14px] text-[var(--ink-primary)] cursor-pointer select-none">
        {label}
      </label>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={`relative inline-flex h-[28px] w-[48px] shrink-0 items-center rounded-full transition-colors duration-200 cursor-pointer ${
          checked ? 'bg-[var(--accent)]' : 'bg-[var(--surface-3)] border border-[var(--hairline-active)]'
        }`}
      >
        <span
          className="inline-block h-[22px] w-[22px] rounded-full bg-white shadow-sm"
          style={{
            transform: checked ? 'translateX(23px)' : 'translateX(2px)',
            transition: 'transform 240ms cubic-bezier(0.22, 1, 0.36, 1)',
          }}
        />
      </button>
      {divider && (
        <span
          aria-hidden="true"
          className="absolute bottom-0 left-5 right-5 h-px bg-[var(--hairline)]"
        />
      )}
    </div>
  );
}

export function SettingsView({
  settings,
  interfaces,
  theme,
  onChangeTheme,
  onUpdateSettings,
  onExportJson,
  onExportCsv,
  onExportPcap,
  packetCount,
}: SettingsViewProps) {
  const bpfValidation = compileBpfFilter(settings.bpfFilter);

  return (
    <div className="max-w-3xl mx-auto space-y-4">
      {/* Appearance */}
      <section className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] overflow-hidden">
        <div className="px-5 pt-4 pb-2">
          <h2 className="text-[16px] font-semibold tracking-[-0.015em] text-[var(--ink-primary)]">
            Appearance
          </h2>
        </div>
        <div className="flex items-center justify-between gap-4 px-5 py-3.5">
          <span className="text-[14px] text-[var(--ink-primary)]">Theme</span>
          <SegmentedControl
            ariaLabel="Theme"
            size="sm"
            value={theme}
            onChange={onChangeTheme}
            options={[
              { value: 'dark', label: 'Dark' },
              { value: 'light', label: 'Light' },
            ]}
          />
        </div>
      </section>

      {/* Capture */}
      <section className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] overflow-hidden">
        <div className="px-5 pt-4 pb-2">
          <h2 className="text-[16px] font-semibold tracking-[-0.015em] text-[var(--ink-primary)]">
            Capture
          </h2>
        </div>

        <div className="relative flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-5 py-3.5">
          <label htmlFor="setting-interface" className="text-[14px] text-[var(--ink-primary)]">
            Interface
          </label>
          <div className="relative sm:w-72">
            <select
              id="setting-interface"
              value={settings.interfaceName}
              onChange={(e) => onUpdateSettings({ interfaceName: e.target.value })}
              className="appearance-none w-full h-10 pl-3.5 pr-9 rounded-[12px] squircle bg-[var(--surface-2)] text-[14px] font-mono-tabular text-[var(--ink-primary)] border border-[var(--hairline)] focus:border-[var(--hairline-active)] outline-none cursor-pointer"
            >
              <option value="all">all</option>
              {interfaces.map((iface) => (
                <option key={iface} value={iface}>
                  {iface}
                </option>
              ))}
            </select>
            <ChevronDown
              className="w-4 h-4 text-[var(--ink-tertiary)] pointer-events-none absolute right-3 top-1/2 -translate-y-1/2"
              strokeWidth={1.75}
            />
          </div>
          <span aria-hidden="true" className="absolute bottom-0 left-5 right-5 h-px bg-[var(--hairline)]" />
        </div>

        <div className="relative flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-5 py-3.5">
          <label htmlFor="setting-bpf" className="text-[14px] text-[var(--ink-primary)]">
            BPF filter
          </label>
          <div className="sm:w-72">
            <input
              id="setting-bpf"
              type="text"
              value={settings.bpfFilter}
              onChange={(e) => onUpdateSettings({ bpfFilter: e.target.value })}
              placeholder="tcp port 443"
              className={`w-full h-10 px-3.5 rounded-[12px] squircle bg-[var(--surface-2)] text-[14px] font-mono-tabular text-[var(--ink-primary)] placeholder:text-[var(--ink-tertiary)] border outline-none transition-colors ${
                bpfValidation.valid
                  ? 'border-[var(--hairline)] focus:border-[var(--hairline-active)]'
                  : 'border-[var(--semantic-red)]'
              }`}
            />
            {!bpfValidation.valid && bpfValidation.error && (
              <p className="mt-1 text-[12px] text-[var(--semantic-red)]">
                {bpfValidation.error}
              </p>
            )}
          </div>
          <span aria-hidden="true" className="absolute bottom-0 left-5 right-5 h-px bg-[var(--hairline)]" />
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-5 py-3.5">
          <label htmlFor="setting-retention" className="text-[14px] text-[var(--ink-primary)]">
            Retention limit
          </label>
          <div className="relative sm:w-72">
            <select
              id="setting-retention"
              value={settings.retentionLimit}
              onChange={(e) => onUpdateSettings({ retentionLimit: Number(e.target.value) })}
              className="appearance-none w-full h-10 pl-3.5 pr-9 rounded-[12px] squircle bg-[var(--surface-2)] text-[14px] font-mono-tabular text-[var(--ink-primary)] border border-[var(--hairline)] focus:border-[var(--hairline-active)] outline-none cursor-pointer"
            >
              <option value={250}>250 packets</option>
              <option value={500}>500 packets</option>
              <option value={1000}>1,000 packets</option>
              <option value={2500}>2,500 packets</option>
              <option value={5000}>5,000 packets</option>
            </select>
            <ChevronDown
              className="w-4 h-4 text-[var(--ink-tertiary)] pointer-events-none absolute right-3 top-1/2 -translate-y-1/2"
              strokeWidth={1.75}
            />
          </div>
        </div>
      </section>

      {/* Privacy Redaction */}
      <section className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] overflow-hidden">
        <div className="px-5 pt-4 pb-2">
          <h2 className="text-[16px] font-semibold tracking-[-0.015em] text-[var(--ink-primary)]">
            Redaction
          </h2>
        </div>

        <div className="relative flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-3.5">
          <span className="text-[14px] text-[var(--ink-primary)]">IP masking</span>
          <SegmentedControl<IpRedactionMode>
            ariaLabel="IP masking mode"
            size="sm"
            value={settings.redaction.ipMode}
            onChange={(mode) =>
              onUpdateSettings({
                redaction: { ...settings.redaction, ipMode: mode },
              })
            }
            options={[
              { value: 'none', label: 'Off' },
              { value: 'mask', label: 'Mask' },
              { value: 'hash', label: 'Hash' },
            ]}
          />
          <span aria-hidden="true" className="absolute bottom-0 left-5 right-5 h-px bg-[var(--hairline)]" />
        </div>

        <ToggleRow
          id="toggle-zero-mac"
          label="Zero MAC addresses"
          checked={settings.redaction.zeroMac}
          onChange={(zeroMac) =>
            onUpdateSettings({ redaction: { ...settings.redaction, zeroMac } })
          }
          divider
        />

        <ToggleRow
          id="toggle-strip-payload"
          label="Strip payloads"
          checked={settings.redaction.stripPayload}
          onChange={(stripPayload) =>
            onUpdateSettings({ redaction: { ...settings.redaction, stripPayload } })
          }
        />
      </section>

      {/* Export */}
      <section className="rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)] p-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <h2 className="text-[16px] font-semibold tracking-[-0.015em] text-[var(--ink-primary)]">
            Export
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={packetCount === 0}
              onClick={onExportJson}
              className="inline-flex items-center gap-2 h-10 px-4 rounded-full bg-[var(--accent)] hover:bg-[var(--accent-hover)] disabled:opacity-40 text-white text-[13px] font-medium whitespace-nowrap shrink-0 transition-all duration-150 cursor-pointer disabled:cursor-not-allowed active:scale-[0.97]"
            >
              <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
              <span>JSON</span>
            </button>
            <button
              type="button"
              disabled={packetCount === 0}
              onClick={onExportCsv}
              className="inline-flex items-center gap-2 h-10 px-4 rounded-full border border-[var(--hairline-active)] bg-[var(--surface-2)] hover:bg-[var(--surface-3)] disabled:opacity-40 text-[var(--ink-primary)] text-[13px] font-medium whitespace-nowrap shrink-0 transition-all duration-150 cursor-pointer disabled:cursor-not-allowed active:scale-[0.97]"
            >
              <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
              <span>CSV</span>
            </button>
            <button
              type="button"
              disabled={packetCount === 0}
              onClick={onExportPcap}
              className="inline-flex items-center gap-2 h-10 px-4 rounded-full border border-[var(--hairline-active)] bg-[var(--surface-2)] hover:bg-[var(--surface-3)] disabled:opacity-40 text-[var(--ink-primary)] text-[13px] font-medium whitespace-nowrap shrink-0 transition-all duration-150 cursor-pointer disabled:cursor-not-allowed active:scale-[0.97]"
            >
              <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
              <span>PCAP</span>
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
