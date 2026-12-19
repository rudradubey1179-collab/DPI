import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Moon, Sun } from 'lucide-react';
import { AlertsView } from './components/AlertsView';
import { FlowsView } from './components/FlowsView';
import { OverviewView } from './components/OverviewView';
import { PacketsView } from './components/PacketsView';
import { SegmentedControl } from './components/SegmentedControl';
import { SettingsView } from './components/SettingsView';
import { compileBpfFilter } from './engine/bpf';
import { detectAnomalies } from './engine/detector';
import { buildFlows, computeProtocolStats } from './engine/flowEngine';
import { encodePcapFile, parseCaptureFile } from './engine/pcapParser';
import { exportSanitizedCsv, exportSanitizedJson } from './engine/redaction';
import { ActiveTab, CaptureSettings, DissectedPacket } from './engine/types';

const STORAGE_KEY_SETTINGS = 'dpi-analyzer-settings-v1';
const STORAGE_KEY_THEME = 'dpi-analyzer-theme-v1';

const DEFAULT_SETTINGS: CaptureSettings = {
  interfaceName: 'all',
  bpfFilter: '',
  retentionLimit: 1000,
  redaction: {
    ipMode: 'none',
    zeroMac: false,
    stripPayload: false,
  },
};

function loadInitialSettings(): CaptureSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_SETTINGS);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<CaptureSettings>;
    return {
      interfaceName: parsed.interfaceName ?? DEFAULT_SETTINGS.interfaceName,
      bpfFilter: parsed.bpfFilter ?? DEFAULT_SETTINGS.bpfFilter,
      retentionLimit:
        typeof parsed.retentionLimit === 'number' && parsed.retentionLimit >= 100
          ? parsed.retentionLimit
          : DEFAULT_SETTINGS.retentionLimit,
      redaction: {
        ipMode: parsed.redaction?.ipMode ?? 'none',
        zeroMac: Boolean(parsed.redaction?.zeroMac),
        stripPayload: Boolean(parsed.redaction?.stripPayload),
      },
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

function loadInitialTheme(): 'dark' | 'light' {
  try {
    const saved = localStorage.getItem(STORAGE_KEY_THEME);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // ignore storage errors
  }
  return 'dark';
}

function triggerDownload(content: string | Uint8Array, filename: string, mimeType: string) {
  const blobPart: BlobPart =
    typeof content === 'string'
      ? content
      : new Uint8Array(content.buffer.slice(content.byteOffset, content.byteOffset + content.byteLength) as ArrayBuffer);
  const blob = new Blob([blobPart], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export default function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>(loadInitialTheme);
  const [activeTab, setActiveTab] = useState<ActiveTab>('overview');
  const [settings, setSettings] = useState<CaptureSettings>(loadInitialSettings);
  const [packets, setPackets] = useState<DissectedPacket[]>([]);
  const [sourceLabel, setSourceLabel] = useState<string>('No file loaded');
  const [activeFlowFilter, setActiveFlowFilter] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      localStorage.setItem(STORAGE_KEY_THEME, theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY_SETTINGS, JSON.stringify(settings));
    } catch {
      // ignore storage errors
    }
  }, [settings]);

  const bpfResult = useMemo(() => compileBpfFilter(settings.bpfFilter), [settings.bpfFilter]);

  const visiblePackets = useMemo(() => {
    return packets.filter((p) => {
      if (settings.interfaceName !== 'all' && p.interfaceName !== settings.interfaceName) {
        return false;
      }
      if (bpfResult.valid && !bpfResult.match(p)) {
        return false;
      }
      return true;
    });
  }, [packets, settings.interfaceName, bpfResult]);

  const interfaces = useMemo(() => {
    const set = new Set<string>();
    for (const p of packets) set.add(p.interfaceName);
    return Array.from(set).sort();
  }, [packets]);

  const { flows, alerts, packetFlowMap, protocolStats, totalBytes } = useMemo(() => {
    const initial = buildFlows(visiblePackets);
    const detected = detectAnomalies(visiblePackets, initial.packetFlowMap);
    const enriched = buildFlows(visiblePackets, detected);
    const stats = computeProtocolStats(visiblePackets);
    const bytes = visiblePackets.reduce((sum, p) => sum + p.originalLength, 0);
    return {
      flows: enriched.flows,
      alerts: detected,
      packetFlowMap: enriched.packetFlowMap,
      protocolStats: stats,
      totalBytes: bytes,
    };
  }, [visiblePackets]);

  const handleUpdateSettings = useCallback((patch: Partial<CaptureSettings>) => {
    setSettings((prev) => ({
      ...prev,
      ...patch,
      redaction: patch.redaction ? { ...prev.redaction, ...patch.redaction } : prev.redaction,
    }));
  }, []);

  const handleOpenFile = useCallback(() => {
    setUploadError(null);
    fileInputRef.current?.click();
  }, []);

  const handleFileChange = useCallback(
    async (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      e.target.value = '';
      if (!file) return;
      try {
        const buffer = await file.arrayBuffer();
        const parsed = parseCaptureFile(buffer, 'file0', settings.retentionLimit);
        if (parsed.error) {
          setUploadError(parsed.error);
          return;
        }
        setUploadError(null);
        setActiveFlowFilter(null);
        setPackets(parsed.packets);
        setSourceLabel(file.name);
        setActiveTab('overview');
      } catch {
        setUploadError('Unable to read selected capture file.');
      }
    },
    [settings.retentionLimit],
  );

  const handleClear = useCallback(() => {
    setPackets([]);
    setActiveFlowFilter(null);
    setUploadError(null);
    setSourceLabel('No file loaded');
  }, []);

  const handleSelectFlow = useCallback((flowId: string) => {
    setActiveFlowFilter(flowId);
    setActiveTab('packets');
  }, []);

  const handleExportJson = useCallback(() => {
    const json = exportSanitizedJson(visiblePackets, flows, alerts, settings.redaction);
    triggerDownload(json, 'dpi-report-sanitized.json', 'application/json');
  }, [visiblePackets, flows, alerts, settings.redaction]);

  const handleExportCsv = useCallback(() => {
    const csv = exportSanitizedCsv(flows, settings.redaction);
    triggerDownload(csv, 'dpi-flows-sanitized.csv', 'text/csv;charset=utf-8');
  }, [flows, settings.redaction]);

  const handleExportPcap = useCallback(() => {
    const bytes = encodePcapFile(
      visiblePackets.map((p) => ({ timestampMs: p.timestampMs, raw: p.raw })),
    );
    triggerDownload(bytes, 'dpi-capture.pcap', 'application/vnd.tcpdump.pcap');
  }, [visiblePackets]);

  return (
    <div className="min-h-screen bg-[var(--canvas)] text-[var(--ink-primary)]">
      <input
        ref={fileInputRef}
        type="file"
        accept=".pcap,.pcapng,.cap"
        onChange={handleFileChange}
        className="hidden"
        aria-label="Open PCAP file"
      />

      {/* Top Header */}
      <header className="sticky top-0 z-30 border-b border-[var(--hairline)] bg-[var(--canvas)]/90 backdrop-blur-md">
        <div className="max-w-[1360px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <a
            href="#overview"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('overview');
            }}
            className="text-[18px] font-semibold tracking-[-0.025em] text-[var(--ink-primary)] whitespace-nowrap shrink-0"
          >
            DPI Analyzer
          </a>

          <div className="hidden md:flex items-center justify-center">
            <SegmentedControl<ActiveTab>
              ariaLabel="Primary views"
              value={activeTab}
              onChange={setActiveTab}
              options={[
                { value: 'overview', label: 'Overview' },
                { value: 'flows', label: 'Flows' },
                { value: 'packets', label: 'Packets' },
                { value: 'alerts', label: 'Alerts', count: alerts.length },
                { value: 'settings', label: 'Settings' },
              ]}
            />
          </div>

          <button
            type="button"
            onClick={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            className="inline-flex items-center justify-center h-10 w-10 rounded-full border border-[var(--hairline)] bg-[var(--surface-1)] hover:bg-[var(--surface-2)] text-[var(--ink-primary)] transition-all duration-150 cursor-pointer active:scale-[0.97] shrink-0"
          >
            {theme === 'dark' ? (
              <Sun className="w-4 h-4" strokeWidth={1.75} />
            ) : (
              <Moon className="w-4 h-4" strokeWidth={1.75} />
            )}
          </button>
        </div>

        {/* Mobile View Switcher */}
        <div className="md:hidden px-4 pb-3 overflow-x-auto">
          <SegmentedControl<ActiveTab>
            ariaLabel="Primary views"
            size="sm"
            value={activeTab}
            onChange={setActiveTab}
            options={[
              { value: 'overview', label: 'Overview' },
              { value: 'flows', label: 'Flows' },
              { value: 'packets', label: 'Packets' },
              { value: 'alerts', label: 'Alerts', count: alerts.length },
              { value: 'settings', label: 'Settings' },
            ]}
          />
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-[1360px] mx-auto px-4 sm:px-6 py-6">
        {uploadError && (
          <div
            role="alert"
            className="mb-4 rounded-[16px] squircle border border-[var(--semantic-red)]/30 bg-[var(--semantic-red-soft)] px-4 py-3 text-[13px] text-[var(--semantic-red)]"
          >
            {uploadError}
          </div>
        )}

        {activeTab === 'overview' && (
          <OverviewView
            packetCount={visiblePackets.length}
            totalBytes={totalBytes}
            flowCount={flows.length}
            alertCount={alerts.length}
            protocolStats={protocolStats}
            recentAlerts={alerts}
            topFlows={flows}
            sourceLabel={sourceLabel}
            settings={settings}
            onOpenFile={handleOpenFile}
            onClear={handleClear}
            onSelectFlow={handleSelectFlow}
            onNavigateAlerts={() => setActiveTab('alerts')}
            onNavigateFlows={() => setActiveTab('flows')}
          />
        )}

        {activeTab === 'flows' && (
          <FlowsView
            flows={flows}
            interfaces={interfaces}
            redaction={settings.redaction}
            onSelectFlow={handleSelectFlow}
            onOpenFile={handleOpenFile}
          />
        )}

        {activeTab === 'packets' && (
          <PacketsView
            packets={visiblePackets}
            packetFlowMap={packetFlowMap}
            activeFlowFilter={activeFlowFilter}
            redaction={settings.redaction}
            onClearFlowFilter={() => setActiveFlowFilter(null)}
            onOpenFile={handleOpenFile}
          />
        )}

        {activeTab === 'alerts' && (
          <AlertsView
            alerts={alerts}
            redaction={settings.redaction}
            onSelectFlow={handleSelectFlow}
          />
        )}

        {activeTab === 'settings' && (
          <SettingsView
            settings={settings}
            interfaces={interfaces}
            theme={theme}
            onChangeTheme={setTheme}
            onUpdateSettings={handleUpdateSettings}
            onExportJson={handleExportJson}
            onExportCsv={handleExportCsv}
            onExportPcap={handleExportPcap}
            packetCount={visiblePackets.length}
          />
        )}
      </main>
    </div>
  );
}
