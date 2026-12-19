import React, { useLayoutEffect, useRef, useState } from 'react';

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  count?: number;
}

interface SegmentedControlProps<T extends string> {
  options: Array<SegmentedOption<T>>;
  value: T;
  onChange: (value: T) => void;
  ariaLabel: string;
  fullWidth?: boolean;
  size?: 'sm' | 'md';
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  fullWidth = false,
  size = 'md',
}: SegmentedControlProps<T>) {
  const containerRef = useRef<HTMLDivElement>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const [pillStyle, setPillStyle] = useState<{ left: number; width: number; ready: boolean }>({
    left: 4,
    width: 0,
    ready: false,
  });

  useLayoutEffect(() => {
    const activeIndex = options.findIndex((o) => o.value === value);
    const btn = itemRefs.current[activeIndex];
    const container = containerRef.current;
    if (!btn || !container) return;

    const update = () => {
      setPillStyle({
        left: btn.offsetLeft,
        width: btn.offsetWidth,
        ready: true,
      });
    };
    update();

    const ro = new ResizeObserver(update);
    ro.observe(container);
    return () => ro.disconnect();
  }, [value, options]);

  const heightClass = size === 'sm' ? 'h-8 text-[12px] px-3' : 'h-9 text-[13px] px-4';

  return (
    <div
      ref={containerRef}
      role="tablist"
      aria-label={ariaLabel}
      className={`relative inline-flex items-center p-1 rounded-full border border-[var(--hairline)] bg-[var(--track-bg)] select-none ${
        fullWidth ? 'w-full' : ''
      }`}
    >
      <div
        aria-hidden="true"
        className="absolute left-0 top-1 bottom-1 rounded-full bg-[var(--pill-active-bg)] pointer-events-none"
        style={{
          transform: `translateX(${pillStyle.left}px)`,
          width: pillStyle.width > 0 ? `${pillStyle.width}px` : undefined,
          opacity: pillStyle.ready ? 1 : 0,
          boxShadow: 'var(--pill-active-shadow)',
          transition:
            'transform 260ms cubic-bezier(0.22, 1, 0.36, 1), width 260ms cubic-bezier(0.22, 1, 0.36, 1), opacity 140ms ease',
        }}
      />
      {options.map((opt, idx) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            ref={(el) => {
              itemRefs.current[idx] = el;
            }}
            role="tab"
            type="button"
            aria-selected={active}
            onClick={() => onChange(opt.value)}
            className={`relative z-10 inline-flex items-center justify-center gap-1.5 rounded-full font-medium whitespace-nowrap shrink-0 transition-colors duration-150 cursor-pointer active:scale-[0.97] ${heightClass} ${
              fullWidth ? 'flex-1' : ''
            } ${
              active
                ? 'text-[var(--ink-primary)]'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <span>{opt.label}</span>
            {opt.count !== undefined && opt.count > 0 && (
              <span
                className={`tabular-nums text-[11px] font-medium ${
                  active ? 'text-[var(--accent)]' : 'text-[var(--ink-tertiary)]'
                }`}
              >
                {opt.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
