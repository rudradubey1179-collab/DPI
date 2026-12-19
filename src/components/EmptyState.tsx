import React from 'react';

interface EmptyStateProps {
  message: string;
  actionLabel?: string;
  onAction?: () => void;
  secondaryLabel?: string;
  onSecondaryAction?: () => void;
}

export function EmptyState({
  message,
  actionLabel,
  onAction,
  secondaryLabel,
  onSecondaryAction,
}: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center py-20 px-6 text-center rounded-[24px] squircle border border-[var(--hairline)] bg-[var(--surface-1)]">
      <p className="text-[15px] text-[var(--ink-secondary)]">{message}</p>
      {(actionLabel || secondaryLabel) && (
        <div className="mt-5 flex items-center gap-3">
          {actionLabel && onAction && (
            <button
              type="button"
              onClick={onAction}
              className="h-10 px-5 rounded-full bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-white text-[14px] font-medium whitespace-nowrap shrink-0 transition-all duration-150 cursor-pointer active:scale-[0.97]"
            >
              {actionLabel}
            </button>
          )}
          {secondaryLabel && onSecondaryAction && (
            <button
              type="button"
              onClick={onSecondaryAction}
              className="h-10 px-5 rounded-full border border-[var(--hairline-active)] bg-[var(--surface-2)] hover:bg-[var(--surface-3)] text-[var(--ink-primary)] text-[14px] font-medium whitespace-nowrap shrink-0 transition-all duration-150 cursor-pointer active:scale-[0.97]"
            >
              {secondaryLabel}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
