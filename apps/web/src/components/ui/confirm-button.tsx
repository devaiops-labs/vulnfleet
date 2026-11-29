import { useState, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';

/**
 * Two-step destructive action without a browser dialog: the first click asks, the
 * second confirms. Cancel returns to the first step.
 */
export function ConfirmButton({
  children,
  confirmLabel,
  onConfirm,
  disabled,
  size = 'sm',
}: {
  children: ReactNode;
  confirmLabel: string;
  onConfirm: () => void;
  disabled?: boolean;
  size?: 'sm' | 'default';
}) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <Button
        size={size}
        variant="outline"
        disabled={disabled}
        onClick={() => {
          setAsking(true);
        }}
      >
        {children}
      </Button>
    );
  }
  return (
    <span className="inline-flex gap-1">
      <Button
        size={size}
        className="bg-destructive text-white hover:bg-destructive/90"
        disabled={disabled}
        onClick={() => {
          setAsking(false);
          onConfirm();
        }}
      >
        {confirmLabel}
      </Button>
      <Button
        size={size}
        variant="ghost"
        onClick={() => {
          setAsking(false);
        }}
      >
        Cancel
      </Button>
    </span>
  );
}
