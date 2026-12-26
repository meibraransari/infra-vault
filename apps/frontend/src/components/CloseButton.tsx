'use client';

import { IconX } from '@/components/kv-icons';

interface CloseButtonProps {
  onClick: () => void;
  label?: string;
  size?: number;
}

export default function CloseButton({ onClick, label = 'Close', size = 15 }: CloseButtonProps) {
  return (
    <button
      type="button"
      className="ui-close-btn"
      onClick={onClick}
      aria-label={label}
      title={label}
    >
      <IconX size={size} />
    </button>
  );
}
