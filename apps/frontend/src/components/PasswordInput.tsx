'use client';

import { useState } from 'react';
import { IconEye, IconEyeOff } from '@/components/kv-icons';

interface PasswordInputProps extends Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type'> {
  inputStyle?: React.CSSProperties;
}

export default function PasswordInput({
  className = 'form-input',
  inputStyle,
  ...rest
}: PasswordInputProps) {
  const [visible, setVisible] = useState(false);

  return (
    <div style={{ display: 'flex', gap: '0.45rem', width: '100%' }}>
      <input
        {...rest}
        type={visible ? 'text' : 'password'}
        className={className}
        style={{ flex: 1, minWidth: 0, ...inputStyle }}
      />
      <button
        type="button"
        className="btn btn-ghost shrink-0"
        style={{ padding: '0 0.72rem' }}
        onClick={() => setVisible(v => !v)}
        title={visible ? 'Hide value' : 'View value'}
        aria-label={visible ? 'Hide value' : 'View value'}
      >
        {visible ? <IconEyeOff size={15} /> : <IconEye size={15} />}
      </button>
    </div>
  );
}
