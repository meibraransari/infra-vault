'use client';

import { useEffect, useRef, useState } from 'react';
import ConfirmActionModal from '@/components/ConfirmActionModal';
import * as api from '@/lib/api';

/**
 * Opens when somebody is added or given a share whose account was created outside the organization.
 * The request is repeated after the confirmation, and fails if the dialog is cancelled.
 */
export default function ExistingAccountDialog() {
  const [message, setMessage] = useState('');
  const answer = useRef<((confirmed: boolean) => void) | null>(null);

  function close(confirmed: boolean) {
    answer.current?.(confirmed);
    answer.current = null;
    setMessage('');
  }

  useEffect(() => {
    api.setExistingAccountPrompt(
      question =>
        new Promise<boolean>(resolve => {
          answer.current?.(false);
          answer.current = resolve;
          setMessage(question);
        }),
    );
    return () => {
      api.setExistingAccountPrompt(null);
      answer.current?.(false);
      answer.current = null;
    };
  }, []);

  return (
    <div style={{ position: 'relative', zIndex: 9700 }}>
      <ConfirmActionModal
        open={message !== ''}
        tone="warning"
        icon="👤"
        title="Account From Outside Your Organization"
        message={message}
        requireCheckboxLabel="The person confirmed to me that this account is theirs."
        confirmLabel="Give Access"
        onCancel={() => close(false)}
        onConfirm={() => close(true)}
      />
    </div>
  );
}
