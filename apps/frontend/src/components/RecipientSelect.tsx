'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import SmoothSelect, { type SmoothSelectOption } from '@/components/SmoothSelect';
import { useAuth } from '@/lib/auth-context';
import * as api from '@/lib/api';
import { useResetOnChange } from '@/lib/use-reset-on-change';

interface RecipientSelectProps {
  id?: string;
  value: string;
  onChange: (email: string) => void;
  projectId?: string;
  placeholder?: string;
  disabled?: boolean;
}

/**
 * Searchable user dropdown for micro-level credential, folder, and scope sharing.
 * Lists active organization members first, followed by external platform users,
 * with live keyword search backed by GET /api/v1/shares/recipients.
 */
export default function RecipientSelect({
  id,
  value,
  onChange,
  projectId,
  placeholder = 'Select or search user by email, name, or role…',
  disabled = false,
}: RecipientSelectProps) {
  const { accessToken, activeOrganization } = useAuth();
  const [recipients, setRecipients] = useState<api.ShareRecipientOption[]>([]);
  const [loading, setLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const latestQueryRef = useRef('');

  useResetOnChange(Boolean(accessToken && activeOrganization?.id), () => setRecipients([]));

  useEffect(() => {
    if (!accessToken || !activeOrganization?.id) return;

    const q = searchQuery.trim();
    latestQueryRef.current = q;

    const timer = setTimeout(() => {
      setLoading(true);
      api
        .listShareRecipients(accessToken, {
          q: q || undefined,
          projectId,
          limit: 200,
        })
        .then(res => {
          if (latestQueryRef.current === q) {
            setRecipients(res.data || []);
          }
        })
        .catch(() => {
          if (latestQueryRef.current === q && !q) {
            setRecipients([]);
          }
        })
        .finally(() => {
          if (latestQueryRef.current === q) {
            setLoading(false);
          }
        });
    }, q ? 220 : 0);

    return () => clearTimeout(timer);
  }, [accessToken, activeOrganization?.id, projectId, searchQuery]);

  const options = useMemo<SmoothSelectOption[]>(() => {
    const mapped: SmoothSelectOption[] = recipients.map(u => {
      const prefix = u.avatarIcon ? `${u.avatarIcon} ` : u.inOrganization ? '👤 ' : '🌐 ';
      const title = u.displayName ? `${prefix}${u.displayName} (${u.email})` : `${prefix}${u.email}`;
      const metaParts: string[] = [
        u.inOrganization ? `Org Role: ${u.orgRole || 'USER'}` : 'Cross-Org / External Micro-Share',
      ];
      if (u.jobTitle) metaParts.push(u.jobTitle);
      if (u.department) metaParts.push(u.department);

      return {
        value: u.email,
        label: title,
        description: metaParts.join(' · '),
        group: u.inOrganization ? '🏢 Active Organization Members' : '🌐 Other Platform Users (Micro-Share)',
      };
    });

    if (value && !mapped.some(o => o.value.toLowerCase() === value.toLowerCase())) {
      mapped.unshift({
        value,
        label: `👤 ${value}`,
        description: 'Selected recipient',
      });
    }

    return mapped;
  }, [recipients, value]);

  return (
    <SmoothSelect
      id={id}
      ariaLabel="Recipient User"
      value={value}
      onChange={onChange}
      options={options}
      searchable
      searchPlaceholder={loading ? 'Searching users…' : 'Type email, name, role, or team…'}
      onSearchChange={setSearchQuery}
      placeholder={loading && recipients.length === 0 ? 'Loading users…' : placeholder}
      disabled={disabled}
    />
  );
}
