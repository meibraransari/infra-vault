'use client';

import Image from 'next/image';

interface UserAvatarProps {
  name?: string | null;
  email?: string | null;
  avatarIcon?: string | null;
  avatarUrl?: string | null;
  size?: number;
  title?: string;
}

function getInitials(name?: string | null, email?: string | null): string {
  const cleanName = (name || '').trim();
  if (cleanName) {
    const parts = cleanName.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) {
      return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
    }
    return cleanName.slice(0, 2).toUpperCase();
  }
  const cleanEmail = (email || '').trim();
  if (cleanEmail) {
    return cleanEmail.slice(0, 2).toUpperCase();
  }
  return 'IV';
}

export default function UserAvatar({
  name,
  email,
  avatarIcon,
  avatarUrl,
  size = 36,
  title,
}: UserAvatarProps) {
  const radius = Math.max(8, Math.round(size * 0.28));

  if (avatarUrl) {
    return (
      <Image
        src={avatarUrl}
        alt={`${name || email || 'Operator'} avatar`}
        title={title || name || email || 'Operator'}
        width={size}
        height={size}
        unoptimized
        loading="eager"
        style={{
          width: size,
          height: size,
          borderRadius: radius,
          objectFit: 'cover',
          border: '1px solid rgba(45, 212, 191, 0.35)',
          flexShrink: 0,
          background: 'var(--surface-container-low)',
        }}
      />
    );
  }

  return (
    <span
      title={title || name || email || 'Operator'}
      aria-hidden
      style={{
        width: size,
        height: size,
        borderRadius: radius,
        background: 'linear-gradient(135deg, rgba(45, 212, 191, 0.18), rgba(15, 23, 42, 0.92))',
        border: '1px solid rgba(45, 212, 191, 0.35)',
        color: 'var(--primary)',
        display: 'inline-grid',
        placeItems: 'center',
        fontFamily: avatarIcon ? undefined : 'var(--font-mono)',
        fontWeight: 700,
        fontSize: avatarIcon
          ? Math.max(14, Math.round(size * 0.54))
          : Math.max(11, Math.round(size * 0.36)),
        letterSpacing: '0.03em',
        flexShrink: 0,
        userSelect: 'none',
      }}
    >
      {avatarIcon || getInitials(name, email)}
    </span>
  );
}
