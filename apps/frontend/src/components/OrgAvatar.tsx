'use client';

import React from 'react';

interface OrgAvatarProps {
  name?: string;
  icon?: string | null;
  imageUrl?: string | null;
  size?: number;
}

export default function OrgAvatar({ name = 'Org', icon, imageUrl, size = 32 }: OrgAvatarProps) {
  if (imageUrl) {
    return (
      <img
        src={imageUrl}
        alt={`${name} icon`}
        style={{
          width: size,
          height: size,
          borderRadius: Math.max(6, Math.round(size * 0.24)),
          objectFit: 'cover',
          border: '1px solid var(--border-subtle)',
          flexShrink: 0,
        }}
      />
    );
  }

  return (
    <span
      aria-hidden
      style={{
        width: size,
        height: size,
        borderRadius: Math.max(6, Math.round(size * 0.24)),
        background: 'rgba(45, 212, 191, 0.12)',
        border: '1px solid rgba(45, 212, 191, 0.28)',
        display: 'inline-grid',
        placeItems: 'center',
        fontSize: Math.max(13, Math.round(size * 0.56)),
        flexShrink: 0,
      }}
    >
      {icon || '🏢'}
    </span>
  );
}
