'use client';

import Image from 'next/image';

interface OrgAvatarProps {
  name?: string;
  icon?: string | null;
  imageUrl?: string | null;
  size?: number;
}

export default function OrgAvatar({ name = 'Org', icon, imageUrl, size = 32 }: OrgAvatarProps) {
  if (imageUrl) {
    return (
      <Image
        src={imageUrl}
        alt={`${name} icon`}
        width={size}
        height={size}
        unoptimized
        loading="eager"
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
        borderRadius: Math.max(8, Math.round(size * 0.25)),
        background: 'linear-gradient(145deg, rgba(45, 212, 191, 0.16), rgba(15, 32, 46, 0.9))',
        border: '1px solid rgba(45, 212, 191, 0.3)',
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        lineHeight: 1,
        fontSize: Math.max(13, Math.round(size * 0.52)),
        flexShrink: 0,
      }}
    >
      {icon || '🏢'}
    </span>
  );
}
