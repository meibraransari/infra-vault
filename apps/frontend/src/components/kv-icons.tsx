import type { ReactNode, SVGProps } from 'react';

type IconProps = SVGProps<SVGSVGElement> & { size?: number };

function baseProps(size: number): SVGProps<SVGSVGElement> {
  return {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.75,
    strokeLinecap: 'round',
    strokeLinejoin: 'round',
  };
}

export function IconDashboard({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <rect x="3" y="3" width="7" height="9" rx="1" />
      <rect x="14" y="3" width="7" height="5" rx="1" />
      <rect x="14" y="11" width="7" height="10" rx="1" />
      <rect x="3" y="15" width="7" height="6" rx="1" />
    </svg>
  );
}

export function IconKey({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <circle cx="7.5" cy="15.5" r="5.5" />
      <path d="m21 2-9.86 9.86" />
      <path d="M15 7h6v6" />
    </svg>
  );
}

export function IconScroll({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M8 21h12a2 2 0 0 0 2-2v-2H10v2a2 2 0 1 1-4 0V5a2 2 0 0 0-2-2H4" />
      <path d="M19 17V5a2 2 0 0 0-2-2H4" />
    </svg>
  );
}

/** Machine / identity access (badge) */
export function IconAccess({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <rect width="20" height="14" x="2" y="5" rx="2" />
      <circle cx="8.5" cy="12" r="2.5" />
      <path d="M14 15h3M14 11h2" />
    </svg>
  );
}

export function IconSettings({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  );
}

export function IconLogOut({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
      <polyline points="16 17 21 12 16 7" />
      <line x1="21" x2="9" y1="12" y2="12" />
    </svg>
  );
}

export function IconChevronRight({ size = 14, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="m9 18 6-6-6-6" />
    </svg>
  );
}

export function IconChevronDown({ size = 14, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="m6 9 6 6 6-6" />
    </svg>
  );
}

export function IconX({ size = 15, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M18 6 6 18" />
      <path d="m6 6 12 12" />
    </svg>
  );
}

export function IconCalendar({ size = 15, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <rect width="18" height="18" x="3" y="4" rx="2" ry="2" />
      <line x1="16" x2="16" y1="2" y2="6" />
      <line x1="8" x2="8" y1="2" y2="6" />
      <line x1="3" x2="21" y1="10" y2="10" />
    </svg>
  );
}

export function IconEye({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  );
}

export function IconEyeOff({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M9.88 9.88a3 3 0 1 0 4.24 4.24" />
      <path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68" />
      <path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61" />
      <line x1="2" x2="22" y1="2" y2="22" />
    </svg>
  );
}

export function IconRefresh({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8" />
      <path d="M21 3v5h-5" />
      <path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16" />
      <path d="M8 16H3v5" />
    </svg>
  );
}

export function IconTrash({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M3 6h18" />
      <path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6" />
      <path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2" />
    </svg>
  );
}

export function IconPlus({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M5 12h14" />
      <path d="M12 5v14" />
    </svg>
  );
}

export function IconSearch({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <circle cx="11" cy="11" r="8" />
      <path d="m21 21-4.3-4.3" />
    </svg>
  );
}

export function IconChevronLeft({ size = 14, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="m15 18-6-6 6-6" />
    </svg>
  );
}

export function IconChevronsLeft({ size = 15, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="m11 17-5-5 5-5" />
      <path d="m18 17-5-5 5-5" />
    </svg>
  );
}

export function IconChevronsRight({ size = 15, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="m6 17 5-5-5-5" />
      <path d="m13 17 5-5-5-5" />
    </svg>
  );
}

export function IconMenu({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <line x1="4" x2="20" y1="6" y2="6" />
      <line x1="4" x2="20" y1="12" y2="12" />
      <line x1="4" x2="20" y1="18" y2="18" />
    </svg>
  );
}

export function IconShield({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
    </svg>
  );
}

export function IconBuilding({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <rect x="4" y="2" width="16" height="20" rx="2" />
      <path d="M9 22v-4h6v4" />
      <path d="M8 6h.01M16 6h.01M12 6h.01M12 10h.01M12 14h.01M16 10h.01M16 14h.01M8 10h.01M8 14h.01" />
    </svg>
  );
}

export function IconFolder({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z" />
    </svg>
  );
}

export function IconFolderOpen({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="m6 14 1.5-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.54 6a2 2 0 0 1-1.95 1.5H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2a2 2 0 0 0 1.67.9H18a2 2 0 0 1 2 2v2" />
    </svg>
  );
}

export function IconLock({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <rect width="18" height="11" x="3" y="11" rx="2" />
      <path d="M7 11V7a5 5 0 0 1 10 0v4" />
    </svg>
  );
}

export function IconLink({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
      <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
    </svg>
  );
}

export function IconCompass({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <circle cx="12" cy="12" r="10" />
      <polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76" />
    </svg>
  );
}

export function IconTerminal({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <polyline points="4 17 10 11 4 5" />
      <line x1="12" x2="20" y1="19" y2="19" />
    </svg>
  );
}

export function IconCpu({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <rect x="4" y="4" width="16" height="16" rx="2" />
      <rect x="9" y="9" width="6" height="6" />
      <path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3" />
    </svg>
  );
}

export function IconUsers({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
      <circle cx="9" cy="7" r="4" />
      <path d="M22 21v-2a4 4 0 0 0-3-3.87" />
      <path d="M16 3.13a4 4 0 0 1 0 7.75" />
    </svg>
  );
}

export function IconSliders({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <line x1="4" x2="4" y1="21" y2="14" />
      <line x1="4" x2="4" y1="10" y2="3" />
      <line x1="12" x2="12" y1="21" y2="12" />
      <line x1="12" x2="12" y1="8" y2="3" />
      <line x1="20" x2="20" y1="21" y2="16" />
      <line x1="20" x2="20" y1="12" y2="3" />
      <line x1="2" x2="6" y1="14" y2="14" />
      <line x1="10" x2="14" y1="8" y2="8" />
      <line x1="18" x2="22" y1="16" y2="16" />
    </svg>
  );
}

export function IconActivity({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
    </svg>
  );
}

export function IconPencil({ size = 15, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z" />
    </svg>
  );
}

export function IconCopy({ size = 15, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <rect width="14" height="14" x="8" y="8" rx="2" ry="2" />
      <path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2" />
    </svg>
  );
}

export function IconDownload({ size = 15, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <polyline points="7 10 12 15 17 10" />
      <line x1="12" x2="12" y1="15" y2="3" />
    </svg>
  );
}

export function IconCheck({ size = 15, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <polyline points="20 6 9 17 4 12" />
    </svg>
  );
}

export function IconClock({ size = 16, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <circle cx="12" cy="12" r="10" />
      <polyline points="12 6 12 12 16 14" />
    </svg>
  );
}

export function IconBell({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
      <path d="M13.73 21a2 2 0 0 1-3.46 0" />
    </svg>
  );
}

export function IconGrid({ size = 15, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <rect x="3" y="3" width="7" height="7" rx="1.5" />
      <rect x="14" y="3" width="7" height="7" rx="1.5" />
      <rect x="3" y="14" width="7" height="7" rx="1.5" />
      <rect x="14" y="14" width="7" height="7" rx="1.5" />
    </svg>
  );
}

export function IconList({ size = 15, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <line x1="8" x2="21" y1="6" y2="6" />
      <line x1="8" x2="21" y1="12" y2="12" />
      <line x1="8" x2="21" y1="18" y2="18" />
      <line x1="3" x2="3.01" y1="6" y2="6" />
      <line x1="3" x2="3.01" y1="12" y2="12" />
      <line x1="3" x2="3.01" y1="18" y2="18" />
    </svg>
  );
}

export function IconUser({ size = 18, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2" />
      <circle cx="12" cy="7" r="4" />
    </svg>
  );
}

export function IconInfo({ size = 17, ...p }: IconProps) {
  return (
    <svg {...baseProps(size)} {...p}>
      <circle cx="12" cy="12" r="10" />
      <path d="M12 16v-4" />
      <path d="M12 8h.01" />
    </svg>
  );
}

export function IconGitHub({ size = 17, ...p }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden="true"
      {...p}
    >
      <path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12" />
    </svg>
  );
}

export type VaultFolderIconSize = 'xs' | 'sm' | 'md' | 'lg';

const VAULT_FOLDER_DIMENSIONS: Record<
  VaultFolderIconSize,
  { box: number; icon: number; radius: number }
> = {
  xs: { box: 18, icon: 11, radius: 5 },
  sm: { box: 22, icon: 13, radius: 6 },
  md: { box: 24, icon: 15, radius: 6 },
  lg: { box: 28, icon: 16, radius: 7 },
};

export function VaultFolderIcon({
  size = 'sm',
  open = false,
  active = false,
  style,
}: {
  size?: VaultFolderIconSize;
  open?: boolean;
  active?: boolean;
  style?: React.CSSProperties;
}) {
  const { box, icon, radius } = VAULT_FOLDER_DIMENSIONS[size];
  return (
    <span
      className="vault-folder-icon-wrap"
      aria-hidden="true"
      style={{
        width: box,
        height: box,
        borderRadius: radius,
        ...(active
          ? {
              background: 'rgba(45, 212, 191, 0.16)',
              borderColor: 'rgba(45, 212, 191, 0.42)',
              color: 'var(--primary)',
            }
          : {}),
        ...style,
      }}
    >
      {open ? <IconFolderOpen size={icon} /> : <IconFolder size={icon} />}
    </span>
  );
}

export function FolderInlineLabel({
  children,
  open = false,
  active = false,
  size = 'xs',
}: {
  children: ReactNode;
  open?: boolean;
  active?: boolean;
  size?: VaultFolderIconSize;
}) {
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', minWidth: 0 }}>
      <VaultFolderIcon size={size} open={open} active={active} />
      <span>{children}</span>
    </span>
  );
}
