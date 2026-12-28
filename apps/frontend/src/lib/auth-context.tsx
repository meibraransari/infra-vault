'use client';

import React, { createContext, useContext, useState, useEffect, useCallback, useRef } from 'react';
import { usePathname } from 'next/navigation';
import * as api from '@/lib/api';

interface User {
  id: string;
  email: string;
  displayName?: string | null;
  jobTitle?: string | null;
  department?: string | null;
  phone?: string | null;
  timezone?: string | null;
  bio?: string | null;
  avatarIcon?: string | null;
  avatarUrl?: string | null;
  totpEnabled?: boolean;
  mustSetupTotp?: boolean;
  role: string;
  customRoleId?: string | null;
  customRoleName?: string | null;
  permissions?: string[];
  tenantId: string;
  mustChangePassword?: boolean;
}

interface AuthState {
  user: User | null;
  organizations: api.OrganizationSummary[];
  activeProjectId: string | null;
  accessToken: string | null;
  refreshToken: string | null;
  isLoading: boolean;
  isAuthenticated: boolean;
}

interface AuthContextValue extends AuthState {
  activeOrganization: api.OrganizationSummary | null;
  activeProject: api.ProjectSummary | null;
  projects: api.ProjectSummary[];
  idleWarningSeconds: number | null;
  staySignedIn: () => void;
  login: (email: string, credentials: { password?: string; otp?: string; totpCode?: string }) => Promise<{
    success: boolean;
    requiresTotp?: boolean;
    requiresTotpSetup?: boolean;
    totpSetup?: { secret: string; otpauthUrl: string; qrDataUrl: string; enrollToken: string };
    message: string;
  }>;
  updateTokens: (accessToken: string, refreshToken?: string | null) => void;
  register: (email: string, password: string, organizationName?: string, otp?: string) => Promise<{
    success: boolean;
    message: string;
    recoveryCodes?: string[];
  }>;
  logout: () => void;
  switchOrganization: (orgId: string, nextProjectId?: string | null) => Promise<void>;
  selectProject: (projectId: string | null) => void;
  refreshOrganizations: () => Promise<api.OrganizationSummary[]>;
  clearMustChangePassword: () => void;
  updateLocalProfile: (profile: Partial<User>) => void;
  applySession: (session: {
    accessToken: string;
    refreshToken: string;
    user: User;
    organizations: api.OrganizationSummary[];
    activeProjectId?: string | null;
  }) => void;
  hasPermission: (permission: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const AUTH_STORAGE_KEY = 'infra_vault_auth';
const LEGACY_KEYS = ['bastion_vault_auth', 'kvx_auth'];

function readAuthFromStorage(): string | null {
  if (typeof window === 'undefined') return null;
  const current = localStorage.getItem(AUTH_STORAGE_KEY);
  if (current) return current;
  for (const key of LEGACY_KEYS) {
    localStorage.removeItem(key);
  }
  return null;
}

const EMPTY_AUTH_STATE: AuthState = {
  user: null,
  organizations: [],
  activeProjectId: null,
  accessToken: null,
  refreshToken: null,
  isLoading: false,
  isAuthenticated: false,
};

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<AuthState>({
    ...EMPTY_AUTH_STATE,
    isLoading: true,
  });

  const [idleWarningSeconds, setIdleWarningSeconds] = useState<number | null>(null);

  const pathname = usePathname();
  const verifyingSessionRef = useRef(false);

  const clearSessionOnly = useCallback(() => {
    setIdleWarningSeconds(null);
    setState({ ...EMPTY_AUTH_STATE });
    if (typeof window !== 'undefined') {
      localStorage.removeItem(AUTH_STORAGE_KEY);
    }
  }, []);

  const forceLogoutAndRedirect = useCallback(() => {
    clearSessionOnly();
    if (typeof window !== 'undefined' && window.location.pathname !== '/') {
      window.location.replace('/');
    }
  }, [clearSessionOnly]);

  const logout = useCallback(() => {
    setIdleWarningSeconds(null);
    setState(prev => {
      if (prev.accessToken) {
        api.logoutSession(prev.accessToken, prev.refreshToken).catch(() => {});
      }
      return { ...EMPTY_AUTH_STATE };
    });
    if (typeof window !== 'undefined') {
      localStorage.removeItem(AUTH_STORAGE_KEY);
    }
  }, []);

  // Validate stored localStorage session against PostgreSQL on hydration
  // so a reset database, deleted account, or revoked membership immediately logs out.
  useEffect(() => {
    let cancelled = false;

    async function hydrateAndVerify() {
      const stored = readAuthFromStorage();
      if (!stored) {
        if (!cancelled) setState({ ...EMPTY_AUTH_STATE });
        return;
      }

      let parsed: {
        user?: User | null;
        organizations?: api.OrganizationSummary[];
        activeProjectId?: string | null;
        accessToken?: string | null;
        refreshToken?: string | null;
      };
      try {
        parsed = JSON.parse(stored);
      } catch {
        localStorage.removeItem(AUTH_STORAGE_KEY);
        if (!cancelled) setState({ ...EMPTY_AUTH_STATE });
        return;
      }

      if (!parsed.accessToken) {
        localStorage.removeItem(AUTH_STORAGE_KEY);
        if (!cancelled) setState({ ...EMPTY_AUTH_STATE });
        return;
      }

      try {
        const [setup, me] = await Promise.all([
          api.getSetupStatus(),
          api.getMe(parsed.accessToken),
        ]);

        if (!setup.initialized || !me?.id) {
          localStorage.removeItem(AUTH_STORAGE_KEY);
          if (!cancelled) setState({ ...EMPTY_AUTH_STATE });
          return;
        }

        const liveOrgs = me.organizations || parsed.organizations || [];
        const liveOrg = liveOrgs.find(o => o.id === me.tenantId) || liveOrgs[0];
        const validProjectId =
          parsed.activeProjectId && liveOrg?.projects?.some(p => p.id === parsed.activeProjectId)
            ? parsed.activeProjectId
            : null;

        if (!cancelled) {
          setState({
            user: {
              id: me.id,
              email: me.email,
              displayName: me.displayName ?? null,
              jobTitle: me.jobTitle ?? null,
              department: me.department ?? null,
              phone: me.phone ?? null,
              timezone: me.timezone ?? 'UTC',
              bio: me.bio ?? null,
              avatarIcon: me.avatarIcon ?? null,
              avatarUrl: me.avatarUrl ?? null,
              totpEnabled: me.totpEnabled ?? false,
              mustSetupTotp: me.mustSetupTotp ?? false,
              role: me.role,
              customRoleId: me.customRoleId ?? null,
              customRoleName: me.customRoleName ?? null,
              permissions: me.permissions ?? [],
              tenantId: me.tenantId,
              mustChangePassword: me.mustChangePassword,
            },
            organizations: liveOrgs,
            activeProjectId: validProjectId,
            accessToken: parsed.accessToken,
            refreshToken: parsed.refreshToken || null,
            isLoading: false,
            isAuthenticated: true,
          });
        }
      } catch {
        // Attempt token refresh only if DB user still exists; otherwise clear stale session
        if (parsed.refreshToken) {
          try {
            const refreshed = await api.refreshToken(parsed.refreshToken);
            if (refreshed.success && refreshed.accessToken) {
              const me = await api.getMe(refreshed.accessToken);
              const liveOrgs = me.organizations || [];
              if (!cancelled) {
                setState({
                  user: {
                    id: me.id,
                    email: me.email,
                    displayName: me.displayName ?? null,
                    jobTitle: me.jobTitle ?? null,
                    department: me.department ?? null,
                    phone: me.phone ?? null,
                    timezone: me.timezone ?? 'UTC',
                    bio: me.bio ?? null,
                    avatarIcon: me.avatarIcon ?? null,
                    avatarUrl: me.avatarUrl ?? null,
                    totpEnabled: me.totpEnabled ?? false,
                    mustSetupTotp: me.mustSetupTotp ?? false,
                    role: me.role,
                    customRoleId: me.customRoleId ?? null,
                    customRoleName: me.customRoleName ?? null,
                    permissions: me.permissions ?? [],
                    tenantId: me.tenantId,
                    mustChangePassword: me.mustChangePassword,
                  },
                  organizations: liveOrgs,
                  activeProjectId: null,
                  accessToken: refreshed.accessToken,
                  refreshToken: refreshed.refreshToken || parsed.refreshToken,
                  isLoading: false,
                  isAuthenticated: true,
                });
                return;
              }
            }
          } catch {
            // Fall through to clean logout
          }
        }
        localStorage.removeItem(AUTH_STORAGE_KEY);
        if (!cancelled) setState({ ...EMPTY_AUTH_STATE });
      }
    }

    void hydrateAndVerify();
    return () => {
      cancelled = true;
    };
  }, []);

  // Re-verify live session on SPA route changes, tab focus/visibility, and periodic heartbeat
  useEffect(() => {
    if (!state.isAuthenticated || state.isLoading || !state.accessToken) return;
    const token = state.accessToken;
    let cancelled = false;

    const verifyLiveSession = async () => {
      if (verifyingSessionRef.current || cancelled) return;
      verifyingSessionRef.current = true;
      try {
        const [setup, me] = await Promise.all([
          api.getSetupStatus(),
          api.getMe(token),
        ]);
        if (cancelled) return;
        if (!setup.initialized || !me?.id) {
          forceLogoutAndRedirect();
        }
      } catch {
        if (!cancelled) {
          forceLogoutAndRedirect();
        }
      } finally {
        verifyingSessionRef.current = false;
      }
    };

    // Verify on route navigation inside protected app shell
    void verifyLiveSession();

    const onVisibilityOrFocus = () => {
      if (document.visibilityState === 'visible') {
        void verifyLiveSession();
      }
    };
    window.addEventListener('focus', onVisibilityOrFocus);
    document.addEventListener('visibilitychange', onVisibilityOrFocus);
    const interval = setInterval(() => {
      void verifyLiveSession();
    }, 30_000);

    return () => {
      cancelled = true;
      window.removeEventListener('focus', onVisibilityOrFocus);
      document.removeEventListener('visibilitychange', onVisibilityOrFocus);
      clearInterval(interval);
    };
  }, [pathname, state.isAuthenticated, state.isLoading, state.accessToken, forceLogoutAndRedirect]);

  // Automatically log out immediately when any API request returns 401 or API becomes unreachable
  useEffect(() => {
    const onUnauthorized = () => {
      forceLogoutAndRedirect();
    };
    let probingOffline = false;
    const onApiUnreachable = async () => {
      if (probingOffline) return;
      probingOffline = true;
      try {
        await api.getSetupStatus();
      } catch {
        forceLogoutAndRedirect();
      } finally {
        probingOffline = false;
      }
    };
    window.addEventListener('infravault:unauthorized', onUnauthorized);
    window.addEventListener('infravault:api-unreachable', onApiUnreachable);
    return () => {
      window.removeEventListener('infravault:unauthorized', onUnauthorized);
      window.removeEventListener('infravault:api-unreachable', onApiUnreachable);
    };
  }, [forceLogoutAndRedirect]);

  // Idle session warning (60s) + auto-logout enforced from System Settings (SESSION_IDLE_TIMEOUT_MINUTES)
  useEffect(() => {
    if (!state.isAuthenticated) {
      setIdleWarningSeconds(null);
      return;
    }
    let cancelled = false;
    let warnTimer: ReturnType<typeof setTimeout> | null = null;
    let countdownTimer: ReturnType<typeof setInterval> | null = null;
    let timeoutMs = 60 * 60 * 1000;

    const clearTimers = () => {
      if (warnTimer) clearTimeout(warnTimer);
      if (countdownTimer) clearInterval(countdownTimer);
      warnTimer = null;
      countdownTimer = null;
    };

    const armTimer = () => {
      clearTimers();
      setIdleWarningSeconds(null);
      if (timeoutMs <= 0) return;
      const warnLeadMs = timeoutMs > 60_000 ? 60_000 : Math.floor(timeoutMs / 2);
      const triggerAtMs = Math.max(1000, timeoutMs - warnLeadMs);
      warnTimer = setTimeout(() => {
        if (cancelled) return;
        let secs = Math.max(5, Math.round(warnLeadMs / 1000));
        setIdleWarningSeconds(secs);
        countdownTimer = setInterval(() => {
          secs -= 1;
          if (secs <= 0) {
            clearTimers();
            logout();
          } else {
            setIdleWarningSeconds(secs);
          }
        }, 1000);
      }, triggerAtMs);
    };

    const onActivity = () => {
      // Only auto-reset silently while warning modal is not visible
      setIdleWarningSeconds(prev => {
        if (prev === null) {
          armTimer();
        }
        return prev;
      });
    };
    const events = ['mousemove', 'mousedown', 'keydown', 'scroll', 'touchstart'];
    events.forEach(ev => window.addEventListener(ev, onActivity, { passive: true }));

    api
      .getPublicSystemSettings()
      .then(pub => {
        if (cancelled) return;
        const mins = typeof pub.sessionIdleTimeoutMinutes === 'number' ? pub.sessionIdleTimeoutMinutes : 60;
        timeoutMs = mins > 0 ? mins * 60 * 1000 : 0;
        armTimer();
      })
      .catch(() => {
        if (!cancelled) armTimer();
      });

    return () => {
      cancelled = true;
      clearTimers();
      events.forEach(ev => window.removeEventListener(ev, onActivity));
    };
  }, [state.isAuthenticated, logout]);

  const staySignedIn = useCallback(() => {
    setIdleWarningSeconds(null);
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new Event('mousedown'));
    }
  }, []);

  useEffect(() => {
    if (!state.isLoading) {
      if (state.accessToken) {
        localStorage.setItem(
          AUTH_STORAGE_KEY,
          JSON.stringify({
            user: state.user,
            organizations: state.organizations,
            activeProjectId: state.activeProjectId,
            accessToken: state.accessToken,
            refreshToken: state.refreshToken,
          }),
        );
      } else {
        localStorage.removeItem(AUTH_STORAGE_KEY);
      }
    }
  }, [
    state.user,
    state.organizations,
    state.activeProjectId,
    state.accessToken,
    state.refreshToken,
    state.isLoading,
  ]);

  const loginFn = useCallback(
    async (email: string, credentials: { password?: string; otp?: string; totpCode?: string }) => {
      try {
        const result = await api.login(email, credentials);
        if (result.success && result.accessToken && result.user) {
          const orgs = result.tenants || [];
          setState({
            user: result.user,
            organizations: orgs,
            activeProjectId: null,
            accessToken: result.accessToken,
            refreshToken: result.refreshToken || null,
            isLoading: false,
            isAuthenticated: true,
          });
        }
        return {
          success: result.success,
          requiresTotp: result.requiresTotp,
          requiresTotpSetup: result.requiresTotpSetup,
          totpSetup: result.totpSetup,
          message: result.message,
        };
      } catch (err: unknown) {
        const e = err as Error & {
          requiresTotp?: boolean;
          requiresTotpSetup?: boolean;
          totpSetup?: { secret: string; otpauthUrl: string; qrDataUrl: string; enrollToken: string };
        };
        return {
          success: false,
          requiresTotp: e.requiresTotp,
          requiresTotpSetup: e.requiresTotpSetup,
          totpSetup: e.totpSetup,
          message: e.message,
        };
      }
    },
    [],
  );

  const updateTokens = useCallback((accessToken: string, refreshToken?: string | null) => {
    setState(prev => ({
      ...prev,
      accessToken,
      ...(refreshToken !== undefined ? { refreshToken } : {}),
    }));
  }, []);

  const registerFn = useCallback(async (email: string, password: string, organizationName?: string, otp?: string) => {
    const result = await api.register(email, password, organizationName, otp);
    return {
      success: result.success,
      message: result.message,
      recoveryCodes: result.recoveryCodes,
    };
  }, []);

  const refreshOrganizations = useCallback(async () => {
    if (!state.accessToken) return [];
    const res = await api.listOrganizations(state.accessToken);
    const orgs = res.data || [];
    setState(prev => ({
      ...prev,
      organizations: orgs,
    }));
    return orgs;
  }, [state.accessToken]);

  const switchOrganization = useCallback(
    async (orgId: string, nextProjectId: string | null = null) => {
      if (!state.accessToken) return;
      const result = await api.switchTenant(state.accessToken, orgId);
      if (result.success && result.accessToken) {
        const orgsRes = await api.listOrganizations(result.accessToken);
        const orgs = orgsRes.data || [];
        const targetOrg = orgs.find(o => o.id === orgId) || result.organization;
        setState(prev => ({
          ...prev,
          accessToken: result.accessToken!,
          refreshToken: result.refreshToken || prev.refreshToken,
          organizations: orgs.length > 0 ? orgs : prev.organizations,
          activeProjectId: nextProjectId,
          user: prev.user
            ? {
                ...prev.user,
                tenantId: orgId,
                role: targetOrg?.role?.toLowerCase() || prev.user.role,
                customRoleId: targetOrg?.customRoleId ?? null,
                customRoleName: targetOrg?.customRoleName ?? null,
                permissions: targetOrg?.permissions ?? prev.user.permissions,
              }
            : null,
        }));
      }
    },
    [state.accessToken],
  );

  const selectProject = useCallback((projectId: string | null) => {
    setState(prev => ({
      ...prev,
      activeProjectId: projectId,
    }));
  }, []);

  const clearMustChangePassword = useCallback(() => {
    setState(prev => ({
      ...prev,
      user: prev.user ? { ...prev.user, mustChangePassword: false } : null,
    }));
  }, []);

  const updateLocalProfile = useCallback((profile: Partial<User>) => {
    setState(prev => ({
      ...prev,
      user: prev.user ? { ...prev.user, ...profile } : null,
    }));
  }, []);

  const applySession = useCallback(
    (session: {
      accessToken: string;
      refreshToken: string;
      user: User;
      organizations: api.OrganizationSummary[];
      activeProjectId?: string | null;
    }) => {
      setState({
        user: session.user,
        organizations: session.organizations,
        activeProjectId: session.activeProjectId ?? null,
        accessToken: session.accessToken,
        refreshToken: session.refreshToken,
        isLoading: false,
        isAuthenticated: true,
      });
    },
    [],
  );

  const activeOrganization =
    state.organizations.find(o => o.id === state.user?.tenantId) || state.organizations[0] || null;
  const projects = activeOrganization?.projects || [];
  const activeProject = projects.find(p => p.id === state.activeProjectId) || null;

  const hasPermission = useCallback(
    (perm: string) => {
      if (state.user?.role === 'owner' && !state.user?.customRoleId) return true;
      if (Array.isArray(state.user?.permissions)) {
        return state.user.permissions.includes(perm);
      }
      return state.user?.role === 'admin';
    },
    [state.user],
  );

  return (
    <AuthContext.Provider
      value={{
        ...state,
        activeOrganization,
        activeProject,
        projects,
        idleWarningSeconds,
        staySignedIn,
        login: loginFn,
        updateTokens,
        register: registerFn,
        logout,
        switchOrganization,
        selectProject,
        refreshOrganizations,
        clearMustChangePassword,
        updateLocalProfile,
        applySession,
        hasPermission,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
