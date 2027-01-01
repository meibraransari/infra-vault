'use client';

import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { usePathname } from 'next/navigation';
import * as api from '@/lib/api';
import {
  clearToken,
  heldToken,
  renewAccessToken,
  replaceToken,
  startToken,
} from '@/lib/session-token';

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
  /** Operates the whole installation: system settings, backups, global sessions. */
  isPlatformAdmin?: boolean;
  /** How this person can confirm who they are before a sensitive action */
  identityProofs?: api.IdentityProof[];
}

interface AuthState {
  user: User | null;
  organizations: api.OrganizationSummary[];
  activeProjectId: string | null;
  /** Changes on sign-in and when the organization changes, not when the token is renewed. */
  accessToken: string | null;
  isLoading: boolean;
  isAuthenticated: boolean;
}

/** Shown shortly before the server ends the session. Only the idle limit can be put off. */
export interface SessionWarning {
  seconds: number;
  kind: 'idle' | 'maximum';
}

interface LoginResult {
  success: boolean;
  requiresTotp?: boolean;
  requiresTotpSetup?: boolean;
  totpSetup?: api.TotpSetup;
  message: string;
}

interface AuthContextValue extends AuthState {
  activeOrganization: api.OrganizationSummary | null;
  activeProject: api.ProjectSummary | null;
  projects: api.ProjectSummary[];
  sessionWarning: SessionWarning | null;
  staySignedIn: () => void;
  login: (email: string, credentials: { password?: string; otp?: string; totpCode?: string }) => Promise<LoginResult>;
  /** Continue the current session with the token from a password change or a similar answer. */
  updateTokens: (accessToken: string) => void;
  register: (email: string, password: string, setupToken: string) => Promise<{
    success: boolean;
    message: string;
    recoveryCodes?: string[];
  }>;
  logout: () => Promise<void>;
  switchOrganization: (orgId: string, nextProjectId?: string | null) => Promise<void>;
  selectProject: (projectId: string | null) => void;
  refreshOrganizations: () => Promise<api.OrganizationSummary[]>;
  clearMustChangePassword: () => void;
  updateLocalProfile: (profile: Partial<User>) => void;
  /** Start working with a new session. */
  applySession: (accessToken: string) => Promise<void>;
  hasPermission: (permission: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

// Earlier versions kept both tokens here, where any script on the page could read them.
const LEGACY_AUTH_KEYS = ['infra_vault_auth', 'bastion_vault_auth', 'kvx_auth'];
const ACTIVE_PROJECT_KEY = 'infra_vault_active_project';
/** Set while a sign-out has not reached the server yet. */
const SIGN_OUT_PENDING_KEY = 'infra_vault_sign_out_pending';
const CHANNEL_NAME = 'infra-vault-session';

const CHECK_SESSION_EVERY_MS = 30_000;
const INPUT_EVENTS = ['mousemove', 'mousedown', 'keydown', 'scroll', 'touchstart'];

const storage = {
  get(key: string): string | null {
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  },
  set(key: string, value: string | null): void {
    try {
      if (value === null) localStorage.removeItem(key);
      else localStorage.setItem(key, value);
    } catch {
      // Storage is blocked: the choice lasts until the page is left.
    }
  },
};

const SIGNED_OUT: AuthState = {
  user: null,
  organizations: [],
  activeProjectId: null,
  accessToken: null,
  isLoading: false,
  isAuthenticated: false,
};

interface Deadlines {
  /** When the server ends the session without further activity, and when in any case. */
  idle: number;
  maximum: number;
  idleLimitMs: number;
}

const NO_DEADLINES: Deadlines = { idle: Infinity, maximum: Infinity, idleLimitMs: Infinity };

function toDeadlines(left: api.SessionTimeLeft | null | undefined): Deadlines {
  if (!left) return NO_DEADLINES;
  const from = (seconds: number | null) => (seconds === null ? Infinity : Date.now() + seconds * 1000);
  return {
    idle: from(left.idleEndsInSeconds),
    maximum: from(left.endsInSeconds),
    idleLimitMs: left.idleLimitSeconds === null ? Infinity : left.idleLimitSeconds * 1000,
  };
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<AuthState>({ ...SIGNED_OUT, isLoading: true });
  const [sessionWarning, setSessionWarning] = useState<SessionWarning | null>(null);
  const pathname = usePathname();

  const deadlinesRef = useRef<Deadlines>(NO_DEADLINES);
  const channelRef = useRef<BroadcastChannel | null>(null);
  const maximumDismissedRef = useRef(false);

  const forgetSession = useCallback(() => {
    clearToken();
    deadlinesRef.current = NO_DEADLINES;
    maximumDismissedRef.current = false;
    setSessionWarning(null);
    setState(SIGNED_OUT);
  }, []);

  const leaveToLogin = useCallback(() => {
    forgetSession();
    if (window.location.pathname !== '/') window.location.replace('/');
  }, [forgetSession]);

  /** Load who is signed in with the token in use, and show the app for them. */
  const loadAccount = useCallback(async (projectId: string | null) => {
    const token = heldToken();
    if (!token) return;
    const me = await api.getMe(token);
    if (heldToken() !== token) return;

    const sortNamesAsc = (a: string, b: string) =>
      a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true });
    const organizations = (me.organizations || [])
      .map(org => ({
        ...org,
        projects: [...(org.projects || [])].sort((a, b) => sortNamesAsc(a.name, b.name)),
      }))
      .sort((a, b) => sortNamesAsc(a.name, b.name));
    const projects = organizations.find(o => o.id === me.tenantId)?.projects || [];
    deadlinesRef.current = toDeadlines(me.session);
    maximumDismissedRef.current = false;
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
        // The API says "viewer" for the organization role USER, but that is the name of a project role
        role: me.role === 'viewer' ? 'user' : me.role,
        customRoleId: me.customRoleId ?? null,
        customRoleName: me.customRoleName ?? null,
        permissions: me.permissions ?? [],
        tenantId: me.tenantId,
        mustChangePassword: me.mustChangePassword ?? false,
        isPlatformAdmin: me.isPlatformAdmin ?? false,
        identityProofs: me.identityProofs ?? ['password'],
      },
      organizations,
      activeProjectId: projects.some(p => p.id === projectId) ? projectId : null,
      accessToken: token,
      isLoading: false,
      isAuthenticated: true,
    });
  }, []);

  const applySession = useCallback(
    async (accessToken: string) => {
      storage.set(SIGN_OUT_PENDING_KEY, null);
      startToken(accessToken);
      try {
        await loadAccount(null);
      } catch (err) {
        forgetSession();
        throw err;
      }
    },
    [loadAccount, forgetSession],
  );

  const endServerSession = useCallback(async () => {
    storage.set(SIGN_OUT_PENDING_KEY, '1');
    try {
      await api.logoutSession();
      storage.set(SIGN_OUT_PENDING_KEY, null);
    } catch {
      // Tried again when the app is next opened, before the session cookie is used.
    }
  }, []);

  const logout = useCallback(async () => {
    forgetSession();
    channelRef.current?.postMessage('signed-out');
    await endServerSession();
  }, [forgetSession, endServerSession]);

  // Pick up the session of this browser when the app opens
  useEffect(() => {
    let cancelled = false;

    async function restoreSession() {
      for (const key of LEGACY_AUTH_KEYS) storage.set(key, null);
      if (storage.get(SIGN_OUT_PENDING_KEY)) {
        await endServerSession();
        if (!cancelled) setState(SIGNED_OUT);
        return;
      }
      try {
        if (!heldToken()) await renewAccessToken();
        if (cancelled) return;
        if (heldToken()) await loadAccount(storage.get(ACTIVE_PROJECT_KEY));
        else setState(SIGNED_OUT);
      } catch {
        if (!cancelled) forgetSession();
      }
    }

    void restoreSession();
    return () => {
      cancelled = true;
    };
  }, [loadAccount, endServerSession, forgetSession]);

  // Signing out in one tab signs out all of them
  useEffect(() => {
    if (typeof BroadcastChannel === 'undefined') return;
    const channel = new BroadcastChannel(CHANNEL_NAME);
    channel.onmessage = event => {
      if (event.data === 'signed-out' && heldToken()) leaveToLogin();
    };
    channelRef.current = channel;
    return () => {
      channelRef.current = null;
      channel.close();
    };
  }, [leaveToLogin]);

  // What the API client reports about the session
  useEffect(() => {
    let probing = false;
    const onUnreachable = async () => {
      if (probing) return;
      probing = true;
      try {
        await api.getSetupStatus();
      } catch {
        leaveToLogin();
      } finally {
        probing = false;
      }
    };
    const onSessionChanged = () => window.location.replace('/');
    const onPasswordChangeRequired = () =>
      setState(prev => (prev.user ? { ...prev, user: { ...prev.user, mustChangePassword: true } } : prev));

    window.addEventListener('infravault:unauthorized', leaveToLogin);
    window.addEventListener('infravault:session-changed', onSessionChanged);
    window.addEventListener('infravault:api-unreachable', onUnreachable);
    window.addEventListener('infravault:password-change-required', onPasswordChangeRequired);
    return () => {
      window.removeEventListener('infravault:unauthorized', leaveToLogin);
      window.removeEventListener('infravault:session-changed', onSessionChanged);
      window.removeEventListener('infravault:api-unreachable', onUnreachable);
      window.removeEventListener('infravault:password-change-required', onPasswordChangeRequired);
    };
  }, [leaveToLogin]);

  // Ask the server regularly whether the session still exists. An ended one is reported as
  // "unauthorized" by the API client. These requests do not count as activity.
  const checkSession = useCallback(async () => {
    const token = heldToken();
    if (!token) return;
    try {
      const me = await api.getMe(token);
      if (heldToken() === token) deadlinesRef.current = toDeadlines(me.session);
    } catch {
      // A failed check says nothing about the session.
    }
  }, []);

  useEffect(() => {
    if (!state.isAuthenticated) return;
    void checkSession();
    const onVisible = () => {
      if (document.visibilityState === 'visible') void checkSession();
    };
    window.addEventListener('focus', onVisible);
    document.addEventListener('visibilitychange', onVisible);
    const interval = setInterval(() => void checkSession(), CHECK_SESSION_EVERY_MS);
    return () => {
      window.removeEventListener('focus', onVisible);
      document.removeEventListener('visibilitychange', onVisible);
      clearInterval(interval);
    };
  }, [pathname, state.isAuthenticated, checkSession]);

  const reportActivity = useCallback(async () => {
    const token = heldToken();
    if (!token) return;
    try {
      const { session } = await api.reportActivity(token);
      if (heldToken() === token) deadlinesRef.current = toDeadlines(session);
    } catch {
      // The next input reports again.
    }
  }, []);

  // Report real input to the server, and warn before it ends the session
  useEffect(() => {
    if (!state.isAuthenticated) return;
    let hadInput = false;
    let lastReport = Date.now();
    let warning = false;
    let confirming = false;

    const onInput = () => {
      // While the warning is open, only its button keeps the session
      if (!warning) hadInput = true;
    };

    const tick = () => {
      const { idle, maximum, idleLimitMs } = deadlinesRef.current;
      const now = Date.now();

      if (hadInput && now - lastReport >= Math.min(60_000, idleLimitMs / 4)) {
        hadInput = false;
        lastReport = now;
        void reportActivity();
      }

      const kind = maximum <= idle ? 'maximum' : 'idle';
      const seconds = Math.ceil((Math.min(idle, maximum) - now) / 1000);
      const lead = Math.min(60, idleLimitMs / 2000);
      warning = seconds <= lead && !(kind === 'maximum' && maximumDismissedRef.current);
      setSessionWarning(prev => {
        if (!warning) return null;
        const shown = Math.max(0, seconds);
        return prev?.seconds === shown && prev.kind === kind ? prev : { seconds: shown, kind };
      });

      // Another tab may have kept the session alive, so the server decides whether it is over.
      if (seconds <= 0 && !confirming) {
        confirming = true;
        void checkSession().finally(() => {
          confirming = false;
        });
      }
    };

    INPUT_EVENTS.forEach(name => window.addEventListener(name, onInput, { passive: true }));
    const interval = setInterval(tick, 1000);
    return () => {
      clearInterval(interval);
      INPUT_EVENTS.forEach(name => window.removeEventListener(name, onInput));
    };
  }, [state.isAuthenticated, reportActivity, checkSession]);

  const staySignedIn = useCallback(() => {
    maximumDismissedRef.current = true;
    setSessionWarning(null);
    void reportActivity();
  }, [reportActivity]);

  // Which project was open is not confidential, and survives a reload
  useEffect(() => {
    if (state.isAuthenticated) storage.set(ACTIVE_PROJECT_KEY, state.activeProjectId);
  }, [state.isAuthenticated, state.activeProjectId]);

  const login = useCallback(
    async (email: string, credentials: { password?: string; otp?: string; totpCode?: string }): Promise<LoginResult> => {
      try {
        const result = await api.login(email, credentials);
        if (result.success && result.accessToken) await applySession(result.accessToken);
        return { success: result.success, message: result.message };
      } catch (err: unknown) {
        const e = err as api.ApiError;
        return {
          success: false,
          requiresTotp: e.requiresTotp,
          requiresTotpSetup: e.requiresTotpSetup,
          totpSetup: e.totpSetup,
          message: e.message,
        };
      }
    },
    [applySession],
  );

  const refreshOrganizations = useCallback(async () => {
    if (!state.accessToken) return [];
    const res = await api.listOrganizations(state.accessToken);
    const sortNamesAsc = (a: string, b: string) =>
      a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true });
    const organizations = (res.data || [])
      .map(org => ({
        ...org,
        projects: [...(org.projects || [])].sort((a, b) => sortNamesAsc(a.name, b.name)),
      }))
      .sort((a, b) => sortNamesAsc(a.name, b.name));
    setState(prev => ({ ...prev, organizations }));
    return organizations;
  }, [state.accessToken]);

  const switchOrganization = useCallback(
    async (orgId: string, nextProjectId: string | null = null) => {
      if (!state.accessToken) return;
      const result = await api.switchTenant(state.accessToken, orgId);
      if (!result.success || !result.accessToken) return;
      startToken(result.accessToken);
      await loadAccount(nextProjectId);
    },
    [state.accessToken, loadAccount],
  );

  const selectProject = useCallback((projectId: string | null) => {
    setState(prev => ({ ...prev, activeProjectId: projectId }));
  }, []);

  const updateLocalProfile = useCallback((profile: Partial<User>) => {
    setState(prev => ({ ...prev, user: prev.user ? { ...prev.user, ...profile } : null }));
  }, []);

  const clearMustChangePassword = useCallback(
    () => updateLocalProfile({ mustChangePassword: false }),
    [updateLocalProfile],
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
        sessionWarning,
        staySignedIn,
        login,
        updateTokens: replaceToken,
        register: api.register,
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
