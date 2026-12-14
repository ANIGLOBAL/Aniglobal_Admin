import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';

type TurnstileApi = {
  render: (element: HTMLElement, options: Record<string, unknown>) => string;
  reset: (widgetId?: string) => void;
};

declare global {
  interface Window {
    ANIGLOBAL_CONFIG?: {
      authUrl?: string;
      adminApiUrl?: string;
      turnstileSiteKey?: string;
    };
    turnstile?: TurnstileApi;
  }
}

type Account = {
  id: number;
  email: string;
  username: string;
  role: string;
};

type Permission = {
  permission_code: string;
  scope_type: string;
  scope_id: string;
};

type MeResponse = {
  account: Account;
  admin_session: { expires_at: string };
  permissions: Permission[];
};

type Platform = {
  id: string;
  slug: string;
  name: string;
  description: string;
  link: string;
  status: string;
  sort_order: number;
};

type Assignment = {
  id: string;
  account_id: number;
  role_code: string;
  scope_type: string;
  scope_id: string;
  granted_at: string;
  revoked_at: string | null;
  username: string | null;
  email: string | null;
  status: string | null;
};

type AuditEvent = {
  id: string;
  action: string;
  actor_account_id: number | null;
  target_type: string;
  target_id: string | null;
  created_at: string;
};

type Application = {
  id: string;
  account_id: number;
  status: string;
  created_at: string;
  display_name?: string;
  activity_type?: string;
  title?: string;
  reason?: string;
  decision_note?: string | null;
  account_email?: string | null;
  account_username?: string | null;
};

type AccountRow = {
  id: number;
  email: string;
  username: string;
  role: string;
  status: string;
  status_reason: string | null;
  suspended_until: string | null;
  two_factor_enabled: boolean;
  last_login_at: string | null;
  created_at: string;
};

const config = window.ANIGLOBAL_CONFIG || {};
const authUrl = (localStorage.getItem('aniglobal.authUrl') || config.authUrl || '').replace(/\/$/, '');
const adminApiUrl = (localStorage.getItem('aniglobal.adminApiUrl') || config.adminApiUrl || '').replace(/\/$/, '');
const turnstileSiteKey = config.turnstileSiteKey || '';
const tokenKey = 'aniglobal.adminToken';

function classNames(...values: Array<string | false | null | undefined>) {
  return values.filter(Boolean).join(' ');
}

async function readJson(response: Response) {
  const text = await response.text();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch (_) {
    return { error: text };
  }
}

async function authRequest(path: string, body: unknown) {
  const response = await fetch(`${authUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  const data = await readJson(response);
  if (!response.ok) throw new Error(data.error || `AUTH_${response.status}`);
  return data;
}

async function adminRequest(path: string, token: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers);
  headers.set('Authorization', `Bearer ${token}`);
  if (init.body) headers.set('Content-Type', 'application/json');
  const response = await fetch(`${adminApiUrl}${path}`, { ...init, headers });
  const data = await readJson(response);
  if (response.status === 401) {
    const error = new Error('ADMIN_SESSION_EXPIRED');
    (error as Error & { status?: number }).status = 401;
    throw error;
  }
  if (!response.ok) throw new Error(data.error || `API_${response.status}`);
  return data;
}

function Login({ onAuthenticated }: { onAuthenticated: () => void }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [challenge, setChallenge] = useState('');
  const [code, setCode] = useState('');
  const [turnstileToken, setTurnstileToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const turnstileRef = useRef<HTMLDivElement>(null);
  const widgetId = useRef('');

  useEffect(() => {
    if (!turnstileSiteKey) return;
    const timer = window.setInterval(() => {
      if (!window.turnstile || !turnstileRef.current || widgetId.current) return;
      widgetId.current = window.turnstile.render(turnstileRef.current, {
        sitekey: turnstileSiteKey,
        action: 'login',
        callback: (token: string) => setTurnstileToken(token),
        'expired-callback': () => setTurnstileToken(''),
        'error-callback': () => setTurnstileToken('')
      });
      window.clearInterval(timer);
    }, 200);
    return () => window.clearInterval(timer);
  }, []);

  const submitPassword = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const data = await authRequest('/api/auth/admin/login', {
        email,
        password,
        'cf-turnstile-response': turnstileToken
      });
      if (!data.challenge_token) throw new Error('MFA_REQUIRED');
      setChallenge(data.challenge_token);
    } catch (err) {
      if (widgetId.current && window.turnstile) window.turnstile.reset(widgetId.current);
      setTurnstileToken('');
      setError(err instanceof Error ? err.message : 'LOGIN_FAILED');
    } finally {
      setBusy(false);
    }
  };

  const submitCode = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const data = await authRequest('/api/auth/2fa/login-verify', {
        challenge_token: challenge,
        code
      });
      sessionStorage.setItem(tokenKey, data.token);
      onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'VERIFY_FAILED');
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="auth-shell">
      <section className="auth-card">
        <div className="brand-mark">AG</div>
        <p className="eyebrow">ANIGLOBAL CONTROL PLANE</p>
        <h1>Admin sign in</h1>
        <p className="muted">Central account, mandatory 2FA session.</p>
        {challenge ? (
          <form onSubmit={submitCode} className="stack">
            <label>
              TOTP code
              <input
                value={code}
                onChange={(event) => setCode(event.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                required
                autoFocus
              />
            </label>
            <button type="submit" disabled={busy}>{busy ? 'Checking...' : 'Verify'}</button>
          </form>
        ) : (
          <form onSubmit={submitPassword} className="stack">
            <label>
              Email or username
              <input value={email} onChange={(event) => setEmail(event.target.value)} required autoFocus />
            </label>
            <label>
              Password
              <input type="password" value={password} onChange={(event) => setPassword(event.target.value)} required />
            </label>
            {turnstileSiteKey && <div className="turnstile" ref={turnstileRef} />}
            <button type="submit" disabled={busy || (!!turnstileSiteKey && !turnstileToken)}>
              {busy ? 'Signing in...' : 'Continue'}
            </button>
          </form>
        )}
        {error && <p className="error">{error}</p>}
      </section>
    </main>
  );
}

function Overview({ me }: { me: MeResponse }) {
  return (
    <section className="panel">
      <p className="eyebrow">SESSION</p>
      <h2>{me.account.username}</h2>
      <p className="muted">{me.account.email}</p>
      <div className="stats">
        <div><span>Role</span><strong>{me.account.role}</strong></div>
        <div><span>Session expires</span><strong>{new Date(me.admin_session.expires_at).toLocaleString()}</strong></div>
        <div><span>Permissions</span><strong>{me.permissions.length}</strong></div>
      </div>
      <div className="chips">
        {me.permissions.map((permission) => (
          <span key={`${permission.permission_code}:${permission.scope_type}:${permission.scope_id}`}>
            {permission.permission_code} · {permission.scope_id}
          </span>
        ))}
      </div>
    </section>
  );
}

function Platforms({ token }: { token: string }) {
  const [platforms, setPlatforms] = useState<Platform[]>([]);
  const [name, setName] = useState('');
  const [link, setLink] = useState('');
  const [description, setDescription] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setError('');
    try {
      const data = await adminRequest('/v1/admin/platforms', token);
      setPlatforms(data.platforms || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'LOAD_FAILED');
    }
  }, [token]);

  useEffect(() => {
    void load();
  }, [load]);

  const create = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await adminRequest('/v1/admin/platforms', token, {
        method: 'POST',
        body: JSON.stringify({ name, link, description, status: 'on-going' })
      });
      setName('');
      setLink('');
      setDescription('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CREATE_FAILED');
    } finally {
      setBusy(false);
    }
  };

  const update = async (platform: Platform, patch: Record<string, unknown>) => {
    setError('');
    try {
      await adminRequest(`/v1/admin/platforms/${platform.id}`, token, {
        method: 'PATCH',
        body: JSON.stringify(patch)
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'UPDATE_FAILED');
    }
  };

  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <p className="eyebrow">CATALOG</p>
          <h2>Platforms</h2>
        </div>
        <button className="ghost" onClick={() => void load()}>Refresh</button>
      </div>
      <form onSubmit={create} className="inline-form">
        <input placeholder="Name" value={name} onChange={(event) => setName(event.target.value)} required />
        <input placeholder="https://..." value={link} onChange={(event) => setLink(event.target.value)} required />
        <input placeholder="Description" value={description} onChange={(event) => setDescription(event.target.value)} />
        <button type="submit" disabled={busy}>Create</button>
      </form>
      {error && <p className="error">{error}</p>}
      <div className="table">
        {platforms.map((platform) => (
          <div className="row" key={platform.id}>
            <div>
              <strong>{platform.name}</strong>
              <span className="muted">{platform.slug} · {platform.link}</span>
            </div>
            <div className="row-actions">
              <span className={classNames('badge', platform.status === 'closed' && 'badge-off')}>{platform.status}</span>
              <button
                className="ghost"
                onClick={() => void update(platform, {
                  status: platform.status === 'closed' ? 'on-going' : 'closed'
                })}
              >
                {platform.status === 'closed' ? 'Reopen' : 'Close'}
              </button>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}

function Staff({ token, isOwner }: { token: string; isOwner: boolean }) {
  const [assignments, setAssignments] = useState<Assignment[]>([]);
  const [accountId, setAccountId] = useState('');
  const [role, setRole] = useState('mod');
  const [scopeType, setScopeType] = useState('platform');
  const [scopeId, setScopeId] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const data = await adminRequest('/v1/admin/staff', token);
      setAssignments(data.assignments || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'LOAD_FAILED');
    }
  }, [token]);

  useEffect(() => {
    void load();
  }, [load]);

  const assign = async (event: FormEvent) => {
    event.preventDefault();
    setError('');
    try {
      await adminRequest('/v1/admin/staff/assignments', token, {
        method: 'POST',
        body: JSON.stringify({
          account_id: Number(accountId),
          role_code: role,
          scope_type: scopeType,
          scope_id: scopeType === 'global' ? '*' : scopeId
        })
      });
      setAccountId('');
      setScopeId('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'ASSIGN_FAILED');
    }
  };

  const revoke = async (assignment: Assignment) => {
    setError('');
    try {
      await adminRequest(`/v1/admin/staff/assignments/${assignment.id}/revoke`, token, { method: 'POST' });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'REVOKE_FAILED');
    }
  };

  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <p className="eyebrow">RBAC</p>
          <h2>Staff assignments</h2>
        </div>
        <button className="ghost" onClick={() => void load()}>Refresh</button>
      </div>
      {isOwner && (
        <form onSubmit={assign} className="inline-form">
          <input placeholder="Account ID" value={accountId} onChange={(event) => setAccountId(event.target.value)} required />
          <select value={role} onChange={(event) => setRole(event.target.value)}>
            <option value="mod">Mod</option>
            <option value="admin">Admin</option>
            <option value="owner">Owner</option>
          </select>
          <select value={scopeType} onChange={(event) => setScopeType(event.target.value)}>
            <option value="platform">Platform</option>
            <option value="feature">Feature</option>
            <option value="global">Global</option>
          </select>
          <input
            placeholder="Scope ID"
            value={scopeType === 'global' ? '*' : scopeId}
            onChange={(event) => setScopeId(event.target.value)}
            disabled={scopeType === 'global'}
            required={scopeType !== 'global'}
          />
          <button type="submit">Assign</button>
        </form>
      )}
      {error && <p className="error">{error}</p>}
      <div className="table">
        {assignments.map((assignment) => (
          <div className="row" key={assignment.id}>
            <div>
              <strong>{assignment.username || `Account #${assignment.account_id}`}</strong>
              <span className="muted">
                {assignment.role_code} · {assignment.scope_type}/{assignment.scope_id}
              </span>
            </div>
            <div className="row-actions">
              <span className={classNames('badge', assignment.revoked_at && 'badge-off')}>
                {assignment.revoked_at ? 'revoked' : 'active'}
              </span>
              {!assignment.revoked_at && (
                <button className="ghost" onClick={() => void revoke(assignment)}>Revoke</button>
              )}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}

function Applications({
  token,
  canReview,
  canRevoke
}: {
  token: string;
  canReview: boolean;
  canRevoke: boolean;
}) {
  const [type, setType] = useState<'organizer' | 'activity'>('organizer');
  const [status, setStatus] = useState('');
  const [applications, setApplications] = useState<Application[]>([]);
  const [error, setError] = useState('');
  const [busyId, setBusyId] = useState('');

  const load = useCallback(async () => {
    setError('');
    try {
      const query = status ? `?status=${encodeURIComponent(status)}&limit=100` : '?limit=100';
      const data = await adminRequest(`/v1/admin/applications/${type}${query}`, token);
      setApplications(data.applications || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'LOAD_FAILED');
    }
  }, [token, type, status]);

  useEffect(() => {
    void load();
  }, [load]);

  const act = async (application: Application, action: 'approve' | 'reject' | 'revoke') => {
    const note = action === 'revoke' ? '' : window.prompt('Decision note (optional)') || '';
    setBusyId(application.id);
    setError('');
    try {
      await adminRequest(`/v1/admin/applications/${type}/${application.id}/${action}`, token, {
        method: 'POST',
        body: JSON.stringify({ decision_note: note })
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'ACTION_FAILED');
    } finally {
      setBusyId('');
    }
  };

  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <p className="eyebrow">MODERATION</p>
          <h2>Applications</h2>
        </div>
        <button className="ghost" onClick={() => void load()}>Refresh</button>
      </div>
      <div className="inline-form">
        <select value={type} onChange={(event) => setType(event.target.value as 'organizer' | 'activity')}>
          <option value="organizer">Organizer</option>
          <option value="activity">Activity</option>
        </select>
        <select value={status} onChange={(event) => setStatus(event.target.value)}>
          <option value="">All statuses</option>
          <option value="pending">Pending</option>
          <option value="approved">Approved</option>
          <option value="rejected">Rejected</option>
          <option value="revoked">Revoked</option>
          <option value="withdrawn">Withdrawn</option>
        </select>
      </div>
      {error && <p className="error">{error}</p>}
      <div className="table">
        {applications.map((application) => (
          <div className="row" key={application.id}>
            <div>
              <strong>{application.display_name || application.title || application.id}</strong>
              <span className="muted">
                {application.account_email || `Account #${application.account_id}`}
                {application.activity_type ? ` - ${application.activity_type}` : ''}
                {' - '}
                {new Date(application.created_at).toLocaleDateString()}
              </span>
              {application.reason && <span className="muted">{application.reason}</span>}
            </div>
            <div className="row-actions">
              <span className={classNames('badge', application.status !== 'approved' && 'badge-off')}>
                {application.status}
              </span>
              {application.status === 'pending' && canReview && (
                <>
                  <button className="ghost" disabled={busyId === application.id} onClick={() => void act(application, 'approve')}>
                    Approve
                  </button>
                  <button className="ghost" disabled={busyId === application.id} onClick={() => void act(application, 'reject')}>
                    Reject
                  </button>
                </>
              )}
              {application.status === 'approved' && canRevoke && (
                <button className="ghost" disabled={busyId === application.id} onClick={() => void act(application, 'revoke')}>
                  Revoke
                </button>
              )}
            </div>
          </div>
        ))}
        {!applications.length && <p className="muted">No applications.</p>}
      </div>
    </section>
  );
}

function Accounts({
  token,
  canSuspend,
  canRestore
}: {
  token: string;
  canSuspend: boolean;
  canRestore: boolean;
}) {
  const [query, setQuery] = useState('');
  const [accounts, setAccounts] = useState<AccountRow[]>([]);
  const [error, setError] = useState('');
  const [busyId, setBusyId] = useState(0);

  const load = useCallback(async () => {
    setError('');
    try {
      const data = await adminRequest(`/v1/admin/accounts?query=${encodeURIComponent(query)}&limit=100`, token);
      setAccounts(data.accounts || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'LOAD_FAILED');
    }
  }, [token, query]);

  useEffect(() => {
    void load();
  }, [load]);

  const act = async (account: AccountRow, action: 'suspend' | 'restore' | 'revoke-sessions') => {
    const reason = action === 'suspend' ? window.prompt('Suspend reason') || '' : '';
    if (action === 'suspend' && !reason) return;
    setBusyId(account.id);
    setError('');
    try {
      await adminRequest(`/v1/admin/accounts/${account.id}/${action}`, token, {
        method: 'POST',
        body: JSON.stringify({ reason })
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'ACTION_FAILED');
    } finally {
      setBusyId(0);
    }
  };

  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <p className="eyebrow">IDENTITY</p>
          <h2>Accounts</h2>
        </div>
        <button className="ghost" onClick={() => void load()}>Refresh</button>
      </div>
      <form className="inline-form" onSubmit={(event) => { event.preventDefault(); void load(); }}>
        <input placeholder="Email or username" value={query} onChange={(event) => setQuery(event.target.value)} />
        <button type="submit">Search</button>
      </form>
      {error && <p className="error">{error}</p>}
      <div className="table">
        {accounts.map((account) => (
          <div className="row" key={account.id}>
            <div>
              <strong>{account.username || account.email}</strong>
              <span className="muted">
                #{account.id} - {account.email} - {account.role} - {account.status}
              </span>
            </div>
            <div className="row-actions">
              <span className={classNames('badge', account.status !== 'active' && 'badge-off')}>
                {account.two_factor_enabled ? '2FA' : 'no 2FA'}
              </span>
              {account.status === 'active' && canSuspend && (
                <button className="ghost" disabled={busyId === account.id} onClick={() => void act(account, 'suspend')}>
                  Suspend
                </button>
              )}
              {account.status !== 'active' && canRestore && (
                <button className="ghost" disabled={busyId === account.id} onClick={() => void act(account, 'restore')}>
                  Restore
                </button>
              )}
              {account.status === 'active' && canSuspend && (
                <button className="ghost" disabled={busyId === account.id} onClick={() => void act(account, 'revoke-sessions')}>
                  Revoke sessions
                </button>
              )}
            </div>
          </div>
        ))}
        {!accounts.length && <p className="muted">No accounts.</p>}
      </div>
    </section>
  );
}

function Audit({ token }: { token: string }) {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [error, setError] = useState('');

  useEffect(() => {
    adminRequest('/v1/admin/audit?limit=100', token)
      .then((data) => setEvents(data.events || []))
      .catch((err) => setError(err instanceof Error ? err.message : 'LOAD_FAILED'));
  }, [token]);

  return (
    <section className="panel">
      <p className="eyebrow">APPEND ONLY</p>
      <h2>Audit</h2>
      {error && <p className="error">{error}</p>}
      <div className="table">
        {events.map((event) => (
          <div className="row" key={event.id}>
            <div>
              <strong>{event.action}</strong>
              <span className="muted">
                {event.target_type}/{event.target_id || '-'} · actor {event.actor_account_id || '-'}
              </span>
            </div>
            <span className="muted">{new Date(event.created_at).toLocaleString()}</span>
          </div>
        ))}
      </div>
    </section>
  );
}

export default function App() {
  const [token, setToken] = useState(() => sessionStorage.getItem(tokenKey) || '');
  const [me, setMe] = useState<MeResponse | null>(null);
  const [tab, setTab] = useState('overview');
  const [error, setError] = useState('');

  const loadMe = useCallback(async () => {
    if (!token) return;
    try {
      const data = await adminRequest('/v1/admin/me', token);
      setMe(data);
      setError('');
    } catch (err) {
      if ((err as Error & { status?: number }).status === 401) {
        sessionStorage.removeItem(tokenKey);
        setToken('');
        setMe(null);
      } else {
        setError(err instanceof Error ? err.message : 'LOAD_FAILED');
      }
    }
  }, [token]);

  useEffect(() => {
    void loadMe();
  }, [loadMe]);

  if (!token) {
    return <Login onAuthenticated={() => setToken(sessionStorage.getItem(tokenKey) || '')} />;
  }

  const isOwner = me ? me.account.role === 'owner' : false;
  const permissions = me ? me.permissions.map((permission) => permission.permission_code) : [];
  const can = (code: string) => isOwner || permissions.includes('*') || permissions.includes(code);

  const logout = async () => {
    try {
      await fetch(`${authUrl}/api/auth/logout`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` }
      });
    } finally {
      sessionStorage.removeItem(tokenKey);
      setToken('');
      setMe(null);
    }
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <p className="eyebrow">ANIGLOBAL ADMIN</p>
          <strong>{me ? me.account.username : 'Loading...'}</strong>
        </div>
        <div className="top-actions">
          {me && <span className="badge">{me.account.role}</span>}
          <button className="ghost" onClick={() => void logout()}>Sign out</button>
        </div>
      </header>
      <nav className="tabs">
        <button className={classNames(tab === 'overview' && 'active')} onClick={() => setTab('overview')}>Overview</button>
        <button className={classNames(tab === 'platforms' && 'active')} onClick={() => setTab('platforms')}>Platforms</button>
        {(isOwner || can('staff.view')) && (
          <button className={classNames(tab === 'staff' && 'active')} onClick={() => setTab('staff')}>Staff</button>
        )}
        {(isOwner || can('application.view')) && (
          <button className={classNames(tab === 'applications' && 'active')} onClick={() => setTab('applications')}>
            Applications
          </button>
        )}
        {(isOwner || can('account.view')) && (
          <button className={classNames(tab === 'accounts' && 'active')} onClick={() => setTab('accounts')}>
            Accounts
          </button>
        )}
        {(isOwner || can('audit.view')) && (
          <button className={classNames(tab === 'audit' && 'active')} onClick={() => setTab('audit')}>Audit</button>
        )}
      </nav>
      {error && <p className="error">{error}</p>}
      {me && tab === 'overview' && <Overview me={me} />}
      {me && tab === 'platforms' && <Platforms token={token} />}
      {me && tab === 'staff' && <Staff token={token} isOwner={isOwner} />}
      {me && tab === 'applications' && (
        <Applications token={token} canReview={can('application.review')} canRevoke={can('application.revoke')} />
      )}
      {me && tab === 'accounts' && (
        <Accounts token={token} canSuspend={can('account.suspend')} canRestore={can('account.restore')} />
      )}
      {me && tab === 'audit' && <Audit token={token} />}
      {!me && !error && <p className="muted">Loading session...</p>}
    </div>
  );
}
