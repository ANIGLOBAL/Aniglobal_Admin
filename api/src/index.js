const DEFAULT_ALLOWED_ORIGINS = [
  'https://aniglobal.github.io',
  'http://localhost:5173',
  'http://localhost:4173',
  'http://127.0.0.1:5173',
  'http://127.0.0.1:4173'
];

const PLATFORM_STATUSES = new Set(['on-going', 'closed', 'on-the-air']);
const SCOPE_TYPES = new Set(['global', 'platform', 'feature']);

function allowedOrigins(env) {
  const configured = String(env.CORS_ALLOWED_ORIGINS || '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  return new Set(configured.length > 0 ? configured : DEFAULT_ALLOWED_ORIGINS);
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin');
  if (!origin || !allowedOrigins(env).has(origin)) return null;
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'Access-Control-Max-Age': '600',
    Vary: 'Origin'
  };
}

function json(data, status = 200, request, env) {
  const headers = new Headers({ 'Content-Type': 'application/json' });
  const cors = request ? corsHeaders(request, env) : null;
  if (cors) for (const [key, value] of Object.entries(cors)) headers.set(key, value);
  return new Response(JSON.stringify(data), { status, headers });
}

function fail(status, error, request, env) {
  return json({ error }, status, request, env);
}

function nowIso() {
  return new Date().toISOString();
}

function bearer(request) {
  const header = request.headers.get('Authorization') || '';
  return header.startsWith('Bearer ') ? header.slice(7).trim() : '';
}

function safeJson(value) {
  try {
    return JSON.stringify(value == null ? null : value);
  } catch (_) {
    return null;
  }
}

async function appendAudit(db, request, auth, entry) {
  try {
    await db.prepare(
      `INSERT INTO admin_audit_events
        (id, actor_account_id, action, target_type, target_id, platform_id,
         before_json, after_json, ip, user_agent, request_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      crypto.randomUUID(),
      auth && auth.account ? auth.account.id : null,
      String(entry.action || 'unknown'),
      String(entry.target_type || 'unknown'),
      entry.target_id == null ? null : String(entry.target_id),
      entry.platform_id == null ? null : String(entry.platform_id),
      safeJson(entry.before),
      safeJson(entry.after),
      request.headers.get('CF-Connecting-IP') || null,
      String(request.headers.get('User-Agent') || '').slice(0, 500),
      request.headers.get('CF-Ray') || crypto.randomUUID(),
      nowIso()
    ).run();
  } catch (_) {}
}

async function authFetch(env, path, init) {
  if (env.AUTH) return env.AUTH.fetch(`https://auth.internal${path}`, init);
  return fetch(`${env.AUTH_URL.replace(/\/$/, '')}${path}`, init);
}

async function verifyAdmin(request, env) {
  if (!env.AUTH && !env.AUTH_URL) return { error: { status: 503, message: 'AUTH_URL_NOT_CONFIGURED' } };
  if (!env.AUTH_INTERNAL_SECRET) return { error: { status: 503, message: 'AUTH_INTERNAL_SECRET_NOT_CONFIGURED' } };
  const token = bearer(request);
  if (!token) return { error: { status: 401, message: 'Missing bearer token' } };
  let response;
  try {
    response = await authFetch(env, '/api/auth/internal/verify-admin-session', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'X-Internal-Secret': env.AUTH_INTERNAL_SECRET,
        'Content-Type': 'application/json'
      },
      body: '{}'
    });
  } catch (_) {
    return { error: { status: 502, message: 'AUTH_UNAVAILABLE' } };
  }
  if (!response.ok) {
    return { error: { status: response.status === 403 ? 403 : 401, message: 'ADMIN_SESSION_INVALID' } };
  }
  const data = await response.json();
  if (!data || !data.valid || !data.account) {
    return { error: { status: 401, message: 'ADMIN_SESSION_INVALID' } };
  }
  return { account: data.account, admin_session: data.admin_session };
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(value)));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function timingSafeEqual(left, right) {
  const a = await sha256Hex(left);
  const b = await sha256Hex(right);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function verifyInternal(request, env) {
  const expected = String(env.OPENWPC_INTERNAL_SECRET || env.ADMIN_INTERNAL_SECRET || '');
  if (!expected) return { ok: false, status: 503, error: 'INTERNAL_SECRET_NOT_CONFIGURED' };
  const provided = String(request.headers.get('X-Internal-Secret') || '');
  if (!provided || !(await timingSafeEqual(expected, provided))) {
    return { ok: false, status: 401, error: 'INVALID_INTERNAL_SECRET' };
  }
  return { ok: true };
}

async function callAuth(env, path, options = {}) {
  if (!env.AUTH && !env.AUTH_URL) return { status: 503, data: { error: 'AUTH_URL_NOT_CONFIGURED' } };
  if (!env.AUTH_INTERNAL_SECRET) return { status: 503, data: { error: 'AUTH_INTERNAL_SECRET_NOT_CONFIGURED' } };
  let response;
  try {
    response = await authFetch(env, path, {
      method: options.method || 'GET',
      headers: {
        'X-Internal-Secret': env.AUTH_INTERNAL_SECRET,
        'Content-Type': 'application/json'
      },
      body: options.body === undefined ? undefined : JSON.stringify(options.body)
    });
  } catch (_) {
    return { status: 502, data: { error: 'AUTH_UNAVAILABLE' } };
  }
  let data = {};
  try {
    data = await response.json();
  } catch (_) {}
  return { status: response.status, data };
}

async function loadAuthorization(db, account) {
  const role = String(account.role || '').toLowerCase();
  if (role === 'owner') {
    return {
      role,
      isOwner: true,
      permissions: [{ permission_code: '*', scope_type: 'global', scope_id: '*' }]
    };
  }
  const { results } = await db.prepare(
    `SELECT rp.permission_code, a.scope_type, a.scope_id
     FROM admin_assignments a
     JOIN admin_role_permissions rp ON rp.role_code = a.role_code
     WHERE a.account_id = ? AND a.revoked_at IS NULL`
  ).bind(account.id).all();
  return { role, isOwner: false, permissions: results || [] };
}

function hasPermission(authz, permission, platformId) {
  if (authz.isOwner) return true;
  return authz.permissions.some((row) => {
    if (row.permission_code !== permission) return false;
    if (row.scope_type === 'global') return true;
    if (!platformId) return false;
    return row.scope_type === 'platform' && row.scope_id === platformId;
  });
}

async function requirePermission(request, env, db, permission, platformId) {
  const admin = await verifyAdmin(request, env);
  if (admin.error) return { error: fail(admin.error.status, admin.error.message, request, env) };
  const authz = await loadAuthorization(db, admin.account);
  if (!hasPermission(authz, permission, platformId)) {
    return { error: fail(403, 'FORBIDDEN', request, env) };
  }
  return { account: admin.account, admin_session: admin.admin_session, authz };
}

function normalizePlatformBody(body) {
  return {
    name: body.name == null ? undefined : String(body.name).trim(),
    description: body.description == null ? undefined : String(body.description).trim(),
    link: body.link == null ? undefined : String(body.link).trim(),
    status: body.status == null ? undefined : String(body.status).trim(),
    sort_order: body.sort_order == null ? undefined : Number(body.sort_order)
  };
}

function validPlatformLink(link) {
  try {
    const url = new URL(String(link));
    return url.protocol === 'https:' || url.protocol === 'http:';
  } catch (_) {
    return false;
  }
}

async function handlePlatforms(request, env, db, url) {
  if (request.method === 'GET' && url.pathname === '/v1/platforms') {
    const { results } = await db.prepare(
      `SELECT slug, name, description, link, status, sort_order
       FROM platforms
       WHERE status IN ('on-going', 'on-the-air')
       ORDER BY sort_order ASC, name ASC`
    ).all();
    return json({ platforms: results || [] }, 200, request, env);
  }

  if (request.method === 'GET' && url.pathname === '/v1/admin/platforms') {
    const ctx = await requirePermission(request, env, db, 'platform.view');
    if (ctx.error) return ctx.error;
    const { results } = await db.prepare(
      'SELECT * FROM platforms ORDER BY sort_order ASC, name ASC'
    ).all();
    return json({ platforms: results || [] }, 200, request, env);
  }

  if (request.method === 'POST' && url.pathname === '/v1/admin/platforms') {
    const ctx = await requirePermission(request, env, db, 'platform.create');
    if (ctx.error) return ctx.error;
    let body;
    try {
      body = await request.json();
    } catch (_) {
      return fail(400, 'INVALID_JSON', request, env);
    }
    const input = normalizePlatformBody(body);
    if (!input.name || !input.link || !input.status) {
      return fail(400, 'name, link, status are required', request, env);
    }
    if (!validPlatformLink(input.link)) return fail(400, 'INVALID_LINK', request, env);
    if (!PLATFORM_STATUSES.has(input.status)) return fail(400, 'INVALID_STATUS', request, env);
    const slug = String(body.slug || input.name)
      .toLowerCase()
      .normalize('NFKD')
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 80);
    if (!slug) return fail(400, 'INVALID_SLUG', request, env);
    const timestamp = nowIso();
    try {
      await db.prepare(
        `INSERT INTO platforms
          (id, slug, name, description, link, status, sort_order, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        crypto.randomUUID(), slug, input.name, input.description || '', input.link,
        input.status, Number.isFinite(input.sort_order) ? input.sort_order : 0,
        timestamp, timestamp
      ).run();
    } catch (_) {
      return fail(409, 'PLATFORM_ALREADY_EXISTS', request, env);
    }
    const platform = await db.prepare('SELECT * FROM platforms WHERE slug = ?').bind(slug).first();
    await appendAudit(db, request, ctx, {
      action: 'platform.create',
      target_type: 'platform',
      target_id: platform.id,
      platform_id: platform.id,
      after: platform
    });
    return json({ platform }, 201, request, env);
  }

  const platformMatch = url.pathname.match(/^\/v1\/admin\/platforms\/([^/]+)$/);
  if (platformMatch && (request.method === 'PATCH' || request.method === 'DELETE')) {
    const platformId = decodeURIComponent(platformMatch[1]);
    const before = await db.prepare('SELECT * FROM platforms WHERE id = ? OR slug = ?')
      .bind(platformId, platformId).first();
    if (!before) return fail(404, 'PLATFORM_NOT_FOUND', request, env);
    const permission = request.method === 'DELETE' ? 'platform.delete' : 'platform.edit';
    const ctx = await requirePermission(request, env, db, permission, before.id);
    if (ctx.error) return ctx.error;

    if (request.method === 'DELETE') {
      await db.prepare('UPDATE platforms SET status = ?, updated_at = ? WHERE id = ?')
        .bind('closed', nowIso(), before.id).run();
      const after = await db.prepare('SELECT * FROM platforms WHERE id = ?').bind(before.id).first();
      await appendAudit(db, request, ctx, {
        action: 'platform.close',
        target_type: 'platform',
        target_id: before.id,
        platform_id: before.id,
        before,
        after
      });
      return json({ ok: true, platform: after }, 200, request, env);
    }

    let body;
    try {
      body = await request.json();
    } catch (_) {
      return fail(400, 'INVALID_JSON', request, env);
    }
    const input = normalizePlatformBody(body);
    const next = {
      name: input.name === undefined ? before.name : input.name,
      description: input.description === undefined ? before.description : input.description,
      link: input.link === undefined ? before.link : input.link,
      status: input.status === undefined ? before.status : input.status,
      sort_order: input.sort_order === undefined || !Number.isFinite(input.sort_order)
        ? before.sort_order
        : input.sort_order
    };
    if (!next.name) return fail(400, 'name is required', request, env);
    if (!validPlatformLink(next.link)) return fail(400, 'INVALID_LINK', request, env);
    if (!PLATFORM_STATUSES.has(next.status)) return fail(400, 'INVALID_STATUS', request, env);
    await db.prepare(
      `UPDATE platforms
       SET name = ?, description = ?, link = ?, status = ?, sort_order = ?, updated_at = ?
       WHERE id = ?`
    ).bind(
      next.name, next.description, next.link, next.status, next.sort_order,
      nowIso(), before.id
    ).run();
    const after = await db.prepare('SELECT * FROM platforms WHERE id = ?').bind(before.id).first();
    await appendAudit(db, request, ctx, {
      action: 'platform.edit',
      target_type: 'platform',
      target_id: before.id,
      platform_id: before.id,
      before,
      after
    });
    return json({ platform: after }, 200, request, env);
  }

  return null;
}

async function handleStaff(request, env, db, url) {
  if (url.pathname === '/v1/admin/staff' && request.method === 'GET') {
    const ctx = await requirePermission(request, env, db, 'staff.view');
    if (ctx.error) return ctx.error;
    const { results } = await db.prepare(
      `SELECT a.id, a.account_id, a.role_code, a.scope_type, a.scope_id,
              a.granted_by, a.granted_at, a.revoked_at,
              u.username, u.email, u.status
       FROM admin_assignments a
       LEFT JOIN users u ON u.id = a.account_id
       ORDER BY a.granted_at DESC`
    ).all();
    return json({ assignments: results || [] }, 200, request, env);
  }

  if (url.pathname === '/v1/admin/staff/assignments' && request.method === 'POST') {
    const ctx = await requirePermission(request, env, db, 'staff.assign_role');
    if (ctx.error) return ctx.error;
    let body;
    try {
      body = await request.json();
    } catch (_) {
      return fail(400, 'INVALID_JSON', request, env);
    }
    const accountId = Number(body.account_id);
    const roleCode = String(body.role_code || '').trim();
    const scopeType = String(body.scope_type || '').trim();
    const scopeId = String(body.scope_id || '').trim();
    if (!Number.isInteger(accountId) || accountId <= 0) return fail(400, 'INVALID_ACCOUNT', request, env);
    if (!SCOPE_TYPES.has(scopeType)) return fail(400, 'INVALID_SCOPE', request, env);
    if (scopeType === 'global' && scopeId !== '*') return fail(400, 'GLOBAL_SCOPE_REQUIRES_STAR', request, env);
    if (scopeType !== 'global' && !scopeId) return fail(400, 'SCOPE_ID_REQUIRED', request, env);
    if (roleCode === 'owner' && !ctx.authz.isOwner) {
      return fail(403, 'ONLY_OWNER_CAN_ASSIGN_OWNER', request, env);
    }
    if (roleCode !== 'owner' && scopeType === 'global' && !ctx.authz.isOwner) {
      return fail(403, 'ONLY_OWNER_CAN_ASSIGN_GLOBAL', request, env);
    }
    const role = await db.prepare('SELECT role_code FROM admin_roles WHERE role_code = ?')
      .bind(roleCode).first();
    if (!role) return fail(400, 'INVALID_ROLE', request, env);
    if (!ctx.authz.isOwner) {
      const allowed = ctx.authz.permissions.some((row) =>
        row.permission_code === 'staff.assign_role' &&
        (row.scope_type === 'global' ||
          (row.scope_type === scopeType && row.scope_id === scopeId))
      );
      if (!allowed) return fail(403, 'SCOPE_FORBIDDEN', request, env);
    }
    const target = await db.prepare('SELECT id, role, status FROM users WHERE id = ?')
      .bind(accountId).first();
    if (!target) return fail(404, 'ACCOUNT_NOT_FOUND', request, env);
    if (String(target.status || 'active') !== 'active') return fail(400, 'ACCOUNT_NOT_ACTIVE', request, env);
    const id = crypto.randomUUID();
    try {
      await db.prepare(
        `INSERT INTO admin_assignments
          (id, account_id, role_code, scope_type, scope_id, granted_by, granted_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`
      ).bind(id, accountId, roleCode, scopeType, scopeId, ctx.account.id, nowIso()).run();
    } catch (_) {
      return fail(409, 'ASSIGNMENT_ALREADY_EXISTS', request, env);
    }
    await appendAudit(db, request, ctx, {
      action: 'staff.assign',
      target_type: 'account',
      target_id: accountId,
      after: { assignment_id: id, role_code: roleCode, scope_type: scopeType, scope_id: scopeId }
    });
    return json({
      assignment: { id, account_id: accountId, role_code: roleCode, scope_type: scopeType, scope_id: scopeId }
    }, 201, request, env);
  }

  const revokeMatch = url.pathname.match(/^\/v1\/admin\/staff\/assignments\/([^/]+)\/revoke$/);
  if (revokeMatch && request.method === 'POST') {
    const ctx = await requirePermission(request, env, db, 'staff.revoke');
    if (ctx.error) return ctx.error;
    const assignmentId = decodeURIComponent(revokeMatch[1]);
    const assignment = await db.prepare('SELECT * FROM admin_assignments WHERE id = ?')
      .bind(assignmentId).first();
    if (!assignment || assignment.revoked_at) return fail(404, 'ASSIGNMENT_NOT_FOUND', request, env);
    if (assignment.role_code === 'owner' && !ctx.authz.isOwner) {
      return fail(403, 'ONLY_OWNER_CAN_REVOKE_OWNER', request, env);
    }
    await db.prepare('UPDATE admin_assignments SET revoked_at = ? WHERE id = ?')
      .bind(nowIso(), assignmentId).run();
    await appendAudit(db, request, ctx, {
      action: 'staff.revoke',
      target_type: 'account',
      target_id: assignment.account_id,
      before: assignment
    });
    return json({ ok: true, assignment_id: assignmentId }, 200, request, env);
  }

  return null;
}

async function handleAccounts(request, env, db, url) {
  if (url.pathname === '/v1/admin/accounts' && request.method === 'GET') {
    const ctx = await requirePermission(request, env, db, 'account.view');
    if (ctx.error) return ctx.error;
    const params = new URLSearchParams();
    for (const key of ['query', 'status', 'limit']) {
      const value = url.searchParams.get(key);
      if (value) params.set(key, value);
    }
    const result = await callAuth(env, `/api/auth/internal/accounts?${params.toString()}`);
    if (result.status < 200 || result.status >= 300) {
      return fail(result.status >= 500 ? 502 : result.status, result.data.error || 'AUTH_REQUEST_FAILED', request, env);
    }
    return json({ accounts: result.data.accounts || [] }, 200, request, env);
  }

  const match = url.pathname.match(/^\/v1\/admin\/accounts\/(\d+)\/(suspend|restore|revoke-sessions)$/);
  if (!match || request.method !== 'POST') return null;
  const accountId = Number(match[1]);
  const action = match[2];
  const permission = action === 'restore' ? 'account.restore' : 'account.suspend';
  const ctx = await requirePermission(request, env, db, permission);
  if (ctx.error) return ctx.error;
  if (accountId === ctx.account.id && action !== 'restore') {
    return fail(400, 'CANNOT_MODIFY_SELF', request, env);
  }
  let body = {};
  try {
    body = await request.json();
  } catch (_) {}
  const result = await callAuth(env, `/api/auth/internal/accounts/${accountId}/${action}`, {
    method: 'POST',
    body
  });
  if (result.status < 200 || result.status >= 300) {
    return fail(result.status >= 500 ? 502 : result.status, result.data.error || 'AUTH_REQUEST_FAILED', request, env);
  }
  await appendAudit(db, request, ctx, {
    action: `account.${action}`,
    target_type: 'account',
    target_id: accountId,
    after: { reason: body.reason || null, suspended_until: body.suspended_until || null }
  });
  return json({ ok: true, account_id: accountId, action }, 200, request, env);
}

const APPLICATION_TABLES = {
  organizer: 'organizer_applications',
  activity: 'activity_applications'
};

async function handleApplications(request, env, db, url) {
  const internalMatch = url.pathname.match(/^\/internal\/applications\/([^/]+)$/);
  const internalCreate = url.pathname === '/internal/applications/organizer' ||
    url.pathname === '/internal/applications/activity';
  if (internalMatch || internalCreate) {
    const internal = await verifyInternal(request, env);
    if (!internal.ok) {
      return json({ error: internal.error }, internal.status);
    }
    if (internalMatch && request.method === 'GET') {
      const id = decodeURIComponent(internalMatch[1]);
      const organizer = await db.prepare('SELECT * FROM organizer_applications WHERE id = ?').bind(id).first();
      if (organizer) return json({ type: 'organizer', application: organizer });
      const activity = await db.prepare('SELECT * FROM activity_applications WHERE id = ?').bind(id).first();
      if (activity) return json({ type: 'activity', application: activity });
      return json({ error: 'APPLICATION_NOT_FOUND' }, 404);
    }
    if (!internalCreate || request.method !== 'POST') return json({ error: 'METHOD_NOT_ALLOWED' }, 405);
    let body;
    try {
      body = await request.json();
    } catch (_) {
      return json({ error: 'INVALID_JSON' }, 400);
    }
    const accountId = Number(body.account_id);
    if (!Number.isInteger(accountId) || accountId <= 0) return json({ error: 'INVALID_ACCOUNT' }, 400);
    const account = await db.prepare('SELECT id, status FROM users WHERE id = ?').bind(accountId).first();
    if (!account) return json({ error: 'ACCOUNT_NOT_FOUND' }, 404);
    if (String(account.status || 'active') !== 'active') return json({ error: 'ACCOUNT_NOT_ACTIVE' }, 400);
    const timestamp = nowIso();
    const id = crypto.randomUUID();
    if (url.pathname.endsWith('/organizer')) {
      const displayName = String(body.display_name || '').trim().slice(0, 120);
      const reason = String(body.reason || '').trim().slice(0, 4000);
      if (!displayName || !reason) return json({ error: 'display_name and reason are required' }, 400);
      const evidence = Array.isArray(body.evidence_urls) ? body.evidence_urls : [];
      try {
        await db.prepare(
          `INSERT INTO organizer_applications
            (id, account_id, display_name, experience, portfolio_url, evidence_urls, reason,
             status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`
        ).bind(
          id, accountId, displayName,
          String(body.experience || '').slice(0, 4000),
          body.portfolio_url ? String(body.portfolio_url).slice(0, 500) : null,
          JSON.stringify(evidence.slice(0, 10)), reason, timestamp, timestamp
        ).run();
      } catch (_) {
        return json({ error: 'PENDING_APPLICATION_EXISTS' }, 409);
      }
      const application = await db.prepare('SELECT * FROM organizer_applications WHERE id = ?').bind(id).first();
      await appendAudit(db, request, null, {
        action: 'application.organizer.submit',
        target_type: 'application',
        target_id: id,
        after: { account_id: accountId, status: 'pending' }
      });
      return json({ application }, 201);
    }

    const activityType = String(body.activity_type || '').trim();
    if (!['event', 'tournament', 'environment', 'other'].includes(activityType)) {
      return json({ error: 'INVALID_ACTIVITY_TYPE' }, 400);
    }
    const title = String(body.title || '').trim().slice(0, 200);
    const description = String(body.description || '').trim().slice(0, 8000);
    if (!title || !description) return json({ error: 'title and description are required' }, 400);
    const pending = await db.prepare(
      `SELECT pending_slot FROM activity_applications
       WHERE account_id = ? AND status = 'pending' AND pending_slot IS NOT NULL`
    ).bind(accountId).all();
    const used = new Set((pending.results || []).map((row) => Number(row.pending_slot)));
    const pendingSlot = used.has(1) ? (used.has(2) ? null : 2) : 1;
    if (!pendingSlot) return json({ error: 'TOO_MANY_PENDING_APPLICATIONS' }, 409);
    const details = body.details && typeof body.details === 'object' ? body.details : {};
    try {
      await db.prepare(
        `INSERT INTO activity_applications
          (id, account_id, activity_type, title, description, scheduled_start, scheduled_end,
           details_json, status, pending_slot, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`
      ).bind(
        id, accountId, activityType, title, description,
        body.scheduled_start ? String(body.scheduled_start) : null,
        body.scheduled_end ? String(body.scheduled_end) : null,
        JSON.stringify(details).slice(0, 20000), pendingSlot, timestamp, timestamp
      ).run();
    } catch (_) {
      return json({ error: 'PENDING_APPLICATION_EXISTS' }, 409);
    }
    const application = await db.prepare('SELECT * FROM activity_applications WHERE id = ?').bind(id).first();
    await appendAudit(db, request, null, {
      action: 'application.activity.submit',
      target_type: 'application',
      target_id: id,
      after: { account_id: accountId, status: 'pending' }
    });
    return json({ application }, 201);
  }

  const listMatch = url.pathname.match(/^\/v1\/admin\/applications\/(organizer|activity)$/);
  if (listMatch && request.method === 'GET') {
    const ctx = await requirePermission(request, env, db, 'application.view');
    if (ctx.error) return ctx.error;
    const table = APPLICATION_TABLES[listMatch[1]];
    const status = String(url.searchParams.get('status') || '').trim();
    const limit = Math.min(Math.max(Number(url.searchParams.get('limit')) || 50, 1), 200);
    const allowedStatus = ['pending', 'approved', 'rejected', 'withdrawn', 'revoked'];
    const clauses = [];
    const binds = [];
    if (status && allowedStatus.includes(status)) {
      clauses.push('a.status = ?');
      binds.push(status);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const { results } = await db.prepare(
      `SELECT a.*, u.email AS account_email, u.username AS account_username
       FROM ${table} a
       LEFT JOIN users u ON u.id = a.account_id
       ${where}
       ORDER BY a.created_at DESC LIMIT ?`
    ).bind(...binds, limit).all();
    return json({ applications: results || [] }, 200, request, env);
  }

  const actionMatch = url.pathname.match(
    /^\/v1\/admin\/applications\/(organizer|activity)\/([^/]+)\/(approve|reject|revoke)$/
  );
  if (!actionMatch || request.method !== 'POST') return null;
  const type = actionMatch[1];
  const table = APPLICATION_TABLES[type];
  const applicationId = decodeURIComponent(actionMatch[2]);
  const action = actionMatch[3];
  const permission = action === 'revoke' ? 'application.revoke' : 'application.review';
  const ctx = await requirePermission(request, env, db, permission);
  if (ctx.error) return ctx.error;
  const before = await db.prepare(`SELECT * FROM ${table} WHERE id = ?`).bind(applicationId).first();
  if (!before) return fail(404, 'APPLICATION_NOT_FOUND', request, env);
  let body = {};
  try {
    body = await request.json();
  } catch (_) {}
  const note = body.decision_note == null ? null : String(body.decision_note).trim().slice(0, 2000);
  const timestamp = nowIso();
  let result;
  if (action === 'revoke') {
    if (before.status !== 'approved') return fail(409, 'APPLICATION_NOT_APPROVED', request, env);
    result = type === 'organizer'
      ? await db.prepare(
        `UPDATE organizer_applications
         SET status = 'revoked', revoked_by = ?, revoked_at = ?, updated_at = ?
         WHERE id = ? AND status = 'approved'`
      ).bind(ctx.account.id, timestamp, timestamp, applicationId).run()
      : await db.prepare(
        `UPDATE activity_applications
         SET status = 'revoked', revoked_by = ?, revoked_at = ?, pending_slot = NULL, updated_at = ?
         WHERE id = ? AND status = 'approved'`
      ).bind(ctx.account.id, timestamp, timestamp, applicationId).run();
  } else {
    if (before.status !== 'pending') return fail(409, 'APPLICATION_NOT_PENDING', request, env);
    if (type === 'organizer' && action === 'approve') {
      const existing = await db.prepare(
        `SELECT id FROM organizer_applications
         WHERE account_id = ? AND status = 'approved' AND id <> ?`
      ).bind(before.account_id, applicationId).first();
      if (existing) return fail(409, 'ORGANIZER_ALREADY_APPROVED', request, env);
    }
    const nextStatus = action === 'approve' ? 'approved' : 'rejected';
    try {
      result = type === 'organizer'
        ? await db.prepare(
          `UPDATE organizer_applications
           SET status = ?, reviewed_by = ?, reviewed_at = ?, decision_note = ?, updated_at = ?
           WHERE id = ? AND status = 'pending'`
        ).bind(nextStatus, ctx.account.id, timestamp, note, timestamp, applicationId).run()
        : await db.prepare(
          `UPDATE activity_applications
           SET status = ?, reviewed_by = ?, reviewed_at = ?, decision_note = ?,
               pending_slot = NULL, updated_at = ?
           WHERE id = ? AND status = 'pending'`
        ).bind(nextStatus, ctx.account.id, timestamp, note, timestamp, applicationId).run();
    } catch (error) {
      if (String(error && error.message || error).includes('UNIQUE')) {
        return fail(409, 'APPLICATION_CONFLICT', request, env);
      }
      throw error;
    }
  }
  if (!result.meta || result.meta.changes === 0) {
    return fail(409, 'APPLICATION_STATE_CHANGED', request, env);
  }
  const after = await db.prepare(`SELECT * FROM ${table} WHERE id = ?`).bind(applicationId).first();
  await appendAudit(db, request, ctx, {
    action: `application.${type}.${action}`,
    target_type: 'application',
    target_id: applicationId,
    before,
    after
  });
  return json({ application: after }, 200, request, env);
}

async function handleAdmin(request, env, db, url) {
  if (url.pathname === '/v1/admin/me' && request.method === 'GET') {
    const admin = await verifyAdmin(request, env);
    if (admin.error) return fail(admin.error.status, admin.error.message, request, env);
    const authz = await loadAuthorization(db, admin.account);
    return json({
      account: admin.account,
      admin_session: admin.admin_session,
      permissions: authz.permissions
    }, 200, request, env);
  }

  if (url.pathname === '/v1/admin/audit' && request.method === 'GET') {
    const ctx = await requirePermission(request, env, db, 'audit.view');
    if (ctx.error) return ctx.error;
    const limit = Math.min(Math.max(Number(url.searchParams.get('limit')) || 50, 1), 200);
    const action = url.searchParams.get('action');
    const actor = url.searchParams.get('actor');
    const clauses = [];
    const binds = [];
    if (action) {
      clauses.push('action = ?');
      binds.push(action);
    }
    if (actor) {
      clauses.push('actor_account_id = ?');
      binds.push(Number(actor));
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const { results } = await db.prepare(
      `SELECT * FROM admin_audit_events ${where} ORDER BY created_at DESC LIMIT ?`
    ).bind(...binds, limit).all();
    return json({ events: results || [] }, 200, request, env);
  }

  return null;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') {
      const cors = corsHeaders(request, env);
      if (!cors) return new Response(null, { status: 403 });
      return new Response(null, { status: 204, headers: cors });
    }
    try {
      const db = env.DB;
      if (!db) return fail(503, 'DB_NOT_CONFIGURED', request, env);
      const platformResponse = await handlePlatforms(request, env, db, url);
      if (platformResponse) return platformResponse;
      const staffResponse = await handleStaff(request, env, db, url);
      if (staffResponse) return staffResponse;
      const applicationsResponse = await handleApplications(request, env, db, url);
      if (applicationsResponse) return applicationsResponse;
      const accountsResponse = await handleAccounts(request, env, db, url);
      if (accountsResponse) return accountsResponse;
      const adminResponse = await handleAdmin(request, env, db, url);
      if (adminResponse) return adminResponse;
      return fail(404, 'NOT_FOUND', request, env);
    } catch (error) {
      console.error(error);
      return fail(500, 'INTERNAL_ERROR', request, env);
    }
  }
};
