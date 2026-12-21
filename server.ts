import 'dotenv/config';
import express from 'express';
import http from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import { z } from 'zod';
import crypto from 'crypto';
import {
  countPendingAccessRequests,
  createAccessRequest,
  createIngestToken,
  createOrUpdateApprovedCredentialUser,
  createSigmaRuleRecord,
  deleteSigmaRuleRecord,
  deleteThreatIntelIoc,
  getAccessRequestById,
  getDashboardSummaryData,
  getUserByUid,
  getUserForCredentialLogin,
  insertAuditLog,
  listAccessRequests,
  listAuditLogs,
  listCollectors,
  listIngestTokens,
  listSigmaRules,
  listThreatIntelIocs,
  listUsers,
  queryAlerts,
  queryLogs,
  revokeIngestToken,
  touchUserLastSeen,
  updateAccessRequestDecision,
  updateAlertRecord,
  updateSigmaRuleRecord,
  updateUserAccountStatus,
  updateUserPassword,
  updateUserRole,
  upsertThreatIntelIoc,
  verifyIngestToken,
} from './src/db/repository.ts';
import {
  generateLoginId,
  generateTempPassword,
  hashPassword,
  signSessionJwt,
  verifyPassword,
} from './server/services/credentials.ts';
import {
  getMailerStatus,
  sendApprovalCredentialsEmail,
  sendRejectionEmail,
} from './server/services/mailer.ts';
import { requireAuth, requireRole, type AuthRequest } from './src/middleware/auth.ts';
import {
  normalizeRawEvent,
  processIngestedLog,
  serializeAlert,
} from './server/services/ingestPipeline.ts';
import { getKafkaStatus, getKafkaTopicStats } from './server/services/kafkaPipeline.ts';
import {
  getMetricsSnapshot,
  getPrometheusScrapes,
  recordHttpRequest,
  renderPrometheusMetrics,
} from './server/services/metrics.ts';
import { getOpenSearchStatus } from './server/services/opensearch.ts';
import { matchLogAgainstRule, parseSigmaYaml } from './server/services/sigmaEngine.ts';
import { getThreatIntelStatus, lookupIndicator } from './server/services/threatIntel.ts';
import { attachWebSocketServer, broadcastSiemEvent, getActiveWsCount } from './server/services/wsHub.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const isProduction = process.env['NODE_ENV'] === 'production';
const PORT = Number(process.env['PORT'] ?? 3000);

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));

// Track HTTP request metrics for Prometheus
app.use((req, res, next) => {
  res.on('finish', () => {
    if (req.path !== '/metrics') {
      recordHttpRequest(res.statusCode);
    }
  });
  next();
});

// Public health & Prometheus scrape endpoints
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'spytech94-siem' });
});

app.get('/metrics', (_req, res) => {
  res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
  res.send(renderPrometheusMetrics());
});

// Lightweight in-memory rate limiter for auth & registration routes
const authAttempts = new Map<string, { count: number; resetAt: number }>();
function checkRateLimit(bucketKey: string, maxRequests: number, windowMs: number): boolean {
  const now = Date.now();
  const entry = authAttempts.get(bucketKey);
  if (!entry || entry.resetAt <= now) {
    authAttempts.set(bucketKey, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= maxRequests) return false;
  entry.count += 1;
  return true;
}

const requestAccessSchema = z.object({
  fullName: z.string().trim().min(2).max(120),
  email: z.string().trim().email().max(180),
  organization: z.string().trim().max(120).optional().default(''),
  requestedRole: z.enum(['analyst', 'viewer']).optional().default('analyst'),
  reason: z.string().trim().min(5).max(800),
});

app.post('/api/auth/request-access', async (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  if (!checkRateLimit(`req:${ip}`, 12, 10 * 60_000)) {
    res.status(429).json({ error: 'Too many access requests. Please try again in a few minutes.' });
    return;
  }
  const parsed = requestAccessSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please complete your name, valid email, and reason for access.' });
    return;
  }
  try {
    const { duplicate, request } = await createAccessRequest({
      requestUid: `req-sp94-${crypto.randomUUID().slice(0, 8)}`,
      fullName: parsed.data.fullName,
      email: parsed.data.email,
      organization: parsed.data.organization,
      requestedRole: parsed.data.requestedRole,
      reason: parsed.data.reason,
    });
    if (duplicate) {
      res.status(409).json({
        error: 'A pending access request already exists for this email. Wait for administrator approval.',
      });
      return;
    }

    await insertAuditLog({
      actorUid: 'public-registration',
      actorEmail: request.email,
      actorRole: 'applicant',
      action: 'ACCESS_REQUEST_SUBMITTED',
      resource: request.requestUid,
      details: `${request.fullName} requested ${request.requestedRole} access.`,
    });

    broadcastSiemEvent({
      type: 'access_request:created',
      request: {
        ...request,
        requestedRole: request.requestedRole as 'analyst' | 'viewer',
        status: request.status as 'pending' | 'approved' | 'rejected',
        approvedRole: request.approvedRole as 'admin' | 'analyst' | 'viewer' | null,
        emailDeliveryStatus: request.emailDeliveryStatus as 'pending' | 'sent' | 'manual_required' | 'failed',
        reviewedAt: request.reviewedAt ? request.reviewedAt.toISOString() : null,
        createdAt: request.createdAt.toISOString(),
      },
    });

    res.status(201).json({
      submitted: true,
      requestUid: request.requestUid,
      message: 'Your registration request has been submitted for administrator approval. Once approved, your Login ID and temporary password will be sent to your email.',
    });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to submit registration request.',
    });
  }
});

const loginSchema = z.object({
  loginId: z.string().trim().min(3).max(180),
  password: z.string().min(1).max(200),
});

app.post('/api/auth/login', async (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  if (!checkRateLimit(`login:${ip}`, 20, 5 * 60_000)) {
    res.status(429).json({ error: 'Too many sign-in attempts. Please wait a few minutes.' });
    return;
  }
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Enter your Login ID (or email) and password.' });
    return;
  }
  try {
    const account = await getUserForCredentialLogin(parsed.data.loginId);
    if (!account || !account.passwordHash || !account.passwordSalt) {
      res.status(401).json({ error: 'Invalid Login ID or password.' });
      return;
    }
    if (account.accountStatus === 'disabled') {
      res.status(403).json({ error: 'This account has been disabled by an administrator.' });
      return;
    }
    const valid = verifyPassword(parsed.data.password, account.passwordHash, account.passwordSalt);
    if (!valid) {
      res.status(401).json({ error: 'Invalid Login ID or password.' });
      return;
    }

    await touchUserLastSeen(account.uid);
    const role = (account.role as 'admin' | 'analyst' | 'viewer') || 'analyst';
    const token = signSessionJwt({
      uid: account.uid,
      email: account.email,
      displayName: account.displayName,
      role,
      loginId: account.loginId ?? null,
    });

    await insertAuditLog({
      actorUid: account.uid,
      actorEmail: account.email,
      actorRole: role,
      action: 'CREDENTIAL_SIGN_IN',
      resource: account.loginId ?? account.email,
      details: 'Signed in using Login ID and password.',
    });

    res.json({
      token,
      user: {
        uid: account.uid,
        email: account.email,
        displayName: account.displayName,
        role,
        loginId: account.loginId ?? null,
        mustChangePassword: Boolean(account.mustChangePassword),
        authProvider: 'credentials',
        dbId: account.id,
      },
    });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to complete sign-in.',
    });
  }
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(200),
  newPassword: z.string().min(10).max(200),
});

app.post('/api/auth/change-password', requireAuth, async (req: AuthRequest, res) => {
  if (req.appUser?.authProvider !== 'credentials') {
    res.status(400).json({ error: 'Password changes apply only to Login ID accounts.' });
    return;
  }
  const parsed = changePasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'New password must be at least 10 characters long.' });
    return;
  }
  try {
    const account = await getUserForCredentialLogin(req.appUser.loginId ?? req.appUser.email);
    if (!account || !account.passwordHash || !account.passwordSalt) {
      res.status(404).json({ error: 'Credential profile not found.' });
      return;
    }
    const ok = verifyPassword(parsed.data.currentPassword, account.passwordHash, account.passwordSalt);
    if (!ok) {
      res.status(401).json({ error: 'Current password is incorrect.' });
      return;
    }
    const { hash, salt } = hashPassword(parsed.data.newPassword);
    await updateUserPassword(account.uid, hash, salt, false);
    await insertAuditLog({
      actorUid: req.appUser.uid,
      actorEmail: req.appUser.email,
      actorRole: req.appUser.role,
      action: 'CHANGE_PASSWORD',
      resource: req.appUser.loginId ?? req.appUser.email,
      details: 'User updated account password.',
    });
    res.json({ updated: true, mustChangePassword: false });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to update password.',
    });
  }
});

// Current authenticated profile + RBAC role
app.get('/api/me', requireAuth, (req: AuthRequest, res) => {
  res.json({ user: req.appUser });
});

// Dashboard Summary
app.get('/api/dashboard/summary', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const base = await getDashboardSummaryData();
    const tiStatus = getThreatIntelStatus();
    res.json({
      ...base,
      kafkaTopics: getKafkaTopicStats(),
      integrations: {
        postgresql: { connected: true, label: 'Cloud SQL PostgreSQL active' },
        opensearch: getOpenSearchStatus(),
        kafka: getKafkaStatus(),
        abuseipdb: tiStatus.abuseipdb,
        misp: tiStatus.misp,
        prometheus: { endpoint: '/metrics', scrapes: getPrometheusScrapes() },
      },
    });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to load dashboard summary.',
    });
  }
});

// Logs explorer
app.get('/api/logs', requireAuth, async (req: AuthRequest, res) => {
  try {
    const search = typeof req.query.search === 'string' ? req.query.search : undefined;
    const source = typeof req.query.source === 'string' ? req.query.source : undefined;
    const severity = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    const limit = typeof req.query.limit === 'string' ? Number(req.query.limit) : 100;
    const rows = await queryLogs({ search, source, severity, limit: Number.isFinite(limit) ? limit : 100 });
    res.json({ logs: rows });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to query logs.',
    });
  }
});

// Dual auth middleware for /api/ingest (Collector X-Ingest-Token OR Firebase Bearer JWT)
async function requireIngestAuth(req: AuthRequest, res: express.Response, next: express.NextFunction) {
  const ingestToken = req.headers['x-ingest-token'];
  if (typeof ingestToken === 'string' && ingestToken.trim()) {
    const valid = await verifyIngestToken(ingestToken);
    if (!valid) {
      res.status(401).json({ error: 'Invalid or revoked collector ingest token.' });
      return;
    }
    req.appUser = {
      uid: 'collector-agent',
      email: 'collector@spytech94.local',
      displayName: 'Collector Agent',
      role: 'analyst',
      loginId: null,
      mustChangePassword: false,
      authProvider: 'credentials',
      dbId: 0,
    };
    next();
    return;
  }
  await requireAuth(req, res, () => {
    if (req.appUser?.role === 'viewer') {
      res.status(403).json({ error: 'Viewers cannot ingest events. Requires analyst or admin role.' });
      return;
    }
    next();
  });
}

// Log Ingestion Endpoint (single object or batch array)
app.post('/api/ingest', requireIngestAuth, async (req: AuthRequest, res) => {
  try {
    const body = req.body as unknown;
    const items: Record<string, unknown>[] = Array.isArray(body)
      ? body.slice(0, 25)
      : body && typeof body === 'object' && Array.isArray((body as { events?: unknown }).events)
        ? ((body as { events: Record<string, unknown>[] }).events).slice(0, 25)
        : body && typeof body === 'object'
          ? [body as Record<string, unknown>]
          : [];

    if (items.length === 0) {
      res.status(400).json({ error: 'Request body must include a log event object or events array.' });
      return;
    }

    const fallbackSource =
      typeof req.query.source === 'string' &&
      ['sysmon', 'winlogbeat', 'filebeat', 'suricata', 'api'].includes(req.query.source)
        ? (req.query.source as 'sysmon' | 'winlogbeat' | 'filebeat' | 'suricata' | 'api')
        : 'api';

    const results = [];
    let alertsCount = 0;

    for (const raw of items) {
      const normalized = normalizeRawEvent(raw, fallbackSource);
      const result = await processIngestedLog(normalized);
      results.push(result);
      alertsCount += result.alertsCreated.length;
    }

    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'INGEST_EVENTS',
      resource: '/api/ingest',
      details: `Ingested ${results.filter((r) => r.log).length} event(s), triggered ${alertsCount} alert(s).`,
    });

    res.status(201).json({
      ingested: results.filter((r) => r.log).length,
      alertsTriggered: alertsCount,
      results,
    });
  } catch (error) {
    console.error('Ingestion failed:', error);
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Log ingestion failed.',
    });
  }
});

// Alerts queue & triage
app.get('/api/alerts', requireAuth, async (req: AuthRequest, res) => {
  try {
    const status = typeof req.query.status === 'string' ? req.query.status : undefined;
    const severity = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    const search = typeof req.query.search === 'string' ? req.query.search : undefined;
    const rows = await queryAlerts({ status, severity, search, limit: 150 });
    res.json({ alerts: rows });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to load alerts.',
    });
  }
});

const updateAlertSchema = z.object({
  status: z.enum(['open', 'investigating', 'resolved', 'false_positive']).optional(),
  notes: z.string().max(2000).optional(),
  assignToSelf: z.boolean().optional(),
});

app.patch('/api/alerts/:id', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthRequest, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid alert ID.' });
      return;
    }
    const parsed = updateAlertSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid alert update payload.' });
      return;
    }

    const updated = await updateAlertRecord(id, {
      status: parsed.data.status,
      notes: parsed.data.notes,
      assignedToUid: parsed.data.assignToSelf ? req.appUser!.uid : undefined,
    });
    if (!updated) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }

    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'UPDATE_ALERT',
      resource: `alert:${updated.alertUid}`,
      details: `Updated status to ${updated.status}.`,
    });

    broadcastSiemEvent({
      type: 'alert:updated',
      alert: serializeAlert(updated as unknown as Record<string, unknown>),
    });

    res.json({ alert: updated });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to update alert.',
    });
  }
});

// Sigma Rules CRUD & live test
app.get('/api/rules', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const rules = await listSigmaRules();
    res.json({ rules });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to load Sigma rules.',
    });
  }
});

const createRuleSchema = z.object({
  yamlContent: z.string().min(10).max(20000),
  matchField: z.enum(['any', 'message', 'commandLine', 'processName', 'action']).optional(),
  enabled: z.boolean().optional(),
});

app.post('/api/rules', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthRequest, res) => {
  try {
    const parsed = createRuleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Please provide valid Sigma YAML content.' });
      return;
    }
    const sigma = parseSigmaYaml(parsed.data.yamlContent);
    if (!sigma.ok) {
      res.status(400).json({ error: sigma.error });
      return;
    }

    const created = await createSigmaRuleRecord({
      ruleUid: `sigma-sp94-${Date.now().toString(36)}`,
      title: sigma.meta.title,
      description: sigma.meta.description,
      status: sigma.meta.status,
      level: sigma.meta.level,
      logsourceProduct: sigma.meta.logsourceProduct,
      logsourceCategory: sigma.meta.logsourceCategory,
      yamlContent: parsed.data.yamlContent,
      mitreTactic: sigma.meta.mitreTactic,
      mitreTechnique: sigma.meta.mitreTechnique,
      matchField: parsed.data.matchField ?? 'any',
      matchKeywords: sigma.meta.matchKeywords,
      enabled: parsed.data.enabled ?? true,
      authorUid: req.appUser!.uid,
    });

    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'CREATE_SIGMA_RULE',
      resource: created.ruleUid,
      details: `Created rule "${created.title}" (${created.level}).`,
    });

    broadcastSiemEvent({
      type: 'rule:created',
      rule: created as unknown as Parameters<typeof broadcastSiemEvent>[0] extends { rule: infer R } ? R : never,
    });

    res.status(201).json({ rule: created });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to create Sigma rule.',
    });
  }
});

app.patch('/api/rules/:id', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthRequest, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid rule ID.' });
      return;
    }
    const updates: Record<string, unknown> = {};
    if (typeof req.body?.enabled === 'boolean') updates.enabled = req.body.enabled;
    if (typeof req.body?.yamlContent === 'string') {
      const sigma = parseSigmaYaml(req.body.yamlContent);
      if (!sigma.ok) {
        res.status(400).json({ error: sigma.error });
        return;
      }
      updates.yamlContent = req.body.yamlContent;
      updates.title = sigma.meta.title;
      updates.description = sigma.meta.description;
      updates.level = sigma.meta.level;
      updates.status = sigma.meta.status;
      updates.logsourceProduct = sigma.meta.logsourceProduct;
      updates.logsourceCategory = sigma.meta.logsourceCategory;
      updates.mitreTactic = sigma.meta.mitreTactic;
      updates.mitreTechnique = sigma.meta.mitreTechnique;
      updates.matchKeywords = sigma.meta.matchKeywords;
    }

    const updated = await updateSigmaRuleRecord(id, updates);
    if (!updated) {
      res.status(404).json({ error: 'Sigma rule not found.' });
      return;
    }

    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'UPDATE_SIGMA_RULE',
      resource: updated.ruleUid,
      details: `Updated rule "${updated.title}" (enabled=${updated.enabled}).`,
    });

    broadcastSiemEvent({
      type: 'rule:updated',
      rule: updated as unknown as Parameters<typeof broadcastSiemEvent>[0] extends { rule: infer R } ? R : never,
    });

    res.json({ rule: updated });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to update Sigma rule.',
    });
  }
});

app.delete('/api/rules/:id', requireAuth, requireRole(['admin']), async (req: AuthRequest, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid rule ID.' });
      return;
    }
    const deleted = await deleteSigmaRuleRecord(id);
    if (!deleted) {
      res.status(404).json({ error: 'Sigma rule not found.' });
      return;
    }

    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'DELETE_SIGMA_RULE',
      resource: deleted.ruleUid,
      details: `Deleted rule "${deleted.title}".`,
    });

    broadcastSiemEvent({ type: 'rule:deleted', ruleId: id });
    res.json({ deleted: true, id });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to delete Sigma rule.',
    });
  }
});

app.post('/api/rules/test', requireAuth, async (req: AuthRequest, res) => {
  try {
    const yamlContent = typeof req.body?.yamlContent === 'string' ? req.body.yamlContent : '';
    const parsed = parseSigmaYaml(yamlContent);
    if (!parsed.ok) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    const logs = await queryLogs({ limit: 150 });
    const matches = logs.filter((l) =>
      matchLogAgainstRule(
        {
          source: l.source,
          message: l.message,
          commandLine: l.commandLine,
          processName: l.processName,
          action: l.action,
          eventType: l.eventType,
          rawJson: l.rawJson,
        },
        {
          enabled: true,
          matchKeywords: parsed.meta.matchKeywords,
          matchField: 'any',
        },
      ),
    );
    res.json({
      parsed: parsed.meta,
      matchedCount: matches.length,
      sampleMatches: matches.slice(0, 10),
    });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to test Sigma rule.',
    });
  }
});

// Threat Intelligence (MISP + AbuseIPDB + PostgreSQL cache)
app.get('/api/threat-intel', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const iocs = await listThreatIntelIocs();
    res.json({ iocs, status: getThreatIntelStatus() });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to load threat intelligence feed.',
    });
  }
});

app.post('/api/threat-intel/lookup', requireAuth, async (req: AuthRequest, res) => {
  try {
    const indicator = typeof req.body?.indicator === 'string' ? req.body.indicator.trim() : '';
    if (!indicator || indicator.length > 256) {
      res.status(400).json({ error: 'Please provide a valid IP, domain, or hash indicator.' });
      return;
    }
    const result = await lookupIndicator(indicator);
    res.json({ result });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Threat intelligence lookup failed.',
    });
  }
});

const iocSchema = z.object({
  indicator: z.string().min(3).max(255),
  type: z.enum(['ip', 'domain', 'sha256', 'url']),
  source: z.enum(['misp', 'abuseipdb', 'internal']).default('misp'),
  confidence: z.number().int().min(0).max(100).default(80),
  category: z.string().min(2).max(120).default('Suspicious Activity'),
  country: z.string().min(2).max(4).default('XX'),
  tags: z.array(z.string()).max(10).default([]),
  description: z.string().max(1000).default(''),
});

app.post('/api/threat-intel', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthRequest, res) => {
  try {
    const parsed = iocSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid IOC payload.' });
      return;
    }
    const ioc = await upsertThreatIntelIoc(parsed.data);
    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'UPSERT_IOC',
      resource: ioc.indicator,
      details: `Added IOC (${ioc.source}, confidence ${ioc.confidence}%).`,
    });
    res.status(201).json({ ioc });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to save IOC.',
    });
  }
});

app.delete('/api/threat-intel/:id', requireAuth, requireRole(['admin']), async (req: AuthRequest, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid IOC ID.' });
      return;
    }
    const deleted = await deleteThreatIntelIoc(id);
    if (!deleted) {
      res.status(404).json({ error: 'IOC not found.' });
      return;
    }
    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'DELETE_IOC',
      resource: deleted.indicator,
      details: 'Removed indicator from threat intelligence cache.',
    });
    res.json({ deleted: true, id });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to delete IOC.',
    });
  }
});

// Collectors & hashed Ingest API Tokens
app.get('/api/collectors', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const [nodes, tokens] = await Promise.all([listCollectors(), listIngestTokens()]);
    res.json({ collectors: nodes, tokens, kafkaTopics: getKafkaTopicStats() });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to load collectors.',
    });
  }
});

app.post('/api/collectors/tokens', requireAuth, requireRole(['admin']), async (req: AuthRequest, res) => {
  try {
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const source = typeof req.body?.source === 'string' ? req.body.source.trim() : 'filebeat';
    if (!name || name.length > 80) {
      res.status(400).json({ error: 'Provide a descriptive token name (max 80 chars).' });
      return;
    }
    const { token, record } = await createIngestToken(name, source, req.appUser!.uid);
    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'CREATE_INGEST_TOKEN',
      resource: record.tokenPrefix,
      details: `Issued ingest token "${name}" for ${source}.`,
    });
    res.status(201).json({ token, record });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to create ingest token.',
    });
  }
});

app.delete('/api/collectors/tokens/:id', requireAuth, requireRole(['admin']), async (req: AuthRequest, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid token ID.' });
      return;
    }
    const revoked = await revokeIngestToken(id);
    if (!revoked) {
      res.status(404).json({ error: 'Ingest token not found.' });
      return;
    }
    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'REVOKE_INGEST_TOKEN',
      resource: revoked.tokenPrefix,
      details: `Revoked ingest token "${revoked.name}".`,
    });
    res.json({ revoked: true, id });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to revoke token.',
    });
  }
});

// Observability summary (Prometheus + Grafana + Kafka + OpenSearch)
app.get('/api/metrics/summary', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const tiStatus = getThreatIntelStatus();
    res.json({
      metrics: getMetricsSnapshot(),
      wsClients: getActiveWsCount(),
      kafkaTopics: getKafkaTopicStats(),
      integrations: {
        postgresql: { connected: true, label: 'Cloud SQL PostgreSQL active' },
        opensearch: getOpenSearchStatus(),
        kafka: getKafkaStatus(),
        abuseipdb: tiStatus.abuseipdb,
        misp: tiStatus.misp,
        prometheus: { endpoint: '/metrics', scrapes: getPrometheusScrapes() },
      },
    });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to load observability metrics.',
    });
  }
});

// RBAC Team, Access Requests & Audit Logs
app.get('/api/users', requireAuth, requireRole(['admin']), async (_req: AuthRequest, res) => {
  try {
    const [team, audits, requests] = await Promise.all([
      listUsers(),
      listAuditLogs(100),
      listAccessRequests(),
    ]);
    res.json({
      users: team,
      auditLogs: audits,
      accessRequests: requests,
      mailerStatus: getMailerStatus(),
    });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to load team accounts.',
    });
  }
});

app.get('/api/access-requests', requireAuth, requireRole(['admin']), async (_req: AuthRequest, res) => {
  try {
    const [requests, pendingCount] = await Promise.all([
      listAccessRequests(),
      countPendingAccessRequests(),
    ]);
    res.json({ accessRequests: requests, pendingCount, mailerStatus: getMailerStatus() });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to load access requests.',
    });
  }
});

const approveRequestSchema = z.object({
  role: z.enum(['admin', 'analyst', 'viewer']).optional(),
  reviewNote: z.string().trim().max(500).optional().default(''),
});

app.post('/api/access-requests/:id/approve', requireAuth, requireRole(['admin']), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid access request ID.' });
    return;
  }
  const parsed = approveRequestSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid approval payload.' });
    return;
  }
  try {
    const existing = await getAccessRequestById(id);
    if (!existing) {
      res.status(404).json({ error: 'Access request not found.' });
      return;
    }
    if (existing.status !== 'pending') {
      res.status(409).json({ error: `This request has already been ${existing.status}.` });
      return;
    }

    const assignedRole = parsed.data.role ?? (existing.requestedRole as 'analyst' | 'viewer');
    const loginId = generateLoginId();
    const tempPassword = generateTempPassword();
    const { hash, salt } = hashPassword(tempPassword);

    await createOrUpdateApprovedCredentialUser({
      email: existing.email,
      displayName: existing.fullName,
      role: assignedRole,
      loginId,
      passwordHash: hash,
      passwordSalt: salt,
    });

    const appUrl =
      process.env['APP_URL']?.trim() || `${req.protocol}://${req.get('host') ?? 'localhost:3000'}`;

    const mailResult = await sendApprovalCredentialsEmail({
      to: existing.email,
      fullName: existing.fullName,
      loginId,
      tempPassword,
      role: assignedRole,
      appUrl,
      reviewNote: parsed.data.reviewNote,
    });

    const updated = await updateAccessRequestDecision(id, {
      status: 'approved',
      approvedRole: assignedRole,
      issuedLoginId: loginId,
      emailDeliveryStatus: mailResult.status,
      reviewedByEmail: req.appUser!.email,
      reviewNote: parsed.data.reviewNote,
    });

    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'APPROVE_ACCESS_REQUEST',
      resource: `${existing.email} (${loginId})`,
      details: `Approved as ${assignedRole}. Email delivery: ${mailResult.status}.`,
    });

    if (updated) {
      broadcastSiemEvent({
        type: 'access_request:updated',
        request: {
          ...updated,
          requestedRole: updated.requestedRole as 'analyst' | 'viewer',
          status: updated.status as 'pending' | 'approved' | 'rejected',
          approvedRole: updated.approvedRole as 'admin' | 'analyst' | 'viewer' | null,
          emailDeliveryStatus: updated.emailDeliveryStatus as 'pending' | 'sent' | 'manual_required' | 'failed',
          reviewedAt: updated.reviewedAt ? updated.reviewedAt.toISOString() : null,
          createdAt: updated.createdAt.toISOString(),
        },
      });
    }

    res.json({
      request: updated,
      issuedCredentials: {
        email: existing.email,
        fullName: existing.fullName,
        role: assignedRole,
        loginId,
        tempPassword,
        signInUrl: appUrl,
      },
      emailDelivery: mailResult,
    });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to approve access request.',
    });
  }
});

app.post('/api/access-requests/:id/reject', requireAuth, requireRole(['admin']), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid access request ID.' });
    return;
  }
  const reviewNote = typeof req.body?.reviewNote === 'string' ? req.body.reviewNote.trim().slice(0, 500) : '';
  try {
    const existing = await getAccessRequestById(id);
    if (!existing) {
      res.status(404).json({ error: 'Access request not found.' });
      return;
    }
    if (existing.status !== 'pending') {
      res.status(409).json({ error: `This request has already been ${existing.status}.` });
      return;
    }
    const mailResult = await sendRejectionEmail({
      to: existing.email,
      fullName: existing.fullName,
      reviewNote,
    });
    const updated = await updateAccessRequestDecision(id, {
      status: 'rejected',
      approvedRole: null,
      issuedLoginId: null,
      emailDeliveryStatus: mailResult.status,
      reviewedByEmail: req.appUser!.email,
      reviewNote,
    });
    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'REJECT_ACCESS_REQUEST',
      resource: existing.email,
      details: `Rejected access request. ${reviewNote}`,
    });

    if (updated) {
      broadcastSiemEvent({
        type: 'access_request:updated',
        request: {
          ...updated,
          requestedRole: updated.requestedRole as 'analyst' | 'viewer',
          status: updated.status as 'pending' | 'approved' | 'rejected',
          approvedRole: updated.approvedRole as 'admin' | 'analyst' | 'viewer' | null,
          emailDeliveryStatus: updated.emailDeliveryStatus as 'pending' | 'sent' | 'manual_required' | 'failed',
          reviewedAt: updated.reviewedAt ? updated.reviewedAt.toISOString() : null,
          createdAt: updated.createdAt.toISOString(),
        },
      });
    }

    res.json({ request: updated, emailDelivery: mailResult });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to reject access request.',
    });
  }
});

app.patch('/api/users/:uid/role', requireAuth, requireRole(['admin']), async (req: AuthRequest, res) => {
  try {
    const targetUid = String(req.params.uid ?? '').trim();
    const role = String(req.body?.role ?? '') as 'admin' | 'analyst' | 'viewer';
    if (!targetUid || !['admin', 'analyst', 'viewer'].includes(role)) {
      res.status(400).json({ error: 'Valid user UID and role (admin, analyst, viewer) required.' });
      return;
    }
    const updated = await updateUserRole(targetUid, role);
    if (!updated) {
      res.status(404).json({ error: 'User account not found.' });
      return;
    }
    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'UPDATE_USER_ROLE',
      resource: updated.email,
      details: `Changed role to ${role}.`,
    });
    res.json({ user: updated });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to update user role.',
    });
  }
});

app.patch('/api/users/:uid/status', requireAuth, requireRole(['admin']), async (req: AuthRequest, res) => {
  try {
    const targetUid = String(req.params.uid ?? '').trim();
    const status = String(req.body?.accountStatus ?? '') as 'active' | 'disabled';
    if (!targetUid || !['active', 'disabled'].includes(status)) {
      res.status(400).json({ error: 'Valid user UID and accountStatus (active, disabled) required.' });
      return;
    }
    if (targetUid === req.appUser!.uid && status === 'disabled') {
      res.status(400).json({ error: 'You cannot disable your own account.' });
      return;
    }
    const updated = await updateUserAccountStatus(targetUid, status);
    if (!updated) {
      res.status(404).json({ error: 'User account not found.' });
      return;
    }
    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'UPDATE_USER_STATUS',
      resource: updated.email,
      details: `Set account status to ${status}.`,
    });
    res.json({ user: updated });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to update account status.',
    });
  }
});

app.post('/api/users/:uid/reset-password', requireAuth, requireRole(['admin']), async (req: AuthRequest, res) => {
  try {
    const targetUid = String(req.params.uid ?? '').trim();
    const target = await getUserByUid(targetUid);
    if (!target) {
      res.status(404).json({ error: 'User account not found.' });
      return;
    }
    const loginId = target.loginId || generateLoginId();
    const tempPassword = generateTempPassword();
    const { hash, salt } = hashPassword(tempPassword);
    await createOrUpdateApprovedCredentialUser({
      email: target.email,
      displayName: target.displayName,
      role: (target.role as 'admin' | 'analyst' | 'viewer') || 'analyst',
      loginId,
      passwordHash: hash,
      passwordSalt: salt,
    });

    const appUrl =
      process.env['APP_URL']?.trim() || `${req.protocol}://${req.get('host') ?? 'localhost:3000'}`;
    const mailResult = await sendApprovalCredentialsEmail({
      to: target.email,
      fullName: target.displayName,
      loginId,
      tempPassword,
      role: target.role,
      appUrl,
      reviewNote: 'Password reset issued by administrator.',
    });

    await insertAuditLog({
      actorUid: req.appUser!.uid,
      actorEmail: req.appUser!.email,
      actorRole: req.appUser!.role,
      action: 'RESET_USER_PASSWORD',
      resource: `${target.email} (${loginId})`,
      details: `Issued new temporary password. Email delivery: ${mailResult.status}.`,
    });

    res.json({
      issuedCredentials: {
        email: target.email,
        fullName: target.displayName,
        role: target.role,
        loginId,
        tempPassword,
        signInUrl: appUrl,
      },
      emailDelivery: mailResult,
    });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to reset password.',
    });
  }
});

async function startServer() {
  const server = http.createServer(app);
  attachWebSocketServer(server);

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`spytech94 SIEM server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start spytech94 SIEM server:', err);
  process.exit(1);
});
