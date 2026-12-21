import 'dotenv/config';
import express from 'express';
import http from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import { z } from 'zod';
import {
  createIngestToken,
  createSigmaRuleRecord,
  deleteSigmaRuleRecord,
  deleteThreatIntelIoc,
  getDashboardSummaryData,
  insertAuditLog,
  listAuditLogs,
  listCollectors,
  listIngestTokens,
  listSigmaRules,
  listThreatIntelIocs,
  listUsers,
  queryAlerts,
  queryLogs,
  revokeIngestToken,
  updateAlertRecord,
  updateSigmaRuleRecord,
  updateUserRole,
  upsertThreatIntelIoc,
  verifyIngestToken,
} from './src/db/repository.ts';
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

// RBAC Team & Audit Logs
app.get('/api/users', requireAuth, requireRole(['admin']), async (_req: AuthRequest, res) => {
  try {
    const [team, audits] = await Promise.all([listUsers(), listAuditLogs(100)]);
    res.json({ users: team, auditLogs: audits });
  } catch (error) {
    res.status(500).json({
      error: error instanceof Error ? error.message : 'Unable to load team accounts.',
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
