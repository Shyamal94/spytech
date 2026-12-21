import { and, count, desc, eq, ilike, or, sql } from 'drizzle-orm';
import crypto from 'crypto';
import { db } from './index.ts';
import {
  accessRequests,
  alerts,
  auditLogs,
  collectors,
  ingestTokens,
  securityLogs,
  sigmaRules,
  threatIntelIocs,
  users,
} from './schema.ts';
import {
  INITIAL_COLLECTORS,
  INITIAL_SAMPLE_LOGS,
  INITIAL_SIGMA_RULES,
  INITIAL_THREAT_IOCS,
} from './seedData.ts';

export type AppRole = 'admin' | 'analyst' | 'viewer';

const OWNER_ADMIN_EMAIL = 'shyamalsadhu877@gmail.com';
let seedPromise: Promise<void> | null = null;
let hasSeeded = false;

function wrapDbError(context: string, error: unknown): Error {
  console.error(`Database ${context} failed:`, error);
  return new Error(`Database operation failed while ${context}.`, { cause: error });
}

export async function ensureSeedData(): Promise<void> {
  if (hasSeeded) return;
  if (seedPromise) return seedPromise;

  seedPromise = (async () => {
    try {
      const [{ value: ruleCount }] = await db.select({ value: count() }).from(sigmaRules);
      if (Number(ruleCount) === 0) {
        for (const rule of INITIAL_SIGMA_RULES) {
          await db.insert(sigmaRules).values(rule).onConflictDoNothing({ target: sigmaRules.ruleUid });
        }
      }

      const [{ value: iocCount }] = await db.select({ value: count() }).from(threatIntelIocs);
      if (Number(iocCount) === 0) {
        for (const ioc of INITIAL_THREAT_IOCS) {
          await db
            .insert(threatIntelIocs)
            .values(ioc)
            .onConflictDoNothing({ target: threatIntelIocs.indicator });
        }
      }

      const [{ value: collectorCount }] = await db.select({ value: count() }).from(collectors);
      if (Number(collectorCount) === 0) {
        for (const col of INITIAL_COLLECTORS) {
          await db.insert(collectors).values(col).onConflictDoNothing({ target: collectors.name });
        }
      }

      const [{ value: logCount }] = await db.select({ value: count() }).from(securityLogs);
      if (Number(logCount) === 0) {
        const allRules = await db.select().from(sigmaRules);
        const allIocs = await db.select().from(threatIntelIocs);

        for (const sample of INITIAL_SAMPLE_LOGS) {
          const ts = new Date(Date.now() - sample.minutesAgo * 60_000);
          const [insertedLog] = await db
            .insert(securityLogs)
            .values({
              eventId: sample.eventId,
              timestamp: ts,
              source: sample.source,
              host: sample.host,
              sourceIp: sample.sourceIp,
              destIp: sample.destIp,
              destPort: sample.destPort,
              protocol: sample.protocol,
              eventType: sample.eventType,
              action: sample.action,
              username: sample.username,
              processName: sample.processName,
              commandLine: sample.commandLine,
              severity: sample.severity,
              message: sample.message,
              rawJson: sample.rawJson,
              indexedIn: sample.indexedIn,
            })
            .onConflictDoNothing({ target: securityLogs.eventId })
            .returning();

          if (!insertedLog) continue;

          // Update collector event counter
          await db
            .update(collectors)
            .set({
              eventsIngested: sql`${collectors.eventsIngested} + 1`,
              lastHeartbeatAt: ts,
            })
            .where(eq(collectors.type, sample.source));

          // Match Sigma rules for realistic initial alerts
          const haystack = [
            sample.message,
            sample.commandLine ?? '',
            sample.processName ?? '',
            sample.action ?? '',
          ]
            .join(' ')
            .toLowerCase();

          for (const rule of allRules) {
            if (!rule.enabled) continue;
            const matched = rule.matchKeywords.some((kw) => haystack.includes(kw.toLowerCase()));
            if (!matched) continue;

            const matchingIoc = allIocs.find(
              (ioc) => ioc.indicator === sample.sourceIp || ioc.indicator === sample.destIp,
            );

            await db
              .insert(alerts)
              .values({
                alertUid: `alt-${sample.eventId}-${rule.ruleUid}`,
                ruleId: rule.id,
                logId: insertedLog.id,
                title: rule.title,
                description: `${rule.description} Triggered on ${sample.host} (${sample.sourceIp} -> ${sample.destIp}).`,
                severity: rule.level,
                status: sample.minutesAgo < 25 ? 'open' : 'investigating',
                source: sample.source,
                sourceIp: sample.sourceIp,
                destIp: sample.destIp,
                host: sample.host,
                mitreTactic: rule.mitreTactic,
                mitreTechnique: rule.mitreTechnique,
                threatScore: matchingIoc ? matchingIoc.confidence : rule.level === 'critical' ? 82 : 64,
                notes: matchingIoc
                  ? `Matched threat intelligence indicator ${matchingIoc.indicator} (${matchingIoc.source.toUpperCase()}).`
                  : '',
                createdAt: ts,
                updatedAt: ts,
              })
              .onConflictDoNothing({ target: alerts.alertUid });

            await db
              .update(sigmaRules)
              .set({ hitCount: sql`${sigmaRules.hitCount} + 1` })
              .where(eq(sigmaRules.id, rule.id));
          }
        }
      }

      hasSeeded = true;
    } catch (error) {
      console.error('Seed initialization warning:', error);
      seedPromise = null;
    }
  })();

  return seedPromise;
}

export async function getOrCreateUser(uid: string, email: string, displayName: string) {
  try {
    const normalizedEmail = email.trim().toLowerCase();
    const existing = await db.select().from(users).where(eq(users.uid, uid)).limit(1);

    if (existing.length > 0) {
      const shouldPromoteOwner = normalizedEmail === OWNER_ADMIN_EMAIL && existing[0].role !== 'admin';
      const [updated] = await db
        .update(users)
        .set({
          email: email || existing[0].email,
          displayName: displayName || existing[0].displayName,
          role: shouldPromoteOwner ? 'admin' : existing[0].role,
          lastSeenAt: new Date(),
        })
        .where(eq(users.uid, uid))
        .returning();
      return updated;
    }

    const [{ value: userCount }] = await db.select({ value: count() }).from(users);
    const initialRole: AppRole =
      normalizedEmail === OWNER_ADMIN_EMAIL || Number(userCount) === 0 ? 'admin' : 'analyst';

    const [created] = await db
      .insert(users)
      .values({
        uid,
        email,
        displayName: displayName || 'Analyst',
        role: initialRole,
        lastSeenAt: new Date(),
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: { email, displayName: displayName || 'Analyst', lastSeenAt: new Date() },
      })
      .returning();

    return created;
  } catch (error) {
    throw wrapDbError('syncing user profile', error);
  }
}

const safeUserColumns = {
  id: users.id,
  uid: users.uid,
  email: users.email,
  displayName: users.displayName,
  role: users.role,
  loginId: users.loginId,
  mustChangePassword: users.mustChangePassword,
  accountStatus: users.accountStatus,
  lastSeenAt: users.lastSeenAt,
  createdAt: users.createdAt,
};

export async function getUserByUid(uid: string) {
  try {
    const rows = await db
      .select(safeUserColumns)
      .from(users)
      .where(eq(users.uid, uid))
      .limit(1);
    return rows[0] ?? null;
  } catch (error) {
    throw wrapDbError('loading user account', error);
  }
}

export async function getUserForCredentialLogin(loginIdOrEmail: string) {
  try {
    const normalized = loginIdOrEmail.trim();
    const rows = await db
      .select()
      .from(users)
      .where(
        or(
          sql`lower(${users.loginId}) = lower(${normalized})`,
          sql`lower(${users.email}) = lower(${normalized})`,
        ),
      )
      .limit(1);
    return rows[0] ?? null;
  } catch (error) {
    throw wrapDbError('verifying login credentials', error);
  }
}

export async function touchUserLastSeen(uid: string) {
  try {
    await db.update(users).set({ lastSeenAt: new Date() }).where(eq(users.uid, uid));
  } catch (error) {
    console.error('Failed to update lastSeenAt:', error);
  }
}

export async function createOrUpdateApprovedCredentialUser(input: {
  email: string;
  displayName: string;
  role: AppRole;
  loginId: string;
  passwordHash: string;
  passwordSalt: string;
}) {
  try {
    const normalizedEmail = input.email.trim().toLowerCase();
    const existing = await db
      .select()
      .from(users)
      .where(sql`lower(${users.email}) = ${normalizedEmail}`)
      .limit(1);

    if (existing.length > 0) {
      const [updated] = await db
        .update(users)
        .set({
          displayName: input.displayName || existing[0].displayName,
          role: existing[0].role === 'admin' ? 'admin' : input.role,
          loginId: input.loginId,
          passwordHash: input.passwordHash,
          passwordSalt: input.passwordSalt,
          mustChangePassword: true,
          accountStatus: 'active',
        })
        .where(eq(users.id, existing[0].id))
        .returning(safeUserColumns);
      return updated;
    }

    const uid = `sp94-user-${crypto.randomUUID()}`;
    const [created] = await db
      .insert(users)
      .values({
        uid,
        email: normalizedEmail,
        displayName: input.displayName,
        role: input.role,
        loginId: input.loginId,
        passwordHash: input.passwordHash,
        passwordSalt: input.passwordSalt,
        mustChangePassword: true,
        accountStatus: 'active',
      })
      .returning(safeUserColumns);
    return created;
  } catch (error) {
    throw wrapDbError('provisioning approved user account', error);
  }
}

export async function updateUserPassword(
  uid: string,
  passwordHash: string,
  passwordSalt: string,
  mustChangePassword: boolean,
) {
  try {
    const [updated] = await db
      .update(users)
      .set({ passwordHash, passwordSalt, mustChangePassword })
      .where(eq(users.uid, uid))
      .returning(safeUserColumns);
    return updated ?? null;
  } catch (error) {
    throw wrapDbError('updating user password', error);
  }
}

export async function listUsers() {
  try {
    return await db.select(safeUserColumns).from(users).orderBy(desc(users.createdAt));
  } catch (error) {
    throw wrapDbError('listing users', error);
  }
}

export async function updateUserRole(targetUid: string, role: AppRole) {
  try {
    const [updated] = await db
      .update(users)
      .set({ role })
      .where(eq(users.uid, targetUid))
      .returning(safeUserColumns);
    return updated ?? null;
  } catch (error) {
    throw wrapDbError('updating user role', error);
  }
}

export async function updateUserAccountStatus(targetUid: string, accountStatus: 'active' | 'disabled') {
  try {
    const [updated] = await db
      .update(users)
      .set({ accountStatus })
      .where(eq(users.uid, targetUid))
      .returning(safeUserColumns);
    return updated ?? null;
  } catch (error) {
    throw wrapDbError('updating account status', error);
  }
}

export async function createAccessRequest(input: {
  requestUid: string;
  fullName: string;
  email: string;
  organization: string;
  requestedRole: 'analyst' | 'viewer';
  reason: string;
}) {
  try {
    const normalizedEmail = input.email.trim().toLowerCase();
    const pendingExisting = await db
      .select()
      .from(accessRequests)
      .where(
        and(
          sql`lower(${accessRequests.email}) = ${normalizedEmail}`,
          eq(accessRequests.status, 'pending'),
        ),
      )
      .limit(1);
    if (pendingExisting.length > 0) {
      return { duplicate: true as const, request: pendingExisting[0] };
    }

    const [created] = await db
      .insert(accessRequests)
      .values({
        requestUid: input.requestUid,
        fullName: input.fullName.trim(),
        email: normalizedEmail,
        organization: input.organization.trim(),
        requestedRole: input.requestedRole,
        reason: input.reason.trim(),
        status: 'pending',
        emailDeliveryStatus: 'pending',
      })
      .returning();
    return { duplicate: false as const, request: created };
  } catch (error) {
    throw wrapDbError('creating access request', error);
  }
}

export async function listAccessRequests() {
  try {
    return await db.select().from(accessRequests).orderBy(desc(accessRequests.createdAt));
  } catch (error) {
    throw wrapDbError('listing access requests', error);
  }
}

export async function getAccessRequestById(id: number) {
  try {
    const rows = await db
      .select()
      .from(accessRequests)
      .where(eq(accessRequests.id, id))
      .limit(1);
    return rows[0] ?? null;
  } catch (error) {
    throw wrapDbError('loading access request', error);
  }
}

export async function updateAccessRequestDecision(
  id: number,
  updates: {
    status: 'approved' | 'rejected';
    approvedRole?: AppRole | null;
    issuedLoginId?: string | null;
    emailDeliveryStatus: 'sent' | 'manual_required' | 'failed';
    reviewedByEmail: string;
    reviewNote: string;
  },
) {
  try {
    const [updated] = await db
      .update(accessRequests)
      .set({
        status: updates.status,
        approvedRole: updates.approvedRole ?? null,
        issuedLoginId: updates.issuedLoginId ?? null,
        emailDeliveryStatus: updates.emailDeliveryStatus,
        reviewedByEmail: updates.reviewedByEmail,
        reviewNote: updates.reviewNote,
        reviewedAt: new Date(),
      })
      .where(eq(accessRequests.id, id))
      .returning();
    return updated ?? null;
  } catch (error) {
    throw wrapDbError('updating access request decision', error);
  }
}

export async function countPendingAccessRequests(): Promise<number> {
  try {
    const [{ value }] = await db
      .select({ value: count() })
      .from(accessRequests)
      .where(eq(accessRequests.status, 'pending'));
    return Number(value ?? 0);
  } catch {
    return 0;
  }
}

export async function insertAuditLog(entry: {
  actorUid: string;
  actorEmail: string;
  actorRole: string;
  action: string;
  resource: string;
  details?: string;
}) {
  try {
    await db.insert(auditLogs).values({
      actorUid: entry.actorUid,
      actorEmail: entry.actorEmail,
      actorRole: entry.actorRole,
      action: entry.action,
      resource: entry.resource,
      details: entry.details ?? '',
    });
  } catch (error) {
    console.error('Audit log write failed:', error);
  }
}

export async function listAuditLogs(limit = 100) {
  try {
    return await db.select().from(auditLogs).orderBy(desc(auditLogs.createdAt)).limit(limit);
  } catch (error) {
    throw wrapDbError('listing audit logs', error);
  }
}

export async function queryLogs(params: {
  search?: string;
  source?: string;
  severity?: string;
  limit?: number;
}) {
  try {
    await ensureSeedData();
    const conditions = [];
    if (params.source && params.source !== 'all') {
      conditions.push(eq(securityLogs.source, params.source));
    }
    if (params.severity && params.severity !== 'all') {
      conditions.push(eq(securityLogs.severity, params.severity));
    }
    if (params.search && params.search.trim()) {
      const pattern = `%${params.search.trim()}%`;
      conditions.push(
        or(
          ilike(securityLogs.message, pattern),
          ilike(securityLogs.host, pattern),
          ilike(securityLogs.sourceIp, pattern),
          ilike(securityLogs.destIp, pattern),
          ilike(securityLogs.eventType, pattern),
          ilike(securityLogs.processName, pattern),
          ilike(securityLogs.username, pattern),
        ),
      );
    }

    const lim = Math.min(Math.max(params.limit ?? 100, 1), 300);
    return await db
      .select()
      .from(securityLogs)
      .where(conditions.length ? and(...conditions) : undefined)
      .orderBy(desc(securityLogs.timestamp))
      .limit(lim);
  } catch (error) {
    throw wrapDbError('querying security logs', error);
  }
}

export async function insertSecurityLog(payload: {
  eventId: string;
  timestamp?: Date;
  source: string;
  host: string;
  sourceIp: string;
  destIp: string;
  destPort?: number | null;
  protocol?: string | null;
  eventType: string;
  action?: string | null;
  username?: string | null;
  processName?: string | null;
  commandLine?: string | null;
  severity: string;
  message: string;
  rawJson: Record<string, unknown>;
  indexedIn: string;
}) {
  try {
    const [row] = await db
      .insert(securityLogs)
      .values({
        eventId: payload.eventId,
        timestamp: payload.timestamp ?? new Date(),
        source: payload.source,
        host: payload.host,
        sourceIp: payload.sourceIp,
        destIp: payload.destIp,
        destPort: payload.destPort ?? null,
        protocol: payload.protocol ?? 'TCP',
        eventType: payload.eventType,
        action: payload.action ?? 'observed',
        username: payload.username ?? null,
        processName: payload.processName ?? null,
        commandLine: payload.commandLine ?? null,
        severity: payload.severity,
        message: payload.message,
        rawJson: payload.rawJson,
        indexedIn: payload.indexedIn,
      })
      .onConflictDoNothing({ target: securityLogs.eventId })
      .returning();

    if (row) {
      await db
        .update(collectors)
        .set({
          eventsIngested: sql`${collectors.eventsIngested} + 1`,
          lastHeartbeatAt: new Date(),
          status: 'active',
        })
        .where(eq(collectors.type, payload.source));
    }

    return row ?? null;
  } catch (error) {
    throw wrapDbError('inserting security log', error);
  }
}

export async function queryAlerts(params: {
  status?: string;
  severity?: string;
  search?: string;
  limit?: number;
}) {
  try {
    await ensureSeedData();
    const conditions = [];
    if (params.status && params.status !== 'all') {
      conditions.push(eq(alerts.status, params.status));
    }
    if (params.severity && params.severity !== 'all') {
      conditions.push(eq(alerts.severity, params.severity));
    }
    if (params.search && params.search.trim()) {
      const pattern = `%${params.search.trim()}%`;
      conditions.push(
        or(
          ilike(alerts.title, pattern),
          ilike(alerts.description, pattern),
          ilike(alerts.host, pattern),
          ilike(alerts.sourceIp, pattern),
          ilike(alerts.mitreTechnique, pattern),
        ),
      );
    }
    const lim = Math.min(Math.max(params.limit ?? 100, 1), 300);
    return await db
      .select()
      .from(alerts)
      .where(conditions.length ? and(...conditions) : undefined)
      .orderBy(desc(alerts.createdAt))
      .limit(lim);
  } catch (error) {
    throw wrapDbError('querying alerts', error);
  }
}

export async function createAlertRecord(payload: {
  alertUid: string;
  ruleId?: number | null;
  logId?: number | null;
  title: string;
  description: string;
  severity: string;
  source: string;
  sourceIp: string;
  destIp: string;
  host: string;
  mitreTactic: string;
  mitreTechnique: string;
  threatScore: number;
  notes?: string;
}) {
  try {
    const [row] = await db
      .insert(alerts)
      .values({
        alertUid: payload.alertUid,
        ruleId: payload.ruleId ?? null,
        logId: payload.logId ?? null,
        title: payload.title,
        description: payload.description,
        severity: payload.severity,
        status: 'open',
        source: payload.source,
        sourceIp: payload.sourceIp,
        destIp: payload.destIp,
        host: payload.host,
        mitreTactic: payload.mitreTactic,
        mitreTechnique: payload.mitreTechnique,
        threatScore: Math.max(0, Math.min(100, Math.round(payload.threatScore))),
        notes: payload.notes ?? '',
      })
      .onConflictDoNothing({ target: alerts.alertUid })
      .returning();
    return row ?? null;
  } catch (error) {
    throw wrapDbError('creating alert', error);
  }
}

export async function updateAlertRecord(
  id: number,
  updates: { status?: string; notes?: string; assignedToUid?: string | null },
) {
  try {
    const [row] = await db
      .update(alerts)
      .set({
        ...(updates.status !== undefined ? { status: updates.status } : {}),
        ...(updates.notes !== undefined ? { notes: updates.notes } : {}),
        ...(updates.assignedToUid !== undefined ? { assignedToUid: updates.assignedToUid } : {}),
        updatedAt: new Date(),
      })
      .where(eq(alerts.id, id))
      .returning();
    return row ?? null;
  } catch (error) {
    throw wrapDbError('updating alert', error);
  }
}

export async function listSigmaRules() {
  try {
    await ensureSeedData();
    return await db.select().from(sigmaRules).orderBy(desc(sigmaRules.hitCount), desc(sigmaRules.updatedAt));
  } catch (error) {
    throw wrapDbError('listing Sigma rules', error);
  }
}

export async function createSigmaRuleRecord(data: {
  ruleUid: string;
  title: string;
  description: string;
  status: string;
  level: string;
  logsourceProduct: string;
  logsourceCategory: string;
  yamlContent: string;
  mitreTactic: string;
  mitreTechnique: string;
  matchField: string;
  matchKeywords: string[];
  enabled: boolean;
  authorUid: string;
}) {
  try {
    const [row] = await db.insert(sigmaRules).values(data).returning();
    return row;
  } catch (error) {
    throw wrapDbError('creating Sigma rule', error);
  }
}

export async function updateSigmaRuleRecord(
  id: number,
  data: Partial<{
    title: string;
    description: string;
    status: string;
    level: string;
    logsourceProduct: string;
    logsourceCategory: string;
    yamlContent: string;
    mitreTactic: string;
    mitreTechnique: string;
    matchField: string;
    matchKeywords: string[];
    enabled: boolean;
  }>,
) {
  try {
    const [row] = await db
      .update(sigmaRules)
      .set({ ...data, updatedAt: new Date() })
      .where(eq(sigmaRules.id, id))
      .returning();
    return row ?? null;
  } catch (error) {
    throw wrapDbError('updating Sigma rule', error);
  }
}

export async function incrementRuleHit(id: number) {
  try {
    await db
      .update(sigmaRules)
      .set({ hitCount: sql`${sigmaRules.hitCount} + 1`, updatedAt: new Date() })
      .where(eq(sigmaRules.id, id));
  } catch (error) {
    console.error('Failed to increment rule hit count:', error);
  }
}

export async function deleteSigmaRuleRecord(id: number) {
  try {
    const [row] = await db.delete(sigmaRules).where(eq(sigmaRules.id, id)).returning();
    return row ?? null;
  } catch (error) {
    throw wrapDbError('deleting Sigma rule', error);
  }
}

export async function listThreatIntelIocs() {
  try {
    await ensureSeedData();
    return await db.select().from(threatIntelIocs).orderBy(desc(threatIntelIocs.lastCheckedAt));
  } catch (error) {
    throw wrapDbError('listing threat intelligence IOCs', error);
  }
}

export async function upsertThreatIntelIoc(data: {
  indicator: string;
  type: string;
  source: string;
  confidence: number;
  category: string;
  country: string;
  tags: string[];
  description: string;
}) {
  try {
    const [row] = await db
      .insert(threatIntelIocs)
      .values({ ...data, lastCheckedAt: new Date() })
      .onConflictDoUpdate({
        target: threatIntelIocs.indicator,
        set: {
          confidence: data.confidence,
          category: data.category,
          country: data.country,
          source: data.source,
          tags: data.tags,
          description: data.description,
          lastCheckedAt: new Date(),
        },
      })
      .returning();
    return row;
  } catch (error) {
    throw wrapDbError('saving threat intelligence IOC', error);
  }
}

export async function deleteThreatIntelIoc(id: number) {
  try {
    const [row] = await db.delete(threatIntelIocs).where(eq(threatIntelIocs.id, id)).returning();
    return row ?? null;
  } catch (error) {
    throw wrapDbError('deleting threat intelligence IOC', error);
  }
}

export async function listCollectors() {
  try {
    await ensureSeedData();
    return await db.select().from(collectors).orderBy(collectors.name);
  } catch (error) {
    throw wrapDbError('listing collectors', error);
  }
}

export async function createIngestToken(name: string, source: string, createdByUid: string) {
  try {
    const rawToken = `sp94_${crypto.randomBytes(24).toString('base64url')}`;
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const tokenPrefix = rawToken.slice(0, 12);
    const [row] = await db
      .insert(ingestTokens)
      .values({ name, tokenHash, tokenPrefix, source, createdByUid, active: true })
      .returning({
        id: ingestTokens.id,
        name: ingestTokens.name,
        tokenPrefix: ingestTokens.tokenPrefix,
        source: ingestTokens.source,
        createdByUid: ingestTokens.createdByUid,
        lastUsedAt: ingestTokens.lastUsedAt,
        active: ingestTokens.active,
        createdAt: ingestTokens.createdAt,
      });
    return { token: rawToken, record: row };
  } catch (error) {
    throw wrapDbError('creating ingest token', error);
  }
}

export async function listIngestTokens() {
  try {
    return await db
      .select({
        id: ingestTokens.id,
        name: ingestTokens.name,
        tokenPrefix: ingestTokens.tokenPrefix,
        source: ingestTokens.source,
        createdByUid: ingestTokens.createdByUid,
        lastUsedAt: ingestTokens.lastUsedAt,
        active: ingestTokens.active,
        createdAt: ingestTokens.createdAt,
      })
      .from(ingestTokens)
      .orderBy(desc(ingestTokens.createdAt));
  } catch (error) {
    throw wrapDbError('listing ingest tokens', error);
  }
}

export async function revokeIngestToken(id: number) {
  try {
    const [row] = await db
      .update(ingestTokens)
      .set({ active: false })
      .where(eq(ingestTokens.id, id))
      .returning();
    return row ?? null;
  } catch (error) {
    throw wrapDbError('revoking ingest token', error);
  }
}

export async function verifyIngestToken(rawToken: string): Promise<boolean> {
  try {
    const tokenHash = crypto.createHash('sha256').update(rawToken.trim()).digest('hex');
    const rows = await db
      .select({ id: ingestTokens.id })
      .from(ingestTokens)
      .where(and(eq(ingestTokens.tokenHash, tokenHash), eq(ingestTokens.active, true)))
      .limit(1);
    if (rows.length === 0) return false;
    await db
      .update(ingestTokens)
      .set({ lastUsedAt: new Date() })
      .where(eq(ingestTokens.id, rows[0].id));
    return true;
  } catch (error) {
    console.error('Ingest token verification failed:', error);
    return false;
  }
}

export async function getDashboardSummaryData() {
  try {
    await ensureSeedData();
    const [allLogs, allAlerts, allRules, allIocs, allCollectors] = await Promise.all([
      db.select().from(securityLogs).orderBy(desc(securityLogs.timestamp)).limit(250),
      db.select().from(alerts).orderBy(desc(alerts.createdAt)).limit(250),
      db.select().from(sigmaRules),
      db.select().from(threatIntelIocs),
      db.select().from(collectors),
    ]);

    const severityMap = new Map<string, number>([
      ['critical', 0],
      ['high', 0],
      ['medium', 0],
      ['low', 0],
    ]);
    for (const a of allAlerts) {
      severityMap.set(a.severity, (severityMap.get(a.severity) ?? 0) + 1);
    }

    const sourceMap = new Map<string, number>();
    for (const l of allLogs) {
      sourceMap.set(l.source, (sourceMap.get(l.source) ?? 0) + 1);
    }

    // Group events into 8 rolling 15-minute buckets for real timeline charting
    const now = Date.now();
    const buckets: Array<{ bucket: string; start: number; end: number; logs: number; alerts: number; critical: number }> = [];
    for (let i = 7; i >= 0; i--) {
      const start = now - (i + 1) * 15 * 60_000;
      const end = now - i * 15 * 60_000;
      const d = new Date(end);
      const label = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
      buckets.push({ bucket: label, start, end, logs: 0, alerts: 0, critical: 0 });
    }
    for (const l of allLogs) {
      const t = new Date(l.timestamp).getTime();
      const b = buckets.find((x) => t >= x.start && t <= x.end);
      if (b) b.logs += 1;
    }
    for (const a of allAlerts) {
      const t = new Date(a.createdAt).getTime();
      const b = buckets.find((x) => t >= x.start && t <= x.end);
      if (b) {
        b.alerts += 1;
        if (a.severity === 'critical') b.critical += 1;
      }
    }

    const ipMap = new Map<string, { ip: string; count: number; maxSeverity: string }>();
    const sevRank: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };
    for (const l of allLogs) {
      if (!l.sourceIp || l.sourceIp === '0.0.0.0') continue;
      const cur = ipMap.get(l.sourceIp);
      if (!cur) {
        ipMap.set(l.sourceIp, { ip: l.sourceIp, count: 1, maxSeverity: l.severity });
      } else {
        cur.count += 1;
        if ((sevRank[l.severity] ?? 0) > (sevRank[cur.maxSeverity] ?? 0)) {
          cur.maxSeverity = l.severity;
        }
      }
    }

    return {
      totals: {
        logs: allLogs.length,
        alerts: allAlerts.length,
        openAlerts: allAlerts.filter((a) => a.status === 'open').length,
        criticalAlerts: allAlerts.filter((a) => a.severity === 'critical' && a.status !== 'resolved').length,
        activeRules: allRules.filter((r) => r.enabled).length,
        totalRules: allRules.length,
        iocs: allIocs.length,
        activeCollectors: allCollectors.filter((c) => c.status === 'active').length,
      },
      severityBreakdown: Array.from(severityMap.entries()).map(([severity, c]) => ({
        severity,
        count: c,
      })),
      sourceBreakdown: Array.from(sourceMap.entries()).map(([source, c]) => ({
        source,
        count: c,
      })),
      timeline: buckets.map(({ bucket, logs, alerts: al, critical }) => ({
        bucket,
        logs,
        alerts: al,
        critical,
      })),
      recentAlerts: allAlerts.slice(0, 12),
      topSourceIps: Array.from(ipMap.values())
        .sort((a, b) => b.count - a.count)
        .slice(0, 6),
    };
  } catch (error) {
    throw wrapDbError('loading dashboard summary', error);
  }
}
