import { relations } from 'drizzle-orm';
import {
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name').notNull().default('Analyst'),
  role: text('role').notNull().default('analyst'), // 'admin' | 'analyst' | 'viewer'
  lastSeenAt: timestamp('last_seen_at').defaultNow(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const sigmaRules = pgTable('sigma_rules', {
  id: serial('id').primaryKey(),
  ruleUid: text('rule_uid').notNull().unique(),
  title: text('title').notNull(),
  description: text('description').notNull(),
  status: text('status').notNull().default('stable'), // 'stable' | 'experimental' | 'test'
  level: text('level').notNull().default('medium'), // 'low' | 'medium' | 'high' | 'critical'
  logsourceProduct: text('logsource_product').notNull(), // 'windows' | 'linux' | 'network' | 'web'
  logsourceCategory: text('logsource_category').notNull(), // 'process_creation' | 'ids' | 'auth' | 'proxy'
  yamlContent: text('yaml_content').notNull(),
  mitreTactic: text('mitre_tactic').notNull().default('Discovery'),
  mitreTechnique: text('mitre_technique').notNull().default('T1046'),
  matchField: text('match_field').notNull().default('message'), // 'message' | 'commandLine' | 'processName' | 'action' | 'any'
  matchKeywords: jsonb('match_keywords').$type<string[]>().notNull().default([]),
  enabled: boolean('enabled').notNull().default(true),
  hitCount: integer('hit_count').notNull().default(0),
  authorUid: text('author_uid'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const securityLogs = pgTable(
  'security_logs',
  {
    id: serial('id').primaryKey(),
    eventId: text('event_id').notNull().unique(),
    timestamp: timestamp('timestamp').defaultNow().notNull(),
    source: text('source').notNull(), // 'sysmon' | 'winlogbeat' | 'filebeat' | 'suricata' | 'api'
    host: text('host').notNull(),
    sourceIp: text('source_ip').notNull().default('0.0.0.0'),
    destIp: text('dest_ip').notNull().default('0.0.0.0'),
    destPort: integer('dest_port'),
    protocol: text('protocol').default('TCP'),
    eventType: text('event_type').notNull(),
    action: text('action').default('observed'),
    username: text('username'),
    processName: text('process_name'),
    commandLine: text('command_line'),
    severity: text('severity').notNull().default('low'), // 'low' | 'medium' | 'high' | 'critical'
    message: text('message').notNull(),
    rawJson: jsonb('raw_json').$type<Record<string, unknown>>().notNull().default({}),
    indexedIn: text('indexed_in').notNull().default('postgresql'), // 'opensearch' | 'postgresql'
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [
    index('idx_security_logs_timestamp').on(table.timestamp),
    index('idx_security_logs_source').on(table.source),
    index('idx_security_logs_severity').on(table.severity),
  ],
);

export const alerts = pgTable(
  'alerts',
  {
    id: serial('id').primaryKey(),
    alertUid: text('alert_uid').notNull().unique(),
    ruleId: integer('rule_id').references(() => sigmaRules.id, { onDelete: 'set null' }),
    logId: integer('log_id').references(() => securityLogs.id, { onDelete: 'set null' }),
    title: text('title').notNull(),
    description: text('description').notNull(),
    severity: text('severity').notNull().default('medium'), // 'low' | 'medium' | 'high' | 'critical'
    status: text('status').notNull().default('open'), // 'open' | 'investigating' | 'resolved' | 'false_positive'
    source: text('source').notNull(),
    sourceIp: text('source_ip').notNull().default('0.0.0.0'),
    destIp: text('dest_ip').notNull().default('0.0.0.0'),
    host: text('host').notNull(),
    mitreTactic: text('mitre_tactic').notNull().default('Execution'),
    mitreTechnique: text('mitre_technique').notNull().default('T1059'),
    threatScore: integer('threat_score').notNull().default(0),
    assignedToUid: text('assigned_to_uid'),
    notes: text('notes').notNull().default(''),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (table) => [
    index('idx_alerts_status').on(table.status),
    index('idx_alerts_severity').on(table.severity),
    index('idx_alerts_created_at').on(table.createdAt),
  ],
);

export const threatIntelIocs = pgTable('threat_intel_iocs', {
  id: serial('id').primaryKey(),
  indicator: text('indicator').notNull().unique(),
  type: text('type').notNull().default('ip'), // 'ip' | 'domain' | 'sha256' | 'url'
  source: text('source').notNull().default('misp'), // 'misp' | 'abuseipdb' | 'internal'
  confidence: integer('confidence').notNull().default(75),
  category: text('category').notNull().default('Suspicious Activity'),
  country: text('country').notNull().default('XX'),
  tags: jsonb('tags').$type<string[]>().notNull().default([]),
  description: text('description').notNull().default(''),
  lastCheckedAt: timestamp('last_checked_at').defaultNow().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const collectors = pgTable('collectors', {
  id: serial('id').primaryKey(),
  name: text('name').notNull().unique(),
  type: text('type').notNull(), // 'sysmon' | 'winlogbeat' | 'filebeat' | 'suricata'
  host: text('host').notNull(),
  endpoint: text('endpoint').notNull().default('/api/ingest'),
  status: text('status').notNull().default('active'), // 'active' | 'idle' | 'offline'
  eventsIngested: integer('events_ingested').notNull().default(0),
  lastHeartbeatAt: timestamp('last_heartbeat_at').defaultNow().notNull(),
  configYaml: text('config_yaml').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const ingestTokens = pgTable('ingest_tokens', {
  id: serial('id').primaryKey(),
  name: text('name').notNull(),
  tokenHash: text('token_hash').notNull().unique(),
  tokenPrefix: text('token_prefix').notNull(),
  source: text('source').notNull().default('filebeat'),
  createdByUid: text('created_by_uid').notNull(),
  lastUsedAt: timestamp('last_used_at'),
  active: boolean('active').notNull().default(true),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const auditLogs = pgTable('audit_logs', {
  id: serial('id').primaryKey(),
  actorUid: text('actor_uid').notNull(),
  actorEmail: text('actor_email').notNull(),
  actorRole: text('actor_role').notNull(),
  action: text('action').notNull(),
  resource: text('resource').notNull(),
  details: text('details').notNull().default(''),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const alertsRelations = relations(alerts, ({ one }) => ({
  rule: one(sigmaRules, {
    fields: [alerts.ruleId],
    references: [sigmaRules.id],
  }),
  log: one(securityLogs, {
    fields: [alerts.logId],
    references: [securityLogs.id],
  }),
}));

export const sigmaRulesRelations = relations(sigmaRules, ({ many }) => ({
  alerts: many(alerts),
}));
