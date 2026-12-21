export type AppRole = 'admin' | 'analyst' | 'viewer';
export type SeverityLevel = 'low' | 'medium' | 'high' | 'critical';
export type AlertStatus = 'open' | 'investigating' | 'resolved' | 'false_positive';
export type LogSource = 'sysmon' | 'winlogbeat' | 'filebeat' | 'suricata' | 'api';

export interface SiemUser {
  id: number;
  uid: string;
  email: string;
  displayName: string;
  role: AppRole;
  loginId: string | null;
  mustChangePassword?: boolean;
  accountStatus: 'active' | 'disabled';
  lastSeenAt: string | null;
  createdAt: string;
}

export interface AccessRequestItem {
  id: number;
  requestUid: string;
  fullName: string;
  email: string;
  organization: string;
  requestedRole: 'analyst' | 'viewer';
  reason: string;
  status: 'pending' | 'approved' | 'rejected';
  approvedRole: AppRole | null;
  issuedLoginId: string | null;
  emailDeliveryStatus: 'pending' | 'sent' | 'manual_required' | 'failed';
  reviewedByEmail: string | null;
  reviewNote: string;
  reviewedAt: string | null;
  createdAt: string;
}

export interface SecurityLog {
  id: number;
  eventId: string;
  timestamp: string;
  source: LogSource;
  host: string;
  sourceIp: string;
  destIp: string;
  destPort: number | null;
  protocol: string | null;
  eventType: string;
  action: string | null;
  username: string | null;
  processName: string | null;
  commandLine: string | null;
  severity: SeverityLevel;
  message: string;
  rawJson: Record<string, unknown>;
  indexedIn: string;
  createdAt: string;
}

export interface SiemAlert {
  id: number;
  alertUid: string;
  ruleId: number | null;
  logId: number | null;
  title: string;
  description: string;
  severity: SeverityLevel;
  status: AlertStatus;
  source: string;
  sourceIp: string;
  destIp: string;
  host: string;
  mitreTactic: string;
  mitreTechnique: string;
  threatScore: number;
  assignedToUid: string | null;
  notes: string;
  createdAt: string;
  updatedAt: string;
}

export interface SigmaRule {
  id: number;
  ruleUid: string;
  title: string;
  description: string;
  status: string;
  level: SeverityLevel;
  logsourceProduct: string;
  logsourceCategory: string;
  yamlContent: string;
  mitreTactic: string;
  mitreTechnique: string;
  matchField: string;
  matchKeywords: string[];
  enabled: boolean;
  hitCount: number;
  authorUid: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ThreatIntelIoc {
  id: number;
  indicator: string;
  type: 'ip' | 'domain' | 'sha256' | 'url';
  source: 'misp' | 'abuseipdb' | 'internal';
  confidence: number;
  category: string;
  country: string;
  tags: string[];
  description: string;
  lastCheckedAt: string;
  createdAt: string;
}

export interface CollectorNode {
  id: number;
  name: string;
  type: 'sysmon' | 'winlogbeat' | 'filebeat' | 'suricata';
  host: string;
  endpoint: string;
  status: 'active' | 'idle' | 'offline';
  eventsIngested: number;
  lastHeartbeatAt: string;
  configYaml: string;
  createdAt: string;
}

export interface IngestTokenItem {
  id: number;
  name: string;
  tokenPrefix: string;
  source: string;
  createdByUid: string;
  lastUsedAt: string | null;
  active: boolean;
  createdAt: string;
}

export interface AuditLogItem {
  id: number;
  actorUid: string;
  actorEmail: string;
  actorRole: string;
  action: string;
  resource: string;
  details: string;
  createdAt: string;
}

export interface KafkaTopicStats {
  topic: string;
  partitions: number;
  messagesIn: number;
  consumerGroup: string;
  lag: number;
  lastOffset: number;
  mode: string;
}

export interface StackIntegrationStatus {
  postgresql: { connected: boolean; label: string };
  opensearch: { configured: boolean; label: string; endpoint: string };
  kafka: { configured: boolean; label: string; brokers: string };
  abuseipdb: { configured: boolean; label: string };
  misp: { configured: boolean; label: string };
  prometheus: { endpoint: string; scrapes: number };
}

export interface DashboardSummary {
  totals: {
    logs: number;
    alerts: number;
    openAlerts: number;
    criticalAlerts: number;
    activeRules: number;
    totalRules: number;
    iocs: number;
    activeCollectors: number;
  };
  severityBreakdown: Array<{ severity: string; count: number }>;
  sourceBreakdown: Array<{ source: string; count: number }>;
  timeline: Array<{ bucket: string; logs: number; alerts: number; critical: number }>;
  recentAlerts: SiemAlert[];
  topSourceIps: Array<{ ip: string; count: number; maxSeverity: string }>;
  kafkaTopics: KafkaTopicStats[];
  integrations: StackIntegrationStatus;
}

export interface PresenceUser {
  uid: string;
  email: string;
  displayName: string;
  role: AppRole;
  connectedAt: string;
}

export type SiemWsMessage =
  | { type: 'auth:ok'; user: PresenceUser; connectedClients: number }
  | { type: 'presence:update'; users: PresenceUser[]; connectedClients: number }
  | { type: 'alert:created'; alert: SiemAlert }
  | { type: 'alert:updated'; alert: SiemAlert }
  | { type: 'log:ingested'; log: SecurityLog }
  | { type: 'rule:created'; rule: SigmaRule }
  | { type: 'rule:updated'; rule: SigmaRule }
  | { type: 'rule:deleted'; ruleId: number }
  | { type: 'collector:updated'; collector: CollectorNode }
  | { type: 'access_request:created'; request: AccessRequestItem }
  | { type: 'access_request:updated'; request: AccessRequestItem }
  | { type: 'pipeline:stats'; kafkaTopics: KafkaTopicStats[]; wsClients: number }
  | { type: 'error'; message: string };
