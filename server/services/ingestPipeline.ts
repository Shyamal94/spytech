import crypto from 'crypto';
import {
  createAlertRecord,
  incrementRuleHit,
  insertSecurityLog,
  listSigmaRules,
} from '../../src/db/repository.ts';
import type { SecurityLog, SiemAlert } from '../../src/types/siem.ts';
import { getKafkaTopicStats, recordTopicCommit, recordTopicPublish } from './kafkaPipeline.ts';
import { recordAlertTriggered, recordLogIngested, recordSigmaEval } from './metrics.ts';
import { indexEventInOpenSearch } from './opensearch.ts';
import { matchLogAgainstRule } from './sigmaEngine.ts';
import { lookupIndicator } from './threatIntel.ts';
import { broadcastSiemEvent, getActiveWsCount } from './wsHub.ts';

export interface IncomingLogInput {
  eventId?: string;
  timestamp?: string;
  source: 'sysmon' | 'winlogbeat' | 'filebeat' | 'suricata' | 'api';
  host?: string;
  sourceIp?: string;
  destIp?: string;
  destPort?: number | null;
  protocol?: string | null;
  eventType?: string;
  action?: string | null;
  username?: string | null;
  processName?: string | null;
  commandLine?: string | null;
  severity?: 'low' | 'medium' | 'high' | 'critical';
  message: string;
  rawJson?: Record<string, unknown>;
}

function serializeLog(row: Record<string, unknown>): SecurityLog {
  return {
    id: Number(row.id),
    eventId: String(row.eventId),
    timestamp: row.timestamp instanceof Date ? row.timestamp.toISOString() : String(row.timestamp),
    source: row.source as SecurityLog['source'],
    host: String(row.host),
    sourceIp: String(row.sourceIp),
    destIp: String(row.destIp),
    destPort: row.destPort != null ? Number(row.destPort) : null,
    protocol: row.protocol != null ? String(row.protocol) : null,
    eventType: String(row.eventType),
    action: row.action != null ? String(row.action) : null,
    username: row.username != null ? String(row.username) : null,
    processName: row.processName != null ? String(row.processName) : null,
    commandLine: row.commandLine != null ? String(row.commandLine) : null,
    severity: row.severity as SecurityLog['severity'],
    message: String(row.message),
    rawJson: (row.rawJson ?? {}) as Record<string, unknown>,
    indexedIn: String(row.indexedIn ?? 'postgresql'),
    createdAt: row.createdAt instanceof Date ? row.createdAt.toISOString() : String(row.createdAt),
  };
}

export function serializeAlert(row: Record<string, unknown>): SiemAlert {
  return {
    id: Number(row.id),
    alertUid: String(row.alertUid),
    ruleId: row.ruleId != null ? Number(row.ruleId) : null,
    logId: row.logId != null ? Number(row.logId) : null,
    title: String(row.title),
    description: String(row.description),
    severity: row.severity as SiemAlert['severity'],
    status: row.status as SiemAlert['status'],
    source: String(row.source),
    sourceIp: String(row.sourceIp),
    destIp: String(row.destIp),
    host: String(row.host),
    mitreTactic: String(row.mitreTactic),
    mitreTechnique: String(row.mitreTechnique),
    threatScore: Number(row.threatScore ?? 0),
    assignedToUid: row.assignedToUid != null ? String(row.assignedToUid) : null,
    notes: String(row.notes ?? ''),
    createdAt: row.createdAt instanceof Date ? row.createdAt.toISOString() : String(row.createdAt),
    updatedAt: row.updatedAt instanceof Date ? row.updatedAt.toISOString() : String(row.updatedAt),
  };
}

export function normalizeRawEvent(raw: Record<string, unknown>, fallbackSource: IncomingLogInput['source']): IncomingLogInput {
  // Support Suricata EVE JSON natively
  if (raw.event_type === 'alert' && raw.alert && typeof raw.alert === 'object') {
    const al = raw.alert as Record<string, unknown>;
    const sevNum = Number(al.severity ?? 2);
    const severity: IncomingLogInput['severity'] =
      sevNum <= 1 ? 'critical' : sevNum === 2 ? 'high' : 'medium';
    return {
      source: 'suricata',
      host: String(raw.host ?? 'ids-sensor-01.spytech94.local'),
      sourceIp: String(raw.src_ip ?? raw.sourceIp ?? '0.0.0.0'),
      destIp: String(raw.dest_ip ?? raw.destIp ?? '0.0.0.0'),
      destPort: raw.dest_port != null ? Number(raw.dest_port) : null,
      protocol: String(raw.proto ?? raw.protocol ?? 'TCP'),
      eventType: 'EVE Alert',
      action: String(al.action ?? 'alerted'),
      severity,
      message: String(al.signature ?? raw.message ?? 'Suricata network alert'),
      rawJson: raw,
    };
  }

  // Support Sysmon JSON payload
  if (raw.EventID || raw.event_id) {
    const eid = Number(raw.EventID ?? raw.event_id);
    return {
      source: fallbackSource === 'winlogbeat' ? 'winlogbeat' : 'sysmon',
      host: String(raw.Computer ?? raw.host ?? 'WIN-ENDPOINT.spytech94.local'),
      sourceIp: String(raw.SourceIp ?? raw.sourceIp ?? '10.14.0.1'),
      destIp: String(raw.DestinationIp ?? raw.destIp ?? '0.0.0.0'),
      destPort: raw.DestinationPort != null ? Number(raw.DestinationPort) : null,
      protocol: String(raw.Protocol ?? raw.protocol ?? 'TCP'),
      eventType: `Event ID ${eid}`,
      action: String(raw.action ?? 'observed'),
      username: raw.User ? String(raw.User) : raw.username ? String(raw.username) : null,
      processName: raw.Image ? String(raw.Image) : raw.processName ? String(raw.processName) : null,
      commandLine: raw.CommandLine ? String(raw.CommandLine) : raw.commandLine ? String(raw.commandLine) : null,
      severity: (['low', 'medium', 'high', 'critical'].includes(String(raw.severity))
        ? String(raw.severity)
        : eid === 10 || eid === 1102
          ? 'high'
          : 'medium') as IncomingLogInput['severity'],
      message: String(
        raw.message ??
          raw.Description ??
          `Sysmon event ${eid}: ${raw.Image ?? ''} ${raw.CommandLine ?? ''}`.trim(),
      ),
      rawJson: raw,
    };
  }

  const sourceRaw = String(raw.source ?? fallbackSource).toLowerCase();
  const source: IncomingLogInput['source'] = (
    ['sysmon', 'winlogbeat', 'filebeat', 'suricata', 'api'].includes(sourceRaw)
      ? sourceRaw
      : fallbackSource
  ) as IncomingLogInput['source'];

  const sevRaw = String(raw.severity ?? 'low').toLowerCase();
  const severity: IncomingLogInput['severity'] = (
    ['low', 'medium', 'high', 'critical'].includes(sevRaw) ? sevRaw : 'low'
  ) as IncomingLogInput['severity'];

  return {
    eventId: raw.eventId ? String(raw.eventId) : undefined,
    timestamp: raw.timestamp ? String(raw.timestamp) : undefined,
    source,
    host: String(raw.host ?? 'unknown-host.spytech94.local'),
    sourceIp: String(raw.sourceIp ?? raw.src_ip ?? '0.0.0.0'),
    destIp: String(raw.destIp ?? raw.dest_ip ?? '0.0.0.0'),
    destPort: raw.destPort != null ? Number(raw.destPort) : null,
    protocol: raw.protocol ? String(raw.protocol) : 'TCP',
    eventType: String(raw.eventType ?? 'Security Event'),
    action: raw.action ? String(raw.action) : 'observed',
    username: raw.username ? String(raw.username) : null,
    processName: raw.processName ? String(raw.processName) : null,
    commandLine: raw.commandLine ? String(raw.commandLine) : null,
    severity,
    message: String(raw.message ?? JSON.stringify(raw).slice(0, 400)),
    rawJson: (raw.rawJson && typeof raw.rawJson === 'object'
      ? raw.rawJson
      : raw) as Record<string, unknown>,
  };
}

export async function processIngestedLog(input: IncomingLogInput): Promise<{
  log: SecurityLog | null;
  alertsCreated: SiemAlert[];
  threatMatch: { matched: boolean; indicator: string; confidence: number; source: string } | null;
}> {
  const startMs = Date.now();
  const eventId = input.eventId ?? `evt-sp94-${crypto.randomUUID().slice(0, 12)}`;
  const rawTopic = `siem.raw.${input.source === 'api' ? 'filebeat' : input.source}`;

  // Stage 1: Publish to Kafka raw topic
  recordTopicPublish(rawTopic, 1);

  // Stage 2: Enrich against Threat Intelligence (MISP / AbuseIPDB / Cache)
  const ipCandidate = input.destIp && input.destIp !== '0.0.0.0' && !input.destIp.startsWith('10.')
    ? input.destIp
    : input.sourceIp && input.sourceIp !== '0.0.0.0'
      ? input.sourceIp
      : '';

  let threatMatch: { matched: boolean; indicator: string; confidence: number; source: string } | null = null;
  if (ipCandidate) {
    const intel = await lookupIndicator(ipCandidate);
    if (intel.matched) {
      threatMatch = {
        matched: true,
        indicator: intel.indicator,
        confidence: intel.confidence,
        source: intel.source,
      };
    }
  }

  // Stage 3: Index in OpenSearch (when configured) and persist in PostgreSQL
  const indexedIn = await indexEventInOpenSearch({
    eventId,
    timestamp: input.timestamp ?? new Date().toISOString(),
    ...input,
    threatMatch,
  });

  recordTopicCommit(rawTopic, 1);
  recordTopicPublish('siem.enriched.events', 1);

  const inserted = await insertSecurityLog({
    eventId,
    timestamp: input.timestamp ? new Date(input.timestamp) : new Date(),
    source: input.source,
    host: input.host ?? 'unknown-host.spytech94.local',
    sourceIp: input.sourceIp ?? '0.0.0.0',
    destIp: input.destIp ?? '0.0.0.0',
    destPort: input.destPort ?? null,
    protocol: input.protocol ?? 'TCP',
    eventType: input.eventType ?? 'Security Event',
    action: input.action ?? 'observed',
    username: input.username ?? null,
    processName: input.processName ?? null,
    commandLine: input.commandLine ?? null,
    severity: threatMatch && input.severity === 'low' ? 'high' : (input.severity ?? 'low'),
    message: input.message,
    rawJson: input.rawJson ?? {},
    indexedIn,
  });

  if (!inserted) {
    recordTopicCommit('siem.enriched.events', 1);
    return { log: null, alertsCreated: [], threatMatch };
  }

  const logDto = serializeLog(inserted as unknown as Record<string, unknown>);
  broadcastSiemEvent({ type: 'log:ingested', log: logDto });

  // Stage 4: Evaluate all enabled Sigma detection rules
  const rules = await listSigmaRules();
  const alertsCreated: SiemAlert[] = [];
  let matches = 0;

  for (const rule of rules) {
    const matched = matchLogAgainstRule(
      {
        source: logDto.source,
        message: logDto.message,
        commandLine: logDto.commandLine,
        processName: logDto.processName,
        action: logDto.action,
        eventType: logDto.eventType,
        rawJson: logDto.rawJson,
      },
      {
        enabled: rule.enabled,
        matchKeywords: rule.matchKeywords,
        matchField: rule.matchField,
      },
    );

    if (!matched) continue;
    matches += 1;

    recordTopicPublish('siem.alerts.live', 1);
    const threatScore = threatMatch
      ? threatMatch.confidence
      : rule.level === 'critical'
        ? 85
        : rule.level === 'high'
          ? 70
          : 50;

    const alertRow = await createAlertRecord({
      alertUid: `alt-${eventId}-${rule.ruleUid}`,
      ruleId: rule.id,
      logId: logDto.id,
      title: rule.title,
      description: `${rule.description} Matched on ${logDto.host} (${logDto.sourceIp} -> ${logDto.destIp}).`,
      severity: rule.level,
      source: logDto.source,
      sourceIp: logDto.sourceIp,
      destIp: logDto.destIp,
      host: logDto.host,
      mitreTactic: rule.mitreTactic,
      mitreTechnique: rule.mitreTechnique,
      threatScore,
      notes: threatMatch
        ? `Threat intel match: ${threatMatch.indicator} (${threatMatch.source.toUpperCase()}, ${threatMatch.confidence}% confidence).`
        : '',
    });

    await incrementRuleHit(rule.id);

    if (alertRow) {
      const alertDto = serializeAlert(alertRow as unknown as Record<string, unknown>);
      alertsCreated.push(alertDto);
      recordAlertTriggered(alertDto.severity);
      broadcastSiemEvent({ type: 'alert:created', alert: alertDto });
    }
    recordTopicCommit('siem.alerts.live', 1);
  }

  // If Threat Intel matched without a Sigma rule hit, still raise an IOC correlation alert
  if (matches === 0 && threatMatch) {
    recordTopicPublish('siem.alerts.live', 1);
    const alertRow = await createAlertRecord({
      alertUid: `alt-${eventId}-ti`,
      ruleId: null,
      logId: logDto.id,
      title: `Threat Intel Match: ${threatMatch.indicator}`,
      description: `Traffic on ${logDto.host} correlated with known indicator ${threatMatch.indicator} from ${threatMatch.source.toUpperCase()} (${threatMatch.confidence}% confidence).`,
      severity: threatMatch.confidence >= 85 ? 'critical' : 'high',
      source: logDto.source,
      sourceIp: logDto.sourceIp,
      destIp: logDto.destIp,
      host: logDto.host,
      mitreTactic: 'Command and Control',
      mitreTechnique: 'T1071',
      threatScore: threatMatch.confidence,
      notes: logDto.message,
    });
    if (alertRow) {
      const alertDto = serializeAlert(alertRow as unknown as Record<string, unknown>);
      alertsCreated.push(alertDto);
      recordAlertTriggered(alertDto.severity);
      broadcastSiemEvent({ type: 'alert:created', alert: alertDto });
    }
    recordTopicCommit('siem.alerts.live', 1);
  }

  recordSigmaEval(matches);
  recordTopicCommit('siem.enriched.events', 1);
  recordLogIngested(logDto.source, Date.now() - startMs);

  broadcastSiemEvent({
    type: 'pipeline:stats',
    kafkaTopics: getKafkaTopicStats(),
    wsClients: getActiveWsCount(),
  });

  return { log: logDto, alertsCreated, threatMatch };
}
