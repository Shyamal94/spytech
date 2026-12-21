// Real Prometheus text exposition registry for spytech94 SIEM

const state = {
  startedAt: Date.now(),
  httpRequestsTotal: 0,
  httpErrorsTotal: 0,
  logsIngestedBySource: new Map<string, number>(),
  alertsTriggeredBySeverity: new Map<string, number>(),
  sigmaRuleEvaluations: 0,
  sigmaRuleHits: 0,
  threatIntelLookups: 0,
  threatIntelHits: 0,
  wsConnectionsCurrent: 0,
  wsMessagesSent: 0,
  prometheusScrapes: 0,
  ingestDurationSumMs: 0,
  ingestDurationCount: 0,
};

export function recordHttpRequest(statusCode: number) {
  state.httpRequestsTotal += 1;
  if (statusCode >= 500) state.httpErrorsTotal += 1;
}

export function recordLogIngested(source: string, durationMs: number) {
  const key = source.toLowerCase();
  state.logsIngestedBySource.set(key, (state.logsIngestedBySource.get(key) ?? 0) + 1);
  state.ingestDurationSumMs += Math.max(0, durationMs);
  state.ingestDurationCount += 1;
}

export function recordAlertTriggered(severity: string) {
  const key = severity.toLowerCase();
  state.alertsTriggeredBySeverity.set(key, (state.alertsTriggeredBySeverity.get(key) ?? 0) + 1);
}

export function recordSigmaEval(matched: number) {
  state.sigmaRuleEvaluations += 1;
  state.sigmaRuleHits += matched;
}

export function recordThreatLookup(hit: boolean) {
  state.threatIntelLookups += 1;
  if (hit) state.threatIntelHits += 1;
}

export function setWsConnections(count: number) {
  state.wsConnectionsCurrent = Math.max(0, count);
}

export function recordWsMessageSent(recipients: number) {
  state.wsMessagesSent += Math.max(0, recipients);
}

export function getPrometheusScrapes(): number {
  return state.prometheusScrapes;
}

export function getMetricsSnapshot() {
  const avgIngestMs =
    state.ingestDurationCount > 0
      ? Number((state.ingestDurationSumMs / state.ingestDurationCount).toFixed(2))
      : 0;
  return {
    uptimeSeconds: Math.floor((Date.now() - state.startedAt) / 1000),
    httpRequestsTotal: state.httpRequestsTotal,
    httpErrorsTotal: state.httpErrorsTotal,
    logsIngestedTotal: Array.from(state.logsIngestedBySource.values()).reduce((a, b) => a + b, 0),
    logsIngestedBySource: Object.fromEntries(state.logsIngestedBySource.entries()),
    alertsTriggeredTotal: Array.from(state.alertsTriggeredBySeverity.values()).reduce((a, b) => a + b, 0),
    alertsTriggeredBySeverity: Object.fromEntries(state.alertsTriggeredBySeverity.entries()),
    sigmaRuleEvaluations: state.sigmaRuleEvaluations,
    sigmaRuleHits: state.sigmaRuleHits,
    threatIntelLookups: state.threatIntelLookups,
    threatIntelHits: state.threatIntelHits,
    wsConnectionsCurrent: state.wsConnectionsCurrent,
    wsMessagesSent: state.wsMessagesSent,
    avgIngestDurationMs: avgIngestMs,
    prometheusScrapes: state.prometheusScrapes,
    memoryRssMb: Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(1)),
  };
}

export function renderPrometheusMetrics(): string {
  state.prometheusScrapes += 1;
  const lines: string[] = [
    '# HELP spytech94_uptime_seconds Process uptime in seconds.',
    '# TYPE spytech94_uptime_seconds gauge',
    `spytech94_uptime_seconds ${Math.floor((Date.now() - state.startedAt) / 1000)}`,
    '',
    '# HELP spytech94_http_requests_total Total HTTP API requests processed.',
    '# TYPE spytech94_http_requests_total counter',
    `spytech94_http_requests_total ${state.httpRequestsTotal}`,
    '',
    '# HELP spytech94_http_errors_total Total HTTP 5xx responses.',
    '# TYPE spytech94_http_errors_total counter',
    `spytech94_http_errors_total ${state.httpErrorsTotal}`,
    '',
    '# HELP spytech94_logs_ingested_total Total security logs ingested through the pipeline.',
    '# TYPE spytech94_logs_ingested_total counter',
  ];

  for (const [src, val] of state.logsIngestedBySource.entries()) {
    lines.push(`spytech94_logs_ingested_total{source="${src}"} ${val}`);
  }
  if (state.logsIngestedBySource.size === 0) {
    lines.push('spytech94_logs_ingested_total{source="sysmon"} 0');
  }

  lines.push(
    '',
    '# HELP spytech94_alerts_triggered_total Total Sigma and threat-intel alerts generated.',
    '# TYPE spytech94_alerts_triggered_total counter',
  );
  for (const [sev, val] of state.alertsTriggeredBySeverity.entries()) {
    lines.push(`spytech94_alerts_triggered_total{severity="${sev}"} ${val}`);
  }
  if (state.alertsTriggeredBySeverity.size === 0) {
    lines.push('spytech94_alerts_triggered_total{severity="critical"} 0');
  }

  lines.push(
    '',
    '# HELP spytech94_ws_connections_active Active WebSocket analyst connections.',
    '# TYPE spytech94_ws_connections_active gauge',
    `spytech94_ws_connections_active ${state.wsConnectionsCurrent}`,
    '',
    '# HELP spytech94_ws_messages_sent_total Total real-time WebSocket frames broadcast.',
    '# TYPE spytech94_ws_messages_sent_total counter',
    `spytech94_ws_messages_sent_total ${state.wsMessagesSent}`,
    '',
    '# HELP spytech94_sigma_evaluations_total Total Sigma rule evaluations run against events.',
    '# TYPE spytech94_sigma_evaluations_total counter',
    `spytech94_sigma_evaluations_total ${state.sigmaRuleEvaluations}`,
    '',
    '# HELP spytech94_sigma_hits_total Total Sigma rule matches.',
    '# TYPE spytech94_sigma_hits_total counter',
    `spytech94_sigma_hits_total ${state.sigmaRuleHits}`,
    '',
    '# HELP spytech94_ingest_duration_ms_sum Cumulative event ingestion processing duration in ms.',
    '# TYPE spytech94_ingest_duration_ms_sum counter',
    `spytech94_ingest_duration_ms_sum ${state.ingestDurationSumMs.toFixed(2)}`,
    '',
    '# HELP spytech94_ingest_duration_ms_count Number of timed ingestion events.',
    '# TYPE spytech94_ingest_duration_ms_count counter',
    `spytech94_ingest_duration_ms_count ${state.ingestDurationCount}`,
    '',
    '# HELP spytech94_process_resident_memory_bytes Process resident memory usage in bytes.',
    '# TYPE spytech94_process_resident_memory_bytes gauge',
    `spytech94_process_resident_memory_bytes ${process.memoryUsage().rss}`,
    '',
  );

  return lines.join('\n');
}
