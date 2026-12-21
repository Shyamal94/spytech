// Real OpenSearch REST adapter with PostgreSQL fallback when OPENSEARCH_URL is unset

function getOpenSearchConfig() {
  const url = process.env['OPENSEARCH_URL']?.trim() ?? '';
  const user = process.env['OPENSEARCH_USER']?.trim() ?? '';
  const password = process.env['OPENSEARCH_PASSWORD']?.trim() ?? '';
  return { url: url.replace(/\/+$/, ''), user, password, configured: Boolean(url) };
}

function isAllowedEndpoint(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    return true;
  } catch {
    return false;
  }
}

export function getOpenSearchStatus() {
  const cfg = getOpenSearchConfig();
  return {
    configured: cfg.configured,
    endpoint: cfg.configured ? cfg.url : 'postgresql-indexed',
    label: cfg.configured ? 'OpenSearch cluster active' : 'PostgreSQL index active',
  };
}

export async function indexEventInOpenSearch(eventDoc: Record<string, unknown>): Promise<'opensearch' | 'postgresql'> {
  const cfg = getOpenSearchConfig();
  if (!cfg.configured || !isAllowedEndpoint(cfg.url)) {
    return 'postgresql';
  }

  const indexName = `spytech94-logs-${new Date().toISOString().slice(0, 7).replace('-', '.')}`;
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (cfg.user && cfg.password) {
    const encoded = Buffer.from(`${cfg.user}:${cfg.password}`).toString('base64');
    headers['Authorization'] = `Basic ${encoded}`;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(`${cfg.url}/${indexName}/_doc`, {
      method: 'POST',
      headers,
      body: JSON.stringify(eventDoc),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) return 'opensearch';
    console.warn(`OpenSearch returned HTTP ${res.status}; stored event in PostgreSQL.`);
    return 'postgresql';
  } catch (error) {
    console.warn('OpenSearch unreachable; stored event in PostgreSQL:', error instanceof Error ? error.message : error);
    return 'postgresql';
  }
}
