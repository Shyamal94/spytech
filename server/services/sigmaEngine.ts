import { load as loadYaml } from 'js-yaml';

export interface ParsedSigmaMeta {
  title: string;
  description: string;
  status: string;
  level: 'low' | 'medium' | 'high' | 'critical';
  logsourceProduct: string;
  logsourceCategory: string;
  mitreTactic: string;
  mitreTechnique: string;
  matchKeywords: string[];
}

function collectStrings(obj: unknown, out: string[]): void {
  if (typeof obj === 'string') {
    const cleaned = obj.trim().toLowerCase();
    if (cleaned.length >= 2 && !['selection', 'condition', 'all of', '1 of'].includes(cleaned)) {
      out.push(cleaned);
    }
    return;
  }
  if (Array.isArray(obj)) {
    for (const item of obj) collectStrings(item, out);
    return;
  }
  if (obj && typeof obj === 'object') {
    for (const val of Object.values(obj as Record<string, unknown>)) {
      collectStrings(val, out);
    }
  }
}

export function parseSigmaYaml(yamlText: string): { ok: true; meta: ParsedSigmaMeta } | { ok: false; error: string } {
  try {
    const loaded = loadYaml(yamlText);
    if (!loaded || typeof loaded !== 'object') {
      return { ok: false, error: 'Sigma YAML must be a valid mapping object.' };
    }
    const doc = loaded as Record<string, unknown>;
    const title = typeof doc.title === 'string' && doc.title.trim() ? doc.title.trim() : '';
    if (!title) {
      return { ok: false, error: 'Sigma YAML requires a non-empty "title" field.' };
    }

    const description =
      typeof doc.description === 'string' && doc.description.trim()
        ? doc.description.trim()
        : 'Custom Sigma detection rule.';
    const rawStatus = typeof doc.status === 'string' ? doc.status.toLowerCase() : 'experimental';
    const status = ['stable', 'experimental', 'test'].includes(rawStatus) ? rawStatus : 'experimental';

    const rawLevel = typeof doc.level === 'string' ? doc.level.toLowerCase() : 'medium';
    const level = (['low', 'medium', 'high', 'critical'].includes(rawLevel)
      ? rawLevel
      : 'medium') as ParsedSigmaMeta['level'];

    const ls = (doc.logsource && typeof doc.logsource === 'object'
      ? doc.logsource
      : {}) as Record<string, unknown>;
    const logsourceProduct =
      typeof ls.product === 'string' && ls.product.trim() ? ls.product.trim().toLowerCase() : 'generic';
    const logsourceCategory =
      typeof ls.category === 'string' && ls.category.trim() ? ls.category.trim().toLowerCase() : 'security';

    const tags = Array.isArray(doc.tags) ? doc.tags.map((t) => String(t).toLowerCase()) : [];
    const tacticTag = tags.find((t) => t.startsWith('attack.') && !/^attack\.t\d+/.test(t));
    const techTag = tags.find((t) => /^attack\.t\d+/.test(t));
    const mitreTactic = tacticTag
      ? tacticTag
          .replace('attack.', '')
          .replace(/_/g, ' ')
          .replace(/\b\w/g, (c) => c.toUpperCase())
      : 'Execution';
    const mitreTechnique = techTag ? techTag.replace('attack.', '').toUpperCase() : 'T1059';

    const keywords: string[] = [];
    if (doc.detection && typeof doc.detection === 'object') {
      const det = { ...(doc.detection as Record<string, unknown>) };
      delete det.condition;
      collectStrings(det, keywords);
    }

    const uniqueKeywords = Array.from(new Set(keywords)).slice(0, 24);
    if (uniqueKeywords.length === 0) {
      return {
        ok: false,
        error: 'Sigma "detection" block must contain at least one keyword or pattern value.',
      };
    }

    return {
      ok: true,
      meta: {
        title,
        description,
        status,
        level,
        logsourceProduct,
        logsourceCategory,
        mitreTactic,
        mitreTechnique,
        matchKeywords: uniqueKeywords,
      },
    };
  } catch (error) {
    return {
      ok: false,
      error: error instanceof Error ? `Invalid YAML syntax: ${error.message}` : 'Invalid YAML syntax.',
    };
  }
}

export function matchLogAgainstRule(
  log: {
    source: string;
    message: string;
    commandLine?: string | null;
    processName?: string | null;
    action?: string | null;
    eventType?: string | null;
    rawJson?: Record<string, unknown>;
  },
  rule: { enabled: boolean; matchKeywords: string[]; matchField: string },
): boolean {
  if (!rule.enabled || !rule.matchKeywords || rule.matchKeywords.length === 0) return false;

  const field = rule.matchField.toLowerCase();
  let haystack = '';
  if (field === 'message') haystack = log.message;
  else if (field === 'commandline') haystack = log.commandLine ?? '';
  else if (field === 'processname') haystack = log.processName ?? '';
  else if (field === 'action') haystack = log.action ?? '';
  else {
    haystack = [
      log.message,
      log.commandLine ?? '',
      log.processName ?? '',
      log.action ?? '',
      log.eventType ?? '',
      JSON.stringify(log.rawJson ?? {}),
    ].join(' ');
  }

  const normalized = haystack.toLowerCase();
  return rule.matchKeywords.some((kw) => normalized.includes(kw.toLowerCase()));
}
