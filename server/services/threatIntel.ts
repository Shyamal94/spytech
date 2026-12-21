import net from 'net';
import { listThreatIntelIocs, upsertThreatIntelIoc } from '../../src/db/repository.ts';
import { recordThreatLookup } from './metrics.ts';

function isPrivateOrReservedIp(ip: string): boolean {
  if (!net.isIP(ip)) return true;
  if (ip === '::1' || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) return true;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function getThreatIntelStatus() {
  const abuseConfigured = Boolean(process.env['ABUSEIPDB_API_KEY']?.trim());
  const mispConfigured = Boolean(
    process.env['MISP_URL']?.trim() && process.env['MISP_API_KEY']?.trim(),
  );
  return {
    abuseipdb: {
      configured: abuseConfigured,
      label: abuseConfigured ? 'Live AbuseIPDB API connected' : 'Local IOC cache active',
    },
    misp: {
      configured: mispConfigured,
      label: mispConfigured ? 'Live MISP feed connected' : 'Local IOC cache active',
    },
  };
}

export async function lookupIndicator(indicator: string): Promise<{
  indicator: string;
  matched: boolean;
  confidence: number;
  source: string;
  category: string;
  country: string;
  description: string;
}> {
  const trimmed = indicator.trim();
  if (!trimmed) {
    return {
      indicator: '',
      matched: false,
      confidence: 0,
      source: 'internal',
      category: 'Unknown',
      country: 'XX',
      description: 'No indicator provided.',
    };
  }

  // 1. Check PostgreSQL IOC cache first
  const cachedIocs = await listThreatIntelIocs();
  const cached = cachedIocs.find((item) => item.indicator.toLowerCase() === trimmed.toLowerCase());
  if (cached) {
    recordThreatLookup(true);
    return {
      indicator: cached.indicator,
      matched: true,
      confidence: cached.confidence,
      source: cached.source,
      category: cached.category,
      country: cached.country,
      description: cached.description,
    };
  }

  // 2. If AbuseIPDB API key is configured and IP is public, perform real AbuseIPDB v2 check
  const abuseKey = process.env['ABUSEIPDB_API_KEY']?.trim();
  if (abuseKey && net.isIP(trimmed) && !isPrivateOrReservedIp(trimmed)) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4000);
      const url = new URL('https://api.abuseipdb.com/api/v2/check');
      url.searchParams.set('ipAddress', trimmed);
      url.searchParams.set('maxAgeInDays', '90');
      const res = await fetch(url.toString(), {
        headers: {
          Key: abuseKey,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (res.ok) {
        const json = (await res.json()) as {
          data?: {
            abuseConfidenceScore?: number;
            countryCode?: string;
            usageType?: string;
            totalReports?: number;
          };
        };
        const score = json.data?.abuseConfidenceScore ?? 0;
        const country = json.data?.countryCode ?? 'XX';
        const usage = json.data?.usageType ?? 'External Host';
        const reports = json.data?.totalReports ?? 0;
        if (score > 0) {
          await upsertThreatIntelIoc({
            indicator: trimmed,
            type: 'ip',
            source: 'abuseipdb',
            confidence: score,
            category: usage,
            country,
            tags: ['abuseipdb', 'live-lookup'],
            description: `AbuseIPDB reported ${reports} abuse report(s) in the last 90 days.`,
          });
        }
        recordThreatLookup(score > 25);
        return {
          indicator: trimmed,
          matched: score > 25,
          confidence: score,
          source: 'abuseipdb',
          category: usage,
          country,
          description: `Live AbuseIPDB lookup: ${score}% confidence across ${reports} report(s).`,
        };
      }
    } catch (error) {
      console.warn('AbuseIPDB live lookup skipped:', error instanceof Error ? error.message : error);
    }
  }

  // 3. If MISP URL + Key are configured, check MISP attributes endpoint (SSRF guarded)
  const mispUrl = process.env['MISP_URL']?.trim();
  const mispKey = process.env['MISP_API_KEY']?.trim();
  if (mispUrl && mispKey) {
    try {
      const parsed = new URL(mispUrl);
      const isValidScheme = parsed.protocol === 'https:' || parsed.protocol === 'http:';
      const isSafeHost =
        parsed.hostname !== '169.254.169.254' &&
        parsed.hostname !== 'localhost' &&
        parsed.hostname !== '127.0.0.1';
      if (isValidScheme && isSafeHost) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 4000);
        const res = await fetch(`${mispUrl.replace(/\/+$/, '')}/attributes/restSearch`, {
          method: 'POST',
          headers: {
            Authorization: mispKey,
            Accept: 'application/json',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ returnFormat: 'json', value: trimmed, limit: 1 }),
          signal: controller.signal,
        });
        clearTimeout(timer);
        if (res.ok) {
          const json = (await res.json()) as {
            response?: { Attribute?: Array<{ category?: string; comment?: string; type?: string }> };
          };
          const attrs = json.response?.Attribute ?? [];
          if (attrs.length > 0) {
            const first = attrs[0];
            await upsertThreatIntelIoc({
              indicator: trimmed,
              type: net.isIP(trimmed) ? 'ip' : 'domain',
              source: 'misp',
              confidence: 88,
              category: first.category ?? 'MISP Correlation',
              country: 'XX',
              tags: ['misp', 'live-lookup'],
              description: first.comment || 'Matched attribute in live MISP instance.',
            });
            recordThreatLookup(true);
            return {
              indicator: trimmed,
              matched: true,
              confidence: 88,
              source: 'misp',
              category: first.category ?? 'MISP Correlation',
              country: 'XX',
              description: first.comment || 'Matched attribute in live MISP instance.',
            };
          }
        }
      }
    } catch (error) {
      console.warn('MISP live lookup skipped:', error instanceof Error ? error.message : error);
    }
  }

  recordThreatLookup(false);
  return {
    indicator: trimmed,
    matched: false,
    confidence: 0,
    source: 'internal',
    category: 'No Match',
    country: 'XX',
    description: isPrivateOrReservedIp(trimmed)
      ? 'Internal or RFC1918 address — not present in local IOC catalog.'
      : 'Not flagged in local threat intelligence cache.',
  };
}
