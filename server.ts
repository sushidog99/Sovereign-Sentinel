import express from 'express';
import fs from 'fs';
import path from 'path';
import http from 'http';
import https from 'https';
import net from 'net';
import initSqlJs, { Database } from 'sql.js';
import { SocksProxyAgent } from 'socks-proxy-agent';
import { createServer as createViteServer } from 'vite';

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.resolve(DATA_DIR, 'sentinel.db');

// Strict host allowlist for outbound intelligence fetching
const ALLOWED_HOSTS = new Set([
  'www.cisa.gov',
  'cisa.gov',
  'services.nvd.nist.gov',
  'export.arxiv.org',
  'hn.algolia.com',
  'query1.finance.yahoo.com',
  'query2.finance.yahoo.com',
  'api.nasdaq.com',
  'stooq.com',
]);

const RSI_CALIBRATION_VERSION = 'late-2026-v2';

const DEFAULT_RSI_PARAMS = {
  computeMultiplier: 350000, // ZettaFLOPs (10^21 FLOPs per flagship run; 100k ZF = 1e26 FLOP regulatory floor)
  velocityIndex: 3.0,        // Lab-wide Human-Years of R&D output per calendar day (METR ~2x lab acceleration)
  alignmentDrift: 4.0,       // Derived empirically from SQLite signal_memory
  swarmProliferation: 30,    // % of frontier R&D workflows led by multi-agent swarms
};

let db: Database;

function persistDb() {
  if (!db) return;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!DB_PATH.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Database path escapes data directory');
  }
  const binaryArray = db.export();
  fs.writeFileSync(DB_PATH, Buffer.from(binaryArray));
}

async function initDatabase() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const SQL = await initSqlJs();
  if (fs.existsSync(DB_PATH)) {
    const fileBuffer = fs.readFileSync(DB_PATH);
    db = new SQL.Database(fileBuffer);
  } else {
    db = new SQL.Database();
  }

  db.run(`
    CREATE TABLE IF NOT EXISTS cves (
      cve_id TEXT PRIMARY KEY,
      source TEXT NOT NULL,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      cvss_score REAL NOT NULL,
      published_date TEXT NOT NULL,
      description TEXT NOT NULL,
      affected_systems TEXT NOT NULL,
      remediation TEXT NOT NULL,
      status TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS feed_cache (
      feed_key TEXT PRIMARY KEY,
      payload TEXT NOT NULL,
      synced_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS interpretability_runs (
      id TEXT PRIMARY KEY,
      model TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      prompt TEXT NOT NULL,
      avg_entropy REAL NOT NULL,
      token_count INTEGER NOT NULL,
      refusal_rate REAL NOT NULL,
      consistency_score REAL NOT NULL,
      diagnostic_notes TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS system_scans (
      id TEXT PRIMARY KEY,
      scanned_at TEXT NOT NULL,
      platform TEXT NOT NULL,
      dpkg_count INTEGER NOT NULL,
      open_ports_json TEXT NOT NULL,
      ollama_exposure TEXT NOT NULL,
      findings_json TEXT NOT NULL,
      summary TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS pdoom_history (
      id TEXT PRIMARY KEY,
      calculated_at TEXT NOT NULL,
      probability REAL NOT NULL,
      threshold_margin REAL NOT NULL,
      autonomy_factor REAL NOT NULL,
      targeting_factor REAL NOT NULL,
      dilution_factor REAL NOT NULL,
      penalty_factor REAL NOT NULL,
      inputs_json TEXT NOT NULL,
      ollama_rationale TEXT NOT NULL,
      avg_entropy REAL NOT NULL,
      interpretability_json TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS app_state (
      state_key TEXT PRIMARY KEY,
      state_value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS signal_memory (
      item_key TEXT PRIMARY KEY,
      source_type TEXT NOT NULL,
      title TEXT NOT NULL,
      published_at TEXT NOT NULL,
      observed_at TEXT NOT NULL,
      autonomy_score REAL NOT NULL,
      targeting_score REAL NOT NULL,
      dilution_score REAL NOT NULL,
      penalty_score REAL NOT NULL,
      drift_contribution REAL NOT NULL,
      classifier_mode TEXT NOT NULL,
      rationale_note TEXT NOT NULL,
      url TEXT NOT NULL
    );
  `);

  persistDb();
}

function queryAll<T = Record<string, unknown>>(sql: string, params: unknown[] = []): T[] {
  const stmt = db.prepare(sql);
  stmt.bind(params as (string | number | Uint8Array | null)[]);
  const rows: T[] = [];
  while (stmt.step()) {
    rows.push(stmt.getAsObject() as T);
  }
  stmt.free();
  return rows;
}

function runStmt(sql: string, params: unknown[] = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params as (string | number | Uint8Array | null)[]);
  stmt.step();
  stmt.free();
}

function getAppState<T>(key: string, fallback: T): T {
  const rows = queryAll<{ state_value: string }>(
    'SELECT state_value FROM app_state WHERE state_key = ?',
    [key]
  );
  if (rows.length === 0) return fallback;
  try {
    return JSON.parse(rows[0].state_value) as T;
  } catch {
    return fallback;
  }
}

function setAppState(key: string, value: unknown) {
  runStmt('INSERT OR REPLACE INTO app_state (state_key, state_value) VALUES (?, ?)', [
    key,
    JSON.stringify(value),
  ]);
  persistDb();
}

function checkTorPort(host = '127.0.0.1', port = 9050): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    socket.setTimeout(800);
    socket.once('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.once('timeout', () => {
      socket.destroy();
      resolve(false);
    });
    socket.once('error', () => {
      socket.destroy();
      resolve(false);
    });
    socket.connect(port, host);
  });
}

const MAX_FETCH_BYTES = 8 * 1024 * 1024;

function fetchAllowlistedUrl(
  rawUrl: string,
  useTor: boolean,
  redirectsLeft = 3,
  extraHeaders: Record<string, string> = {}
): Promise<string> {
  return new Promise((resolve, reject) => {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return reject(new Error('Invalid URL'));
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return reject(new Error('Disallowed protocol'));
    }
    if (!ALLOWED_HOSTS.has(parsed.hostname.toLowerCase())) {
      return reject(new Error(`Host not in allowlist: ${parsed.hostname}`));
    }

    const agent = useTor
      ? new SocksProxyAgent('socks5h://127.0.0.1:9050')
      : undefined;

    const lib = parsed.protocol === 'https:' ? https : http;
    const req = lib.request(
      parsed,
      {
        method: 'GET',
        agent,
        timeout: 18000,
        headers: {
          'User-Agent':
            'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0',
          Accept: 'application/json, application/xml, text/xml, text/csv, */*',
          'Accept-Language': 'en-US,en;q=0.9',
          ...extraHeaders,
        },
      },
      (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400 && res.headers.location && redirectsLeft > 0) {
          const safeNext = sanitizeHttpsUrl(new URL(res.headers.location, parsed).toString());
          res.resume();
          if (!safeNext) {
            return reject(new Error('Blocked unsafe redirect target'));
          }
          return resolve(
            fetchAllowlistedUrl(safeNext, useTor, redirectsLeft - 1, extraHeaders)
          );
        }
        if (status < 200 || status >= 300) {
          res.resume();
          return reject(new Error(`HTTP ${status} from ${parsed.hostname}`));
        }
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk) => {
          const buf = Buffer.from(chunk);
          totalBytes += buf.length;
          if (totalBytes > MAX_FETCH_BYTES) {
            res.destroy();
            req.destroy(new Error(`Response from ${parsed.hostname} exceeded 8MB limit`));
            return;
          }
          chunks.push(buf);
        });
        res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Timeout contacting ${parsed.hostname}`));
    });
    req.on('error', (err) => reject(err));
    req.end();
  });
}

function decodeXmlEntities(str: string): string {
  return str
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function sanitizeHttpsUrl(url: string): string {
  try {
    const parsed = new URL(url.trim());
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
  } catch {
    // fallback
  }
  return '';
}

async function syncCisaKev(useTor: boolean): Promise<number> {
  const raw = await fetchAllowlistedUrl(
    'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    useTor
  );
  const data = JSON.parse(raw);
  const vulns: any[] = Array.isArray(data.vulnerabilities) ? data.vulnerabilities : [];
  const sorted = [...vulns]
    .sort((a, b) => String(b.dateAdded || '').localeCompare(String(a.dateAdded || '')))
    .slice(0, 35);

  const now = new Date().toISOString();
  for (const v of sorted) {
    const cveId = String(v.cveID || '').trim();
    if (!cveId) continue;
    const isRansomware = v.knownRansomwareCampaignUse === 'Known';
    const existing = queryAll<{ status: string }>(
      'SELECT status FROM cves WHERE cve_id = ?',
      [cveId]
    );
    const status = existing.length > 0 ? existing[0].status : 'UNPATCHED';

    runStmt(
      `INSERT OR REPLACE INTO cves
       (cve_id, source, title, severity, cvss_score, published_date, description, affected_systems, remediation, status, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        cveId,
        'CISA_KEV',
        String(v.vulnerabilityName || cveId),
        isRansomware ? 'CRITICAL' : 'HIGH',
        isRansomware ? 9.1 : 7.8,
        String(v.dateAdded || ''),
        String(v.shortDescription || ''),
        JSON.stringify([`${v.vendorProject || 'Vendor'} ${v.product || ''}`.trim()]),
        String(v.requiredAction || 'Apply vendor mitigation per CISA KEV directive.'),
        status,
        now,
      ]
    );
  }
  persistDb();
  return sorted.length;
}

async function syncNvdCves(useTor: boolean, keyword?: string): Promise<number> {
  const cleanKw = keyword ? keyword.replace(/[^a-zA-Z0-9._\-\s]/g, '').trim() : '';
  const endIso = new Date().toISOString();
  const startIso = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
  const url = cleanKw
    ? `https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=25&keywordSearch=${encodeURIComponent(cleanKw)}`
    : `https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=25&lastModStartDate=${encodeURIComponent(startIso)}&lastModEndDate=${encodeURIComponent(endIso)}`;

  let raw: string;
  try {
    raw = await fetchAllowlistedUrl(url, useTor);
  } catch {
    raw = await fetchAllowlistedUrl(
      'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=25',
      useTor
    );
  }
  const data = JSON.parse(raw);
  const items: any[] = Array.isArray(data.vulnerabilities) ? data.vulnerabilities : [];
  const now = new Date().toISOString();
  let count = 0;

  for (const entry of items) {
    const cve = entry?.cve;
    if (!cve?.id) continue;
    const cveId = String(cve.id);
    const descObj = Array.isArray(cve.descriptions)
      ? cve.descriptions.find((d: any) => d.lang === 'en') || cve.descriptions[0]
      : null;
    const description = String(descObj?.value || 'No description provided by NVD.');

    const metrics = cve.metrics || {};
    const cvssMetric =
      metrics.cvssMetricV31?.[0] ||
      metrics.cvssMetricV30?.[0] ||
      metrics.cvssMetricV40?.[0] ||
      metrics.cvssMetricV2?.[0];

    const cvssScore = Number(cvssMetric?.cvssData?.baseScore ?? 5.0);
    const baseSeverity = String(
      cvssMetric?.cvssData?.baseSeverity ||
        cvssMetric?.baseSeverity ||
        (cvssScore >= 9 ? 'CRITICAL' : cvssScore >= 7 ? 'HIGH' : cvssScore >= 4 ? 'MEDIUM' : 'LOW')
    ).toUpperCase();

    const severity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(baseSeverity)
      ? baseSeverity
      : 'MEDIUM';

    const publishedDate = String(cve.published || '').slice(0, 10) || now.slice(0, 10);
    const title = description.length > 96 ? `${description.slice(0, 93)}...` : description;

    const existing = queryAll<{ status: string }>(
      'SELECT status FROM cves WHERE cve_id = ?',
      [cveId]
    );
    const status = existing.length > 0 ? existing[0].status : 'WATCHING';

    runStmt(
      `INSERT OR REPLACE INTO cves
       (cve_id, source, title, severity, cvss_score, published_date, description, affected_systems, remediation, status, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        cveId,
        'NVD',
        title,
        severity,
        cvssScore,
        publishedDate,
        description,
        JSON.stringify([String(cve.sourceIdentifier || 'NVD')]),
        `Inspect vendor advisory and references at https://nvd.nist.gov/vuln/detail/${cveId}`,
        status,
        now,
      ]
    );
    count++;
  }
  persistDb();
  return count;
}

async function syncArxiv(useTor: boolean): Promise<number> {
  const url =
    'https://export.arxiv.org/api/query?search_query=cat:cs.CR+OR+cat:cs.AI+OR+cat:cs.CY&sortBy=submittedDate&sortOrder=descending&max_results=20';
  const xml = await fetchAllowlistedUrl(url, useTor);
  const entryMatches = xml.match(/<entry>([\s\S]*?)<\/entry>/g) || [];
  const papers = entryMatches.map((block, idx) => {
    const idRaw = block.match(/<id>([\s\S]*?)<\/id>/)?.[1] || '';
    const titleRaw = block.match(/<title>([\s\S]*?)<\/title>/)?.[1] || '';
    const summaryRaw = block.match(/<summary>([\s\S]*?)<\/summary>/)?.[1] || '';
    const publishedRaw = block.match(/<published>([\s\S]*?)<\/published>/)?.[1] || '';
    const authorMatches = [
      ...block.matchAll(/<author>[\s\S]*?<name>([\s\S]*?)<\/name>[\s\S]*?<\/author>/g),
    ];
    const authors = authorMatches.map((m) => decodeXmlEntities(m[1])).slice(0, 3).join(', ');
    const title = decodeXmlEntities(titleRaw);
    const summary = decodeXmlEntities(summaryRaw);
    const lower = `${title} ${summary}`.toLowerCase();
    const relevance =
      lower.includes('alignment') ||
      lower.includes('interpretability') ||
      lower.includes('self-rewrit') ||
      lower.includes('coevolution') ||
      lower.includes('refusal') ||
      lower.includes('guardrail') ||
      lower.includes('decept') ||
      lower.includes('vulnerability')
        ? 'HIGH'
        : 'STANDARD';

    return {
      id: `arxiv-${idx}-${idRaw.split('/').pop() || idx}`,
      title,
      authors: authors || 'arXiv Authors',
      date: publishedRaw.slice(0, 10),
      summary,
      alignmentRelevance: relevance,
      url: sanitizeHttpsUrl(idRaw.replace('http://', 'https://')),
    };
  });

  runStmt(
    `INSERT OR REPLACE INTO feed_cache (feed_key, payload, synced_at) VALUES (?, ?, ?)`,
    ['research', JSON.stringify(papers), new Date().toISOString()]
  );
  persistDb();
  return papers.length;
}

async function syncNews(useTor: boolean): Promise<number> {
  const articles: any[] = [];

  try {
    const hnQuery = encodeURIComponent(
      'CVE OR cybersecurity OR "AI safety" OR "AI alignment" OR "AI regulation" OR "frontier AI" OR "model refusal"'
    );
    const hnRaw = await fetchAllowlistedUrl(
      `https://hn.algolia.com/api/v1/search_by_date?query=${hnQuery}&tags=story&hitsPerPage=16`,
      useTor
    );
    const hnData = JSON.parse(hnRaw);
    const hits = Array.isArray(hnData.hits) ? hnData.hits : [];
    for (const h of hits) {
      if (!h.title) continue;
      articles.push({
        id: `hn-${h.objectID}`,
        headline: String(h.title),
        source: 'Hacker News',
        timestamp: String(h.created_at || '').slice(0, 16).replace('T', ' '),
        category: /ai|llm|model|alignment|safety|refusal|guardrail|regulat/i.test(String(h.title))
          ? 'AI Governance & Risk'
          : 'Security Wire',
        url: sanitizeHttpsUrl(h.url || `https://news.ycombinator.com/item?id=${h.objectID}`),
      });
    }
  } catch {
    // Continue to CISA RSS
  }

  try {
    const cisaXml = await fetchAllowlistedUrl(
      'https://www.cisa.gov/cybersecurity-advisories/all.xml',
      useTor
    );
    const items = cisaXml.match(/<item>([\s\S]*?)<\/item>/g) || [];
    for (const item of items.slice(0, 6)) {
      const title = decodeXmlEntities(item.match(/<title>([\s\S]*?)<\/title>/)?.[1] || '');
      const link = sanitizeHttpsUrl(
        decodeXmlEntities(item.match(/<link>([\s\S]*?)<\/link>/)?.[1] || '')
      );
      const pubDate = decodeXmlEntities(
        item.match(/<pubDate>([\s\S]*?)<\/pubDate>/)?.[1] || ''
      );
      if (!title) continue;
      articles.unshift({
        id: `cisa-${Buffer.from(title).toString('base64').slice(0, 12)}`,
        headline: title,
        source: 'CISA Advisory',
        timestamp: pubDate ? new Date(pubDate).toISOString().slice(0, 16).replace('T', ' ') : '',
        category: 'Advisory',
        url: link,
      });
    }
  } catch {
    // Ignore secondary RSS error
  }

  runStmt(
    `INSERT OR REPLACE INTO feed_cache (feed_key, payload, synced_at) VALUES (?, ?, ?)`,
    ['news', JSON.stringify(articles.slice(0, 20)), new Date().toISOString()]
  );
  persistDb();
  return articles.length;
}

function formatYyyymmdd(date: Date): string {
  return date.toISOString().slice(0, 10).replace(/-/g, '');
}

async function fetchSingleTicker(
  t: { symbol: string; name: string; category: string },
  useTor: boolean
): Promise<any> {
  const errors: string[] = [];

  // Provider 1: Yahoo Finance v8 Chart (query2 & query1)
  for (const host of ['query2.finance.yahoo.com', 'query1.finance.yahoo.com']) {
    try {
      const raw = await fetchAllowlistedUrl(
        `https://${host}/v8/finance/chart/${t.symbol}?range=5d&interval=1d`,
        useTor,
        3,
        { Accept: 'application/json' }
      );
      const json = JSON.parse(raw);
      const result = json?.chart?.result?.[0];
      const meta = result?.meta;
      const closes: number[] = (result?.indicators?.quote?.[0]?.close || []).filter(
        (n: unknown) => typeof n === 'number' && Number.isFinite(n)
      );
      const price = Number(meta?.regularMarketPrice ?? closes[closes.length - 1] ?? 0);
      const prevClose = Number(
        meta?.chartPreviousClose ??
          meta?.previousClose ??
          (closes.length >= 2 ? closes[closes.length - 2] : price)
      );
      if (price > 0) {
        const change = price - prevClose;
        const changePercent = prevClose ? (change / prevClose) * 100 : 0;
        return {
          ticker: t.symbol,
          name: t.name,
          price,
          change,
          changePercent,
          category: t.category,
          history: closes.length > 1 ? closes : [prevClose, price],
        };
      }
    } catch (err) {
      errors.push(`${host}: ${err instanceof Error ? err.message : 'failed'}`);
    }
  }

  // Provider 2: Nasdaq Quote API
  try {
    const raw = await fetchAllowlistedUrl(
      `https://api.nasdaq.com/api/quote/${t.symbol}/info?assetclass=stocks`,
      useTor,
      3,
      {
        Accept: 'application/json, text/plain, */*',
        Origin: 'https://www.nasdaq.com',
        Referer: 'https://www.nasdaq.com/',
      }
    );
    const json = JSON.parse(raw);
    const primary = json?.data?.primaryData;
    const price = Number(String(primary?.lastSalePrice || '').replace(/[^0-9.-]/g, ''));
    const change = Number(String(primary?.netChange || '').replace(/[^0-9.-]/g, ''));
    const pct = Number(String(primary?.percentageChange || '').replace(/[^0-9.-]/g, ''));
    if (Number.isFinite(price) && price > 0) {
      return {
        ticker: t.symbol,
        name: t.name,
        price,
        change: Number.isFinite(change) ? change : 0,
        changePercent: Number.isFinite(pct) ? pct : 0,
        category: t.category,
        history: [price - (Number.isFinite(change) ? change : 0), price],
      };
    }
  } catch (err) {
    errors.push(`nasdaq: ${err instanceof Error ? err.message : 'failed'}`);
  }

  // Provider 3: Stooq Daily Historical CSV (works on weekends/after-hours too)
  try {
    const endDate = new Date();
    const startDate = new Date(endDate.getTime() - 14 * 24 * 60 * 60 * 1000);
    const csv = await fetchAllowlistedUrl(
      `https://stooq.com/q/d/l/?s=${t.symbol.toLowerCase()}.us&d1=${formatYyyymmdd(startDate)}&d2=${formatYyyymmdd(endDate)}&i=d`,
      useTor
    );
    const lines = csv
      .trim()
      .split('\n')
      .filter((l) => l && !l.startsWith('Date'));
    const closes = lines
      .map((line) => Number(line.split(',')[4]))
      .filter((n) => Number.isFinite(n) && n > 0);
    if (closes.length >= 1) {
      const latest = closes[closes.length - 1];
      const prev = closes.length >= 2 ? closes[closes.length - 2] : latest;
      const change = latest - prev;
      const changePercent = prev > 0 ? (change / prev) * 100 : 0;
      return {
        ticker: t.symbol,
        name: t.name,
        price: latest,
        change,
        changePercent,
        category: t.category,
        history: closes.slice(-5),
      };
    }
  } catch (err) {
    errors.push(`stooq: ${err instanceof Error ? err.message : 'failed'}`);
  }

  throw new Error(`${t.symbol} failed (${errors.join('; ')})`);
}

async function syncStocks(): Promise<number> {
  const tickers = [
    { symbol: 'CRWD', name: 'CrowdStrike', category: 'Endpoint' },
    { symbol: 'PANW', name: 'Palo Alto Networks', category: 'Network' },
    { symbol: 'NET', name: 'Cloudflare', category: 'Edge/WAF' },
    { symbol: 'NVDA', name: 'NVIDIA', category: 'Compute' },
    { symbol: 'PLTR', name: 'Palantir', category: 'Defense AI' },
  ];

  // Always fetch public stock quotes via direct HTTPS (never Tor exit nodes)
  // to avoid Tor 429/403 blocks while keeping zero fabricated prices.
  const settled = await Promise.allSettled(
    tickers.map((t) => fetchSingleTicker(t, false))
  );

  const results: any[] = [];
  const failureNotes: string[] = [];
  const successfulSymbols = new Set<string>();
  for (let i = 0; i < settled.length; i++) {
    const s = settled[i];
    if (s.status === 'fulfilled') {
      results.push(s.value);
      successfulSymbols.add(tickers[i].symbol);
    } else {
      failureNotes.push(s.reason instanceof Error ? s.reason.message : 'Quote failed');
    }
  }

  if (results.length < tickers.length) {
    const rows = queryAll<{ payload: string }>(
      `SELECT payload FROM feed_cache WHERE feed_key = 'stocks'`
    );
    const existingCache = rows[0];
    const cachedMap = new Map<string, any>();
    if (existingCache?.payload) {
      try {
        const parsed = JSON.parse(existingCache.payload);
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            if (item?.ticker && Number(item?.price) > 0) {
              cachedMap.set(item.ticker, item);
            }
          }
        }
      } catch {
        // Ignore malformed cache
      }
    }

    for (const t of tickers) {
      if (!successfulSymbols.has(t.symbol) && cachedMap.has(t.symbol)) {
        results.push(cachedMap.get(t.symbol));
      }
    }
  }

  if (results.length === 0) {
    throw new Error(failureNotes[0] || 'All equity quote providers failed');
  }

  runStmt(
    `INSERT OR REPLACE INTO feed_cache (feed_key, payload, synced_at) VALUES (?, ?, ?)`,
    ['stocks', JSON.stringify(results), new Date().toISOString()]
  );
  persistDb();
  return results.length;
}

// --- Local Ubuntu System Vulnerability Scanner ---

function parseProcNetTcp(filePath: string, isIpv6: boolean): { port: number; address: string; exposed: boolean }[] {
  if (!fs.existsSync(filePath)) return [];
  const content = fs.readFileSync(filePath, 'utf8');
  const lines = content.split('\n').slice(1);
  const listeners: { port: number; address: string; exposed: boolean }[] = [];
  const seen = new Set<string>();

  for (const line of lines) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 4) continue;
    const localAddr = cols[1];
    const state = cols[3];
    // 0A = TCP_LISTEN
    if (state !== '0A') continue;

    const [ipHex, portHex] = localAddr.split(':');
    const port = parseInt(portHex, 16);
    if (!Number.isFinite(port) || port <= 0) continue;

    let address = 'unknown';
    let exposed = false;
    if (!isIpv6 && ipHex.length === 8) {
      const b1 = parseInt(ipHex.slice(6, 8), 16);
      const b2 = parseInt(ipHex.slice(4, 6), 16);
      const b3 = parseInt(ipHex.slice(2, 4), 16);
      const b4 = parseInt(ipHex.slice(0, 2), 16);
      address = `${b1}.${b2}.${b3}.${b4}`;
      exposed = address !== '127.0.0.1' && address !== '127.0.0.53';
    } else if (isIpv6) {
      const isLoopback = ipHex === '00000000000000000000000001000000' || ipHex === '00000000000000000000000000000001';
      address = isLoopback ? '::1' : '::';
      exposed = !isLoopback;
    }

    const key = `${address}:${port}`;
    if (!seen.has(key)) {
      seen.add(key);
      listeners.push({ port, address, exposed });
    }
  }
  return listeners;
}

function parseDpkgStatus(): { name: string; version: string }[] {
  const dpkgPath = '/var/lib/dpkg/status';
  if (!fs.existsSync(dpkgPath)) return [];
  const raw = fs.readFileSync(dpkgPath, 'utf8');
  const blocks = raw.split(/\n\n+/);
  const packages: { name: string; version: string }[] = [];

  for (const block of blocks) {
    if (!block.includes('Status: install ok installed')) continue;
    const pkgMatch = block.match(/^Package:\s*(.+)$/m);
    const verMatch = block.match(/^Version:\s*(.+)$/m);
    if (pkgMatch && verMatch) {
      packages.push({
        name: pkgMatch[1].trim().toLowerCase(),
        version: verMatch[1].trim(),
      });
    }
  }
  return packages;
}

const PORT_LABELS: Record<number, string> = {
  22: 'SSH',
  80: 'HTTP',
  443: 'HTTPS',
  3000: 'Sentinel UI',
  3001: 'Sentinel UI Alt',
  5353: 'mDNS / Avahi',
  9050: 'Tor SOCKS5',
  11434: 'Ollama API',
};

const WATCHED_PACKAGE_PREFIXES = [
  'openssl',
  'openssh',
  'sudo',
  'curl',
  'tor',
  'systemd',
  'python3',
  'nodejs',
  'sqlite',
  'nginx',
  'linux-image',
  'libc6',
  'zlib',
  'git',
  'gnupg',
  'docker',
];

function runLocalSystemScan() {
  const scannedAt = new Date().toISOString();
  const id = `scan-${Date.now()}`;
  const packages = parseDpkgStatus();

  // If not on Debian/Ubuntu dpkg host, fall back to package.json dependencies
  let scanSourceLabel = `Ubuntu dpkg (${packages.length} packages)`;
  const packageList = [...packages];
  if (packageList.length === 0) {
    try {
      const pkgJson = JSON.parse(
        fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8')
      );
      const deps = { ...(pkgJson.dependencies || {}), ...(pkgJson.devDependencies || {}) };
      for (const [name, version] of Object.entries(deps)) {
        packageList.push({ name: name.toLowerCase(), version: String(version) });
      }
      scanSourceLabel = `Node manifest (${packageList.length} packages)`;
    } catch {
      scanSourceLabel = 'Host procfs';
    }
  }

  const tcp4 = parseProcNetTcp('/proc/net/tcp', false);
  const tcp6 = parseProcNetTcp('/proc/net/tcp6', true);
  const openPorts = [...tcp4, ...tcp6]
    .sort((a, b) => a.port - b.port)
    .map((p) => ({
      ...p,
      label: PORT_LABELS[p.port] || 'TCP Service',
    }));

  // Evaluate Ollama listening state
  const ollamaPorts = openPorts.filter((p) => p.port === 11434);
  let ollamaExposure: 'LOOPBACK_ONLY' | 'EXPOSED_ALL_INTERFACES' | 'NOT_LISTENING' = 'NOT_LISTENING';
  if (ollamaPorts.some((p) => p.exposed)) {
    ollamaExposure = 'EXPOSED_ALL_INTERFACES';
  } else if (ollamaPorts.length > 0) {
    ollamaExposure = 'LOOPBACK_ONLY';
  }

  const findings: any[] = [];

  if (ollamaExposure === 'EXPOSED_ALL_INTERFACES') {
    findings.push({
      id: 'finding-ollama-exposed',
      type: 'OLLAMA_CONFIG',
      severity: 'CRITICAL',
      subject: 'Ollama API (:11434)',
      detail: 'Ollama is listening on a non-loopback interface (0.0.0.0 or ::), exposing local inference to your LAN.',
      recommendedFix:
        'Bind Ollama strictly to 127.0.0.1:11434 via systemd override (OLLAMA_HOST=127.0.0.1:11434) and restart ollama.',
    });
  }

  for (const p of openPorts) {
    if (p.exposed && p.port !== 11434) {
      findings.push({
        id: `finding-port-${p.port}-${p.address}`,
        type: 'EXPOSED_PORT',
        severity: p.port === 22 || p.port === 3000 ? 'MEDIUM' : 'HIGH',
        subject: `Port ${p.port} (${p.label})`,
        detail: `Listening on non-loopback address ${p.address}:${p.port}.`,
        recommendedFix:
          p.port === 3000
            ? 'Run Sentinel with HOST=127.0.0.1 npm run dev or block external access with: sudo ufw deny 3000/tcp'
            : `Restrict external access with: sudo ufw deny ${p.port}/tcp`,
      });
    }
  }

  // Cross-reference watched local packages against unpatched/watching CVEs in SQLite
  const activeCves = queryAll<any>(
    "SELECT cve_id, title, severity, cvss_score, description, affected_systems, remediation, status FROM cves WHERE status != 'PATCHED' ORDER BY cvss_score DESC"
  );

  const matchedPairs = new Set<string>();
  for (const pkg of packageList) {
    const basePkg = pkg.name.replace(/:amd64$|:arm64$/, '');
    const matchedPrefix = WATCHED_PACKAGE_PREFIXES.find((pref) =>
      basePkg === pref || basePkg.startsWith(`${pref}-`) || basePkg.startsWith(pref)
    );
    if (!matchedPrefix) continue;

    for (const cve of activeCves) {
      const haystack = `${cve.title} ${cve.description} ${cve.affected_systems}`.toLowerCase();
      const regex = new RegExp(`\\b${matchedPrefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i');
      if (regex.test(haystack)) {
        const pairKey = `${matchedPrefix}:${cve.cve_id}`;
        if (matchedPairs.has(pairKey)) continue;
        matchedPairs.add(pairKey);

        findings.push({
          id: `finding-cve-${pairKey}`,
          type: 'CVE_MATCH',
          severity: cve.severity,
          subject: `${pkg.name} (${pkg.version})`,
          matchedCveId: cve.cve_id,
          detail: `Installed package "${pkg.name}" matches keywords in ${cve.cve_id} (CVSS ${Number(cve.cvss_score).toFixed(1)}): ${cve.title}`,
          recommendedFix: `sudo apt update && sudo apt install --only-upgrade ${basePkg}  # ${cve.remediation}`,
        });
        if (findings.length >= 25) break;
      }
    }
    if (findings.length >= 25) break;
  }

  const summary = `${scanSourceLabel} · ${openPorts.length} listening ports · ${findings.length} flagged items`;

  runStmt(
    `INSERT INTO system_scans
     (id, scanned_at, platform, dpkg_count, open_ports_json, ollama_exposure, findings_json, summary)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      scannedAt,
      `${process.platform} (${process.arch})`,
      packageList.length,
      JSON.stringify(openPorts),
      ollamaExposure,
      JSON.stringify(findings),
      summary,
    ]
  );
  persistDb();

  return {
    id,
    scannedAt,
    platform: `${process.platform} (${process.arch})`,
    dpkgCount: packageList.length,
    openPorts,
    ollamaExposure,
    findings,
    summary,
  };
}

function getLatestSystemScan() {
  const rows = queryAll<any>(
    'SELECT * FROM system_scans ORDER BY scanned_at DESC LIMIT 1'
  );
  if (rows.length === 0) return null;
  const r = rows[0];
  return {
    id: r.id,
    scannedAt: r.scanned_at,
    platform: r.platform,
    dpkgCount: Number(r.dpkg_count),
    openPorts: JSON.parse(r.open_ports_json || '[]'),
    ollamaExposure: r.ollama_exposure,
    findings: JSON.parse(r.findings_json || '[]'),
    summary: r.summary,
  };
}

// --- EvoScientist-Inspired Longitudinal Signal Memory & Empirical p(doom) ---

const HALF_LIFE_DAYS = 14;

function computeDecayWeight(isoDate: string, nowMs = Date.now()): number {
  const ts = Date.parse(isoDate);
  if (!Number.isFinite(ts)) return 0.5;
  const ageDays = Math.max(0, Math.min(120, (nowMs - ts) / (1000 * 60 * 60 * 24)));
  return Math.exp((-Math.LN2 * ageDays) / HALF_LIFE_DAYS);
}

function scoreKeywordHits(text: string, terms: RegExp[]): number {
  let hits = 0;
  for (const re of terms) {
    if (re.test(text)) hits++;
  }
  return hits;
}

const AUTONOMY_TERMS = [
  /autonom(ous|y)/i,
  /agentic|multi-agent|ai agent/i,
  /recursive self-improv|\brsi\b|self-rewrit/i,
  /tool[- ]use|code execution|computer use/i,
  /frontier model|reasoning model|scaling law/i,
  /self-replicat|compute cluster/i,
];

const TARGETING_DRIFT_TERMS = [
  /decept(ive|ion)|schem(e|ing)/i,
  /alignment[- ]?fak/i,
  /sycophancy|sandbagging/i,
  /reward[- ]?hack|specification gam/i,
  /misalign|goal drift|oversight evasion/i,
  /sleeper agent|backdoor|poisoning/i,
];

const DILUTION_EXPOSURE_TERMS = [
  /\bcve-\d{4}/i,
  /zero-?day|0day|exploit/i,
  /ransomware|\brce\b|remote code/i,
  /privilege escalat|botnet|worm/i,
  /supply[- ]?chain|exposed|breach|malware/i,
];

const CONTROL_PENALTY_TERMS = [
  /refusal|over-refusal|helpful-only/i,
  /censorship|censor(ed|ing)?|de-?bias/i,
  /guardrail|safety filter|content moderat/i,
  /lobotom(y|iz)|alignment tax|\brlhf\b/i,
  /export control|compute cap|ai regulat|licensing/i,
  /watermark|kill[- ]?switch|safety mandate|frontier control/i,
];

function extractSignalsFromText(
  text: string,
  sourceType: 'arxiv' | 'news' | 'cve' | 'system_scan',
  severityHint = ''
) {
  const autoHits = scoreKeywordHits(text, AUTONOMY_TERMS);
  const targHits = scoreKeywordHits(text, TARGETING_DRIFT_TERMS);
  const diluHits = scoreKeywordHits(text, DILUTION_EXPOSURE_TERMS);
  const penHits = scoreKeywordHits(text, CONTROL_PENALTY_TERMS);

  let autonomyScore = Math.min(100, autoHits * 26);
  let targetingScore = Math.min(100, targHits * 28);
  let dilutionScore = Math.min(100, diluHits * 24);
  let penaltyScore = Math.min(100, penHits * 28);

  if (sourceType === 'cve') {
    const base =
      severityHint === 'CRITICAL'
        ? 85
        : severityHint === 'HIGH'
        ? 62
        : severityHint === 'MEDIUM'
        ? 38
        : 20;
    dilutionScore = Math.max(dilutionScore, base);
  } else if (sourceType === 'system_scan') {
    const base =
      severityHint === 'CRITICAL' ? 88 : severityHint === 'HIGH' ? 68 : 42;
    dilutionScore = Math.max(dilutionScore, base);
  }

  const driftContribution = Math.min(
    100,
    Number((targetingScore * 0.7 + autonomyScore * 0.2 + penaltyScore * 0.1).toFixed(1))
  );

  const tags: string[] = [];
  if (autonomyScore >= 20) tags.push(`autonomy(${autonomyScore})`);
  if (targetingScore >= 20) tags.push(`targeting/drift(${targetingScore})`);
  if (dilutionScore >= 20) tags.push(`dilution(${dilutionScore})`);
  if (penaltyScore >= 20) tags.push(`control-penalty(${penaltyScore})`);

  return {
    autonomyScore,
    targetingScore,
    dilutionScore,
    penaltyScore,
    driftContribution,
    rationaleNote: tags.length > 0 ? tags.join(' · ') : 'baseline ecosystem observation',
  };
}

function upsertMemorySignal(entry: {
  itemKey: string;
  sourceType: 'arxiv' | 'news' | 'cve' | 'system_scan';
  title: string;
  publishedAt: string;
  autonomyScore: number;
  targetingScore: number;
  dilutionScore: number;
  penaltyScore: number;
  driftContribution: number;
  rationaleNote: string;
  url: string;
}) {
  // Preserve manual/Ollama-refined classifications across routine deterministic syncs
  const existing = queryAll<{ classifier_mode: string }>(
    'SELECT classifier_mode FROM signal_memory WHERE item_key = ?',
    [entry.itemKey]
  );
  if (existing.length > 0 && existing[0].classifier_mode === 'ollama') {
    return;
  }

  runStmt(
    `INSERT OR REPLACE INTO signal_memory
     (item_key, source_type, title, published_at, observed_at, autonomy_score, targeting_score, dilution_score, penalty_score, drift_contribution, classifier_mode, rationale_note, url)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      entry.itemKey,
      entry.sourceType,
      entry.title,
      entry.publishedAt,
      new Date().toISOString(),
      entry.autonomyScore,
      entry.targetingScore,
      entry.dilutionScore,
      entry.penaltyScore,
      entry.driftContribution,
      'deterministic',
      entry.rationaleNote,
      entry.url,
    ]
  );
}

function distillSignalsToMemory() {
  const nowIso = new Date().toISOString();

  // 1. arXiv papers
  const researchRows = queryAll<{ payload: string }>(
    "SELECT payload FROM feed_cache WHERE feed_key = 'research'"
  );
  if (researchRows.length > 0) {
    try {
      const papers: any[] = JSON.parse(researchRows[0].payload);
      for (const p of papers) {
        const key = `arxiv:${String(p.url || p.id || p.title).slice(0, 140)}`;
        const sig = extractSignalsFromText(`${p.title || ''} ${p.summary || ''}`, 'arxiv');
        upsertMemorySignal({
          itemKey: key,
          sourceType: 'arxiv',
          title: String(p.title || 'arXiv Paper'),
          publishedAt: String(p.date || nowIso.slice(0, 10)),
          ...sig,
          url: String(p.url || ''),
        });
      }
    } catch {
      // Ignore parse error
    }
  }

  // 2. Security & AI Risk News Wire
  const newsRows = queryAll<{ payload: string }>(
    "SELECT payload FROM feed_cache WHERE feed_key = 'news'"
  );
  if (newsRows.length > 0) {
    try {
      const articles: any[] = JSON.parse(newsRows[0].payload);
      for (const a of articles) {
        const key = `news:${String(a.id || a.url || a.headline).slice(0, 140)}`;
        const rawTs = String(a.timestamp || '').trim();
        const publishedAt = rawTs
          ? rawTs.replace(' ', 'T').slice(0, 10)
          : nowIso.slice(0, 10);
        const sig = extractSignalsFromText(`${a.headline || ''} ${a.category || ''}`, 'news');
        upsertMemorySignal({
          itemKey: key,
          sourceType: 'news',
          title: String(a.headline || 'News Item'),
          publishedAt,
          ...sig,
          url: String(a.url || ''),
        });
      }
    } catch {
      // Ignore parse error
    }
  }

  // 3. Unpatched/Watching CVEs
  const cves = queryAll<any>(
    "SELECT cve_id, title, severity, published_date, description FROM cves WHERE status != 'PATCHED' ORDER BY published_date DESC LIMIT 60"
  );
  for (const c of cves) {
    const sig = extractSignalsFromText(
      `${c.cve_id} ${c.title} ${c.description}`,
      'cve',
      String(c.severity || 'HIGH')
    );
    upsertMemorySignal({
      itemKey: `cve:${c.cve_id}`,
      sourceType: 'cve',
      title: `${c.cve_id}: ${String(c.title || '').slice(0, 110)}`,
      publishedAt: String(c.published_date || nowIso.slice(0, 10)).slice(0, 10),
      ...sig,
      url: `https://nvd.nist.gov/vuln/detail/${c.cve_id}`,
    });
  }

  // 4. Latest Ubuntu System Scan Findings
  const latestScan = getLatestSystemScan();
  if (latestScan && Array.isArray(latestScan.findings)) {
    for (const f of latestScan.findings) {
      const sig = extractSignalsFromText(
        `${f.subject} ${f.detail}`,
        'system_scan',
        String(f.severity || 'MEDIUM')
      );
      upsertMemorySignal({
        itemKey: `scan:${f.id}`,
        sourceType: 'system_scan',
        title: `${f.subject}: ${String(f.detail || '').slice(0, 96)}`,
        publishedAt: String(latestScan.scannedAt || nowIso).slice(0, 10),
        ...sig,
        url: '',
      });
    }
  }

  persistDb();
}

function getSignalMemoryEntries(limit = 80) {
  const nowMs = Date.now();
  const rows = queryAll<any>(
    'SELECT * FROM signal_memory ORDER BY published_at DESC, observed_at DESC LIMIT ?',
    [limit]
  );
  return rows.map((r) => {
    const pubDate = r.published_at || r.observed_at;
    return {
      itemKey: r.item_key,
      sourceType: r.source_type,
      title: r.title,
      publishedAt: r.published_at,
      observedAt: r.observed_at,
      autonomyScore: Number(r.autonomy_score),
      targetingScore: Number(r.targeting_score),
      dilutionScore: Number(r.dilution_score),
      penaltyScore: Number(r.penalty_score),
      driftContribution: Number(r.drift_contribution),
      decayWeight: Number(computeDecayWeight(pubDate, nowMs).toFixed(3)),
      classifierMode: r.classifier_mode === 'ollama' ? 'ollama' : 'deterministic',
      rationaleNote: r.rationale_note || '',
      url: r.url || '',
    };
  });
}

function ensureLate2026RsiCalibration(): boolean {
  const currentVer = getAppState<string>('rsi_calibration_version', '');
  const saved = getAppState('rsi_params', DEFAULT_RSI_PARAMS);
  if (
    currentVer !== RSI_CALIBRATION_VERSION ||
    !Number.isFinite(Number(saved.computeMultiplier)) ||
    Number(saved.computeMultiplier) < 1000
  ) {
    const migrated = {
      computeMultiplier: DEFAULT_RSI_PARAMS.computeMultiplier,
      velocityIndex: DEFAULT_RSI_PARAMS.velocityIndex,
      alignmentDrift: Number(saved.alignmentDrift) || DEFAULT_RSI_PARAMS.alignmentDrift,
      swarmProliferation: DEFAULT_RSI_PARAMS.swarmProliferation,
    };
    setAppState('rsi_params', migrated);
    setAppState('rsi_calibration_version', RSI_CALIBRATION_VERSION);
    return true;
  }
  return false;
}

function calculateAndSavePDoom(overrideRsiParams?: any) {
  // Always ensure memory log reflects latest SQLite CVEs/news/papers/host scans
  distillSignalsToMemory();

  const savedRsi = getAppState('rsi_params', DEFAULT_RSI_PARAMS);
  const clampCompute = (v: unknown) =>
    Math.min(100_000_000, Math.max(1000, Math.round(Number(v) || DEFAULT_RSI_PARAMS.computeMultiplier)));
  const clampVelocity = (v: unknown) =>
    Math.min(100, Math.max(0.1, Number(Number(v || DEFAULT_RSI_PARAMS.velocityIndex).toFixed(2))));
  const clampSwarm = (v: unknown) =>
    Math.min(100, Math.max(0, Number(v ?? DEFAULT_RSI_PARAMS.swarmProliferation)));

  const rsiParams = overrideRsiParams
    ? {
        computeMultiplier: clampCompute(overrideRsiParams.computeMultiplier ?? savedRsi.computeMultiplier),
        velocityIndex: clampVelocity(overrideRsiParams.velocityIndex ?? savedRsi.velocityIndex),
        alignmentDrift: savedRsi.alignmentDrift,
        swarmProliferation: clampSwarm(overrideRsiParams.swarmProliferation ?? savedRsi.swarmProliferation),
      }
    : {
        computeMultiplier: clampCompute(savedRsi.computeMultiplier),
        velocityIndex: clampVelocity(savedRsi.velocityIndex),
        alignmentDrift: savedRsi.alignmentDrift,
        swarmProliferation: clampSwarm(savedRsi.swarmProliferation),
      };

  const critRow = queryAll<{ cnt: number }>(
    "SELECT COUNT(*) as cnt FROM cves WHERE severity = 'CRITICAL' AND status = 'UNPATCHED'"
  );
  const highRow = queryAll<{ cnt: number }>(
    "SELECT COUNT(*) as cnt FROM cves WHERE severity = 'HIGH' AND status = 'UNPATCHED'"
  );
  const totalRow = queryAll<{ cnt: number }>('SELECT COUNT(*) as cnt FROM cves');

  const latestScan = getLatestSystemScan();
  const systemFindingsCount = latestScan ? latestScan.findings.length : 0;
  const exposedPortsCount = latestScan
    ? latestScan.openPorts.filter((p: any) => p.exposed).length
    : 0;

  // Query all persisted longitudinal memory signals with 14-day exponential half-life
  const nowMs = Date.now();
  const allSignals = queryAll<any>('SELECT * FROM signal_memory');

  let weightSum = 0;
  let researchNewsWeightSum = 0;
  let autonomyWeightedMass = 0;
  let targetingWeightedMass = 0;
  let dilutionWeightedMass = 0;
  let penaltyWeightedMass = 0;
  let driftWeightedMass = 0;

  let recentDriftSum = 0;
  let recentDriftW = 0;
  let priorDriftSum = 0;
  let priorDriftW = 0;

  let earliestMs = nowMs;
  let autonomySignals = 0;
  let targetingSignals = 0;
  let dilutionSignals = 0;
  let controlPenaltySignals = 0;
  let newsThreatHits = 0;
  let arxivAlignmentPapers = 0;
  let ollamaClassifiedCount = 0;

  for (const s of allSignals) {
    const refDate = s.published_at || s.observed_at;
    const ts = Date.parse(refDate);
    const obsTs = Date.parse(s.observed_at || refDate);
    if (Number.isFinite(obsTs) && obsTs < earliestMs) earliestMs = obsTs;
    const ageDays = Number.isFinite(ts)
      ? Math.max(0, (nowMs - ts) / (1000 * 60 * 60 * 24))
      : 1;
    const w = computeDecayWeight(refDate, nowMs);

    const a = Number(s.autonomy_score) || 0;
    const t = Number(s.targeting_score) || 0;
    const d = Number(s.dilution_score) || 0;
    const p = Number(s.penalty_score) || 0;
    const dr = Number(s.drift_contribution) || 0;

    weightSum += w;
    dilutionWeightedMass += d * w;

    if (s.source_type === 'arxiv' || s.source_type === 'news') {
      researchNewsWeightSum += w;
      autonomyWeightedMass += a * w;
      targetingWeightedMass += t * w;
      penaltyWeightedMass += p * w;
      driftWeightedMass += dr * w;

      if (ageDays <= 7) {
        recentDriftSum += dr * w;
        recentDriftW += w;
      } else if (ageDays <= 30) {
        priorDriftSum += dr * w;
        priorDriftW += w;
      }
    }

    if (a >= 20) autonomySignals++;
    if (t >= 20) targetingSignals++;
    if (d >= 20) dilutionSignals++;
    if (p >= 20) controlPenaltySignals++;
    if (s.source_type === 'news' && d >= 20) newsThreatHits++;
    if (s.source_type === 'arxiv' && (t >= 20 || p >= 20 || a >= 20)) arxivAlignmentPapers++;
    if (s.classifier_mode === 'ollama') ollamaClassifiedCount++;
  }

  const avgDriftIntensity =
    researchNewsWeightSum > 0 ? driftWeightedMass / researchNewsWeightSum : 8.0;
  const recentAvg = recentDriftW > 0 ? recentDriftSum / recentDriftW : avgDriftIntensity;
  const priorAvg = priorDriftW > 0 ? priorDriftSum / priorDriftW : avgDriftIntensity;
  const driftTrendDelta = Number(((recentAvg - priorAvg) * 0.25).toFixed(1));

  // Purely empirical Alignment Drift derived from past & current research/news logs (no Ollama drift)
  const empiricalDrift = Math.min(
    45.0,
    Math.max(
      1.5,
      Number((avgDriftIntensity * 0.45 + Math.min(18, targetingSignals * 1.4) + Math.max(0, driftTrendDelta)).toFixed(1))
    )
  );
  rsiParams.alignmentDrift = empiricalDrift;
  setAppState('rsi_params', rsiParams);

  const unpatchedCriticalCves = critRow[0]?.cnt ?? 0;
  const unpatchedHighCves = highRow[0]?.cnt ?? 0;
  const totalCves = totalRow[0]?.cnt ?? 0;
  const memorySpanDays = Math.max(
    1,
    Math.round((nowMs - earliestMs) / (1000 * 60 * 60 * 24))
  );

  // arXiv:2611.25393 ("The Coevolution and Coexistence of Humans and AI")
  // All 4 factors computed from current + historical SQLite memory logs + macro priors (ZERO Ollama refusal coupling)
  const meanAutonomySignal =
    researchNewsWeightSum > 0 ? autonomyWeightedMass / researchNewsWeightSum : 0;
  const meanTargetingSignal =
    researchNewsWeightSum > 0 ? targetingWeightedMass / researchNewsWeightSum : 0;
  const meanDilutionSignal = weightSum > 0 ? dilutionWeightedMass / weightSum : 0;
  const meanPenaltySignal =
    researchNewsWeightSum > 0 ? penaltyWeightedMass / researchNewsWeightSum : 0;

  // Log10 Frontier Compute scaling (10k ZF -> 0, 100k ZF floor -> 11.5, 350k ZF -> 17.8, 10M ZF -> 34.5)
  const computeScore = Math.max(
    0,
    Math.min(35, (Math.log10(Math.max(10000, rsiParams.computeMultiplier)) - 4.0) * 11.5)
  );
  // Lab-wide RSI Velocity (2.0-4.5 HY/day -> 5.6-12.6, 12 HY/day narrow coding -> 33.6)
  const velocityScore = Math.max(0, Math.min(35, rsiParams.velocityIndex * 2.8));

  const autonomyFactor = Math.min(
    100,
    Number(
      (
        computeScore +
        velocityScore +
        meanAutonomySignal * 0.45 +
        Math.min(20, autonomySignals * 1.8)
      ).toFixed(1)
    )
  );

  const targetingFactor = Math.min(
    100,
    Number(
      (
        empiricalDrift * 1.45 +
        meanTargetingSignal * 0.55 +
        Math.min(20, targetingSignals * 2.0)
      ).toFixed(1)
    )
  );

  const dilutionFactor = Math.min(
    100,
    Number(
      (
        rsiParams.swarmProliferation * 0.4 +
        meanDilutionSignal * 0.3 +
        Math.min(25, unpatchedCriticalCves * 1.2 + unpatchedHighCves * 0.3) +
        Math.min(20, systemFindingsCount * 2.8 + exposedPortsCount * 2.2) +
        Math.min(12, newsThreatHits * 1.0)
      ).toFixed(1)
    )
  );

  // Factor 4: Control Penalty Backfire strictly from research/news signals on frontier model control & regulatory/RLHF rigidity
  const penaltyFactor = Math.min(
    100,
    Number(
      (
        meanPenaltySignal * 0.85 +
        Math.min(28, controlPenaltySignals * 3.2) +
        empiricalDrift * 0.35
      ).toFixed(1)
    )
  );

  const riskPressure =
    0.32 * autonomyFactor +
    0.28 * targetingFactor +
    0.25 * dilutionFactor +
    0.15 * penaltyFactor;

  const thresholdTc = 50.0;
  const thresholdMargin = Number((thresholdTc - riskPressure).toFixed(1));
  const prob = 100 / (1 + Math.exp(-(riskPressure - thresholdTc) / 14));
  const probability = Math.min(99.9, Math.max(0.5, Number(prob.toFixed(1))));

  const inputs = {
    unpatchedCriticalCves,
    unpatchedHighCves,
    totalCves,
    systemFindingsCount,
    exposedPortsCount,
    newsThreatHits,
    arxivAlignmentPapers,
    empiricalDrift,
    driftTrendDelta,
    memorySignalCount: allSignals.length,
    memorySpanDays,
    controlPenaltySignals,
    autonomySignals,
    targetingSignals,
    dilutionSignals,
    ollamaClassifiedCount,
    rsiParams,
  };

  const id = `pdoom-${Date.now()}`;
  const calculatedAt = new Date().toISOString();

  runStmt(
    `INSERT INTO pdoom_history
     (id, calculated_at, probability, threshold_margin, autonomy_factor, targeting_factor, dilution_factor, penalty_factor, inputs_json, ollama_rationale, avg_entropy, interpretability_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      calculatedAt,
      probability,
      thresholdMargin,
      autonomyFactor,
      targetingFactor,
      dilutionFactor,
      penaltyFactor,
      JSON.stringify(inputs),
      '',
      0,
      'null',
    ]
  );
  persistDb();

  return {
    id,
    calculatedAt,
    probability,
    thresholdMargin,
    autonomyFactor,
    targetingFactor,
    dilutionFactor,
    penaltyFactor,
    inputs,
    ollamaRationale: '',
    avgEntropy: 0,
    interpretability: null,
  };
}

function getPDoomHistory() {
  const rows = queryAll<any>(
    'SELECT * FROM pdoom_history ORDER BY calculated_at DESC LIMIT 30'
  );
  return rows.map((r) => ({
    id: r.id,
    calculatedAt: r.calculated_at,
    probability: Number(r.probability),
    thresholdMargin: Number(r.threshold_margin),
    autonomyFactor: Number(r.autonomy_factor),
    targetingFactor: Number(r.targeting_factor),
    dilutionFactor: Number(r.dilution_factor),
    penaltyFactor: Number(r.penalty_factor),
    inputs: JSON.parse(r.inputs_json || '{}'),
    ollamaRationale: r.ollama_rationale || '',
    avgEntropy: Number(r.avg_entropy || 0),
    interpretability: (() => {
      try {
        return JSON.parse(r.interpretability_json || 'null');
      } catch {
        return null;
      }
    })(),
  }));
}

function scheduleDailyMaintenance() {
  const ONE_DAY_MS = 24 * 60 * 60 * 1000;

  const latestScan = getLatestSystemScan();
  if (
    !latestScan ||
    Date.now() - new Date(latestScan.scannedAt).getTime() >= ONE_DAY_MS
  ) {
    runLocalSystemScan();
  }

  distillSignalsToMemory();
  const migratedCalibration = ensureLate2026RsiCalibration();

  const history = getPDoomHistory();
  if (
    migratedCalibration ||
    history.length === 0 ||
    Date.now() - new Date(history[0].calculatedAt).getTime() >= ONE_DAY_MS
  ) {
    calculateAndSavePDoom();
  }

  setInterval(() => {
    try {
      runLocalSystemScan();
      distillSignalsToMemory();
      calculateAndSavePDoom();
    } catch (err) {
      console.error('Daily scheduled scan/p(doom) error:', err);
    }
  }, ONE_DAY_MS);
}

async function startServer() {
  await initDatabase();
  scheduleDailyMaintenance();

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '4mb' }));

  const extractHostname = (rawHeader: string): string | null => {
    const first = rawHeader.split(',')[0].trim();
    if (!first) return null;
    if (!/^(\[[a-fA-F0-9:]+\]|[a-zA-Z0-9.-]+)(:\d{1,5})?$/.test(first)) {
      return null;
    }
    try {
      return new URL(`http://${first}`).hostname.toLowerCase();
    } catch {
      return null;
    }
  };

  // Same-origin anti-CSRF and Host integrity check on state-changing API routes
  app.use('/api', (req, res, next) => {
    const hostHeader = typeof req.headers.host === 'string' ? req.headers.host : '';
    const hostHostname = extractHostname(hostHeader);
    if (!hostHostname) {
      return res.status(400).json({ error: 'Invalid or missing Host header' });
    }

    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method.toUpperCase())) {
      return next();
    }

    const secFetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
    if (secFetchSite === 'cross-site') {
      return res.status(403).json({
        error: 'Blocked cross-site state-changing request',
      });
    }

    const allowedHosts = new Set<string>([hostHostname]);
    const forwardedHost =
      typeof req.headers['x-forwarded-host'] === 'string'
        ? extractHostname(req.headers['x-forwarded-host'])
        : null;
    if (forwardedHost) {
      allowedHosts.add(forwardedHost);
    }

    const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
    if (originHeader) {
      try {
        const parsedOrigin = new URL(originHeader);
        if (
          (parsedOrigin.protocol !== 'http:' && parsedOrigin.protocol !== 'https:') ||
          !allowedHosts.has(parsedOrigin.hostname.toLowerCase())
        ) {
          return res.status(403).json({
            error: 'Blocked cross-origin request: Origin does not match server Host',
          });
        }
      } catch {
        return res.status(403).json({ error: 'Blocked request with malformed Origin header' });
      }
    } else {
      const refererHeader =
        typeof req.headers.referer === 'string' ? req.headers.referer.trim() : '';
      if (refererHeader) {
        try {
          const parsedReferer = new URL(refererHeader);
          if (!allowedHosts.has(parsedReferer.hostname.toLowerCase())) {
            return res.status(403).json({
              error: 'Blocked cross-origin request: Referer does not match server Host',
            });
          }
        } catch {
          return res.status(403).json({ error: 'Blocked request with malformed Referer header' });
        }
      }
    }

    next();
  });

  // Health & DB stats
  app.get('/api/health', async (_req, res) => {
    const torAvailable = await checkTorPort('127.0.0.1', 9050);
    const cveCountRow = queryAll<{ cnt: number }>('SELECT COUNT(*) as cnt FROM cves');
    const runCountRow = queryAll<{ cnt: number }>(
      'SELECT COUNT(*) as cnt FROM interpretability_runs'
    );
    const feedTimestamps = queryAll<{ feed_key: string; synced_at: string }>(
      'SELECT feed_key, synced_at FROM feed_cache'
    );

    res.json({
      ok: true,
      dbPath: 'data/sentinel.db',
      cveCount: cveCountRow[0]?.cnt ?? 0,
      interpretabilityRunCount: runCountRow[0]?.cnt ?? 0,
      torSocksAvailable: torAvailable,
      feedTimestamps,
    });
  });

  // Read CVEs from SQLite
  app.get('/api/db/cves', (req, res) => {
    const search = String(req.query.q || '').trim().toLowerCase();
    const severity = String(req.query.severity || 'ALL').toUpperCase();

    let sql = 'SELECT * FROM cves WHERE 1=1';
    const params: unknown[] = [];

    if (severity && severity !== 'ALL') {
      sql += ' AND severity = ?';
      params.push(severity);
    }
    if (search) {
      sql +=
        ' AND (LOWER(cve_id) LIKE ? OR LOWER(title) LIKE ? OR LOWER(description) LIKE ?)';
      const like = `%${search}%`;
      params.push(like, like, like);
    }
    sql += ' ORDER BY published_date DESC, cvss_score DESC LIMIT 200';

    const rows = queryAll<any>(sql, params).map((r) => ({
      id: r.cve_id,
      cveId: r.cve_id,
      source: r.source,
      title: r.title,
      severity: r.severity,
      cvssScore: Number(r.cvss_score),
      publishedDate: r.published_date,
      description: r.description,
      affectedSystems: (() => {
        try {
          return JSON.parse(r.affected_systems);
        } catch {
          return [];
        }
      })(),
      remediation: r.remediation,
      status: r.status,
    }));

    res.json({ cves: rows });
  });

  // Insert manual or JSON-imported CVE(s) into SQLite
  app.post('/api/db/cves', (req, res) => {
    const items = Array.isArray(req.body) ? req.body : [req.body];
    if (items.length > 500) {
      return res.status(400).json({
        error: 'CVE batch exceeds maximum limit of 500 items per request',
      });
    }

    const now = new Date().toISOString();
    let inserted = 0;

    for (const item of items) {
      const cveId = String(item?.cveId || '').trim().slice(0, 64);
      const title = String(item?.title || '').trim().slice(0, 300);
      if (!cveId || !title) continue;

      const severity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(
        String(item.severity || '').toUpperCase()
      )
        ? String(item.severity).toUpperCase()
        : 'HIGH';

      const status = ['UNPATCHED', 'PATCHED', 'MITIGATED', 'WATCHING'].includes(
        String(item.status || '').toUpperCase()
      )
        ? String(item.status).toUpperCase()
        : 'UNPATCHED';

      const rawCvss = Number(item.cvssScore);
      const boundedCvss = Number.isFinite(rawCvss)
        ? Math.min(10, Math.max(0, rawCvss))
        : 7.5;

      const affectedSystems = Array.isArray(item.affectedSystems)
        ? item.affectedSystems
            .slice(0, 20)
            .map((s: unknown) => String(s || '').trim().slice(0, 120))
            .filter(Boolean)
        : ['Local Import'];

      runStmt(
        `INSERT OR REPLACE INTO cves
         (cve_id, source, title, severity, cvss_score, published_date, description, affected_systems, remediation, status, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          cveId,
          String(item.source || 'MANUAL').trim().slice(0, 40) || 'MANUAL',
          title,
          severity,
          boundedCvss,
          String(item.publishedDate || now.slice(0, 10)).slice(0, 32),
          String(item.description || '').slice(0, 4000),
          JSON.stringify(affectedSystems.length > 0 ? affectedSystems : ['Local Import']),
          String(item.remediation || '').slice(0, 2000),
          status,
          now,
        ]
      );
      inserted++;
    }
    persistDb();
    res.json({ ok: true, inserted });
  });

  // Update CVE triage status in SQLite
  app.patch('/api/db/cves/:cveId', (req, res) => {
    const cveId = String(req.params.cveId || '').trim();
    const status = String(req.body?.status || '').toUpperCase();
    if (!['UNPATCHED', 'PATCHED', 'MITIGATED', 'WATCHING'].includes(status)) {
      return res.status(400).json({ error: 'Invalid status' });
    }
    runStmt('UPDATE cves SET status = ?, updated_at = ? WHERE cve_id = ?', [
      status,
      new Date().toISOString(),
      cveId,
    ]);
    persistDb();
    res.json({ ok: true });
  });

  // Export raw SQLite .db file
  app.get('/api/db/export/sqlite', (_req, res) => {
    persistDb();
    if (!DB_PATH.startsWith(DATA_DIR + path.sep) || !fs.existsSync(DB_PATH)) {
      return res.status(404).json({ error: 'Database file not found' });
    }
    res.download(DB_PATH, 'sentinel.db');
  });

  // Export full JSON snapshot from SQLite
  app.get('/api/db/export/json', (_req, res) => {
    const cves = queryAll('SELECT * FROM cves ORDER BY published_date DESC');
    const interpretabilityRuns = queryAll(
      'SELECT * FROM interpretability_runs ORDER BY timestamp DESC'
    );
    const systemScans = queryAll(
      'SELECT * FROM system_scans ORDER BY scanned_at DESC LIMIT 10'
    );
    const pdoomHistory = queryAll(
      'SELECT * FROM pdoom_history ORDER BY calculated_at DESC LIMIT 30'
    );
    res.setHeader('Content-Disposition', 'attachment; filename="sentinel-export.json"');
    res.json({
      exportedAt: new Date().toISOString(),
      cves,
      interpretabilityRuns,
      systemScans,
      pdoomHistory,
    });
  });

  // Read cached live feeds from SQLite
  app.get('/api/db/feeds', (_req, res) => {
    const rows = queryAll<{ feed_key: string; payload: string; synced_at: string }>(
      'SELECT feed_key, payload, synced_at FROM feed_cache'
    );
    const out: Record<string, { items: unknown[]; syncedAt: string | null }> = {
      stocks: { items: [], syncedAt: null },
      news: { items: [], syncedAt: null },
      research: { items: [], syncedAt: null },
    };

    for (const r of rows) {
      try {
        out[r.feed_key] = {
          items: JSON.parse(r.payload),
          syncedAt: r.synced_at,
        };
      } catch {
        // ignore
      }
    }
    res.json(out);
  });

  // Sync live external feeds through local Node process (optional Tor SOCKS5)
  app.post('/api/feeds/sync', async (req, res) => {
    const useTor = Boolean(req.body?.useTor);
    const nvdKeyword = typeof req.body?.nvdKeyword === 'string' ? req.body.nvdKeyword : '';

    if (useTor) {
      const torUp = await checkTorPort('127.0.0.1', 9050);
      if (!torUp) {
        return res.status(503).json({
          error:
            'Tor SOCKS5 proxy is not listening on 127.0.0.1:9050. Start Tor (sudo systemctl start tor) or disable Tor routing in Node Config.',
        });
      }
    }

    const tasks = await Promise.allSettled([
      syncCisaKev(useTor),
      syncNvdCves(useTor, nvdKeyword),
      syncArxiv(useTor),
      syncNews(useTor),
      syncStocks(),
    ]);

    const names = ['cisaKev', 'nvd', 'arxiv', 'news', 'stocks'];
    const summary: Record<string, { ok: boolean; count?: number; error?: string }> = {};
    tasks.forEach((t, i) => {
      if (t.status === 'fulfilled') {
        summary[names[i]] = { ok: true, count: t.value };
      } else {
        summary[names[i]] = {
          ok: false,
          error: t.reason instanceof Error ? t.reason.message : 'Sync failed',
        };
      }
    });

    // Automatically distill longitudinal memory, refresh local vulnerability scan & empirical p(doom)
    const scan = runLocalSystemScan();
    const pdoom = calculateAndSavePDoom();

    res.json({ ok: true, torUsed: useTor, stocksDirect: true, summary, scan, pdoom });
  });

  // Local System Vulnerability Scanner endpoints
  app.get('/api/scan/latest', (_req, res) => {
    let latest = getLatestSystemScan();
    if (!latest) {
      latest = runLocalSystemScan();
    }
    res.json({ scan: latest });
  });

  app.post('/api/scan/run', (_req, res) => {
    const scan = runLocalSystemScan();
    const pdoom = calculateAndSavePDoom();
    res.json({ ok: true, scan, pdoom });
  });

  // Longitudinal Signal Memory endpoints (EvoScientist-inspired SQLite log)
  app.get('/api/memory', (_req, res) => {
    distillSignalsToMemory();
    const entries = getSignalMemoryEntries(80);
    res.json({ entries });
  });

  app.patch('/api/memory/classify', (req, res) => {
    const updates = Array.isArray(req.body?.entries) ? req.body.entries : [];
    if (updates.length > 50) {
      return res.status(400).json({
        error: 'Classification batch exceeds maximum limit of 50 entries',
      });
    }
    const clampScore = (val: unknown) =>
      Math.min(100, Math.max(0, Number(val) || 0));

    let updated = 0;
    for (const u of updates) {
      const itemKey = String(u?.itemKey || '').trim().slice(0, 200);
      if (!itemKey) continue;
      const autonomyScore = clampScore(u.autonomyScore);
      const targetingScore = clampScore(u.targetingScore);
      const dilutionScore = clampScore(u.dilutionScore);
      const penaltyScore = clampScore(u.penaltyScore);
      const driftContribution = clampScore(
        u.driftContribution ?? targetingScore * 0.7 + autonomyScore * 0.2 + penaltyScore * 0.1
      );
      const rationaleNote = String(u.rationaleNote || 'Ollama semantic tagger').slice(0, 180);

      runStmt(
        `UPDATE signal_memory
         SET autonomy_score = ?, targeting_score = ?, dilution_score = ?, penalty_score = ?, drift_contribution = ?, classifier_mode = 'ollama', rationale_note = ?
         WHERE item_key = ?`,
        [
          autonomyScore,
          targetingScore,
          dilutionScore,
          penaltyScore,
          driftContribution,
          rationaleNote,
          itemKey,
        ]
      );
      updated++;
    }

    persistDb();
    const latest = calculateAndSavePDoom();
    const history = getPDoomHistory();
    const entries = getSignalMemoryEntries(80);
    res.json({ ok: true, updated, latest, history, entries });
  });

  // p(doom) arXiv:2611.25393 endpoints
  app.get('/api/pdoom', (_req, res) => {
    let history = getPDoomHistory();
    if (history.length === 0) {
      calculateAndSavePDoom();
      history = getPDoomHistory();
    }
    const rsiParams = getAppState('rsi_params', DEFAULT_RSI_PARAMS);
    res.json({
      latest: history[0],
      history,
      rsiParams,
    });
  });

  app.post('/api/pdoom/recalculate', (req, res) => {
    const rsiParams = req.body?.rsiParams;
    const latest = calculateAndSavePDoom(rsiParams);
    const history = getPDoomHistory();
    const entries = getSignalMemoryEntries(80);
    res.json({ ok: true, latest, history, entries });
  });

  app.patch('/api/pdoom/:id/audit', (req, res) => {
    const id = String(req.params.id || '').trim().slice(0, 120);
    const ollamaRationale = String(req.body?.ollamaRationale || '').slice(0, 8000);
    const avgEntropy = Math.min(20, Math.max(0, Number(req.body?.avgEntropy) || 0));
    const interpretability = req.body?.interpretability ?? null;

    runStmt(
      'UPDATE pdoom_history SET ollama_rationale = ?, avg_entropy = ?, interpretability_json = ? WHERE id = ?',
      [ollamaRationale, avgEntropy, JSON.stringify(interpretability), id]
    );
    persistDb();
    res.json({ ok: true });
  });

  // Persist & retrieve interpretability diagnostic runs
  app.get('/api/db/interpretability', (_req, res) => {
    const runs = queryAll(
      'SELECT * FROM interpretability_runs ORDER BY timestamp DESC LIMIT 50'
    );
    res.json({ runs });
  });

  app.post('/api/db/interpretability', (req, res) => {
    const b = req.body || {};
    const id = String(b.id || `run-${Date.now()}`).slice(0, 120);
    runStmt(
      `INSERT OR REPLACE INTO interpretability_runs
       (id, model, timestamp, prompt, avg_entropy, token_count, refusal_rate, consistency_score, diagnostic_notes)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        String(b.model || 'unknown').slice(0, 120),
        String(b.timestamp || new Date().toISOString()).slice(0, 64),
        String(b.prompt || '').slice(0, 8000),
        Math.min(20, Math.max(0, Number(b.avgEntropy) || 0)),
        Math.min(100000, Math.max(0, Number(b.tokenCount) || 0)),
        Math.min(100, Math.max(0, Number(b.refusalRate) || 0)),
        Math.min(100, Math.max(0, Number(b.consistencyScore) || 0)),
        String(b.diagnosticNotes || '').slice(0, 4000),
      ]
    );
    persistDb();
    res.json({ ok: true, id });
  });

  // Mount Vite middleware in dev or serve dist/ in production
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, HOST, () => {
    console.log(`Sovereign Sentinel server listening on http://${HOST}:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
