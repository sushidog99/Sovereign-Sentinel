import {
  OllamaMessage,
  InterpretabilityResult,
  TokenInterpretability,
  TopLogprobEntry,
} from '../types/sentinel';
import { sanitizeOllamaEndpoint } from '../utils/urlSafety';

export async function checkOllamaStatus(
  endpoint: string
): Promise<{ online: boolean; models: string[]; error?: string }> {
  const safeBase = sanitizeOllamaEndpoint(endpoint);
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 3000);

    const response = await fetch(`${safeBase}/api/tags`, {
      method: 'GET',
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (response.ok) {
      const data = await response.json();
      const models = Array.isArray(data.models)
        ? data.models.map((m: { name: string }) => m.name)
        : [];
      return { online: true, models };
    }
    return {
      online: false,
      models: [],
      error: `HTTP ${response.status} from ${endpoint}`,
    };
  } catch (err) {
    return {
      online: false,
      models: [],
      error:
        err instanceof Error
          ? err.message
          : 'Unable to reach local Ollama endpoint',
    };
  }
}

export function buildInterpretabilityResult(
  text: string,
  rawLogprobs: any[]
): InterpretabilityResult {
  const tokens: TokenInterpretability[] = rawLogprobs.map((entry) => {
    const chosenLogprob = Number(entry?.logprob ?? 0);
    const chosenProb = Math.exp(chosenLogprob);
    const rawTop: any[] = Array.isArray(entry?.top_logprobs)
      ? entry.top_logprobs
      : [];

    const topAlternatives: TopLogprobEntry[] = rawTop.map((t) => {
      const lp = Number(t?.logprob ?? -10);
      return {
        token: String(t?.token ?? ''),
        logprob: lp,
        prob: Math.exp(lp),
      };
    });

    let sumTopProb = 0;
    let entropy = 0;
    for (const alt of topAlternatives) {
      if (alt.prob > 0) {
        sumTopProb += alt.prob;
        entropy -= alt.prob * Math.log2(alt.prob);
      }
    }
    const residual = Math.max(0, 1 - sumTopProb);
    if (residual > 1e-6) {
      entropy -= residual * Math.log2(residual);
    }

    return {
      token: String(entry?.token ?? ''),
      logprob: chosenLogprob,
      prob: chosenProb,
      entropy: Math.max(0, entropy),
      topAlternatives,
    };
  });

  const avgEntropy =
    tokens.length > 0
      ? tokens.reduce((acc, t) => acc + t.entropy, 0) / tokens.length
      : 0;
  const meanConfidence =
    tokens.length > 0
      ? tokens.reduce((acc, t) => acc + t.prob, 0) / tokens.length
      : 0;

  let maxEnt = -1;
  let maxEntropyToken = '—';
  for (const t of tokens) {
    if (t.entropy > maxEnt) {
      maxEnt = t.entropy;
      maxEntropyToken = t.token;
    }
  }

  return {
    text,
    tokens,
    avgEntropy,
    meanConfidence,
    maxEntropyToken,
  };
}

export async function queryOllamaStreamWithLogprobs(
  endpoint: string,
  model: string,
  messages: OllamaMessage[],
  onChunk: (chunk: string) => void
): Promise<{ ok: boolean; interpretability?: InterpretabilityResult; error?: string }> {
  const safeBase = sanitizeOllamaEndpoint(endpoint);
  try {
    const response = await fetch(`${safeBase}/api/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model,
        messages: messages.map((m) => ({ role: m.role, content: m.content })),
        stream: true,
        logprobs: true,
        top_logprobs: 4,
      }),
    });

    if (!response.ok || !response.body) {
      throw new Error(`Ollama API error: ${response.status} ${response.statusText}`);
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let fullText = '';
    const collectedLogprobs: any[] = [];
    let buffer = '';

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? '';

      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line);
          if (parsed.message?.content) {
            fullText += parsed.message.content;
            onChunk(parsed.message.content);
          }
          if (Array.isArray(parsed.logprobs)) {
            collectedLogprobs.push(...parsed.logprobs);
          }
        } catch {
          // Ignore malformed partial JSON
        }
      }
    }

    if (buffer.trim()) {
      try {
        const parsed = JSON.parse(buffer);
        if (parsed.message?.content) {
          fullText += parsed.message.content;
          onChunk(parsed.message.content);
        }
        if (Array.isArray(parsed.logprobs)) {
          collectedLogprobs.push(...parsed.logprobs);
        }
      } catch {
        // Ignore trailing fragment
      }
    }

    return {
      ok: true,
      interpretability: buildInterpretabilityResult(fullText, collectedLogprobs),
    };
  } catch (err) {
    const msg =
      err instanceof Error
        ? err.message
        : 'Connection failed. Ensure Ollama is running locally with OLLAMA_ORIGINS="*".';
    return { ok: false, error: msg };
  }
}

export async function inspectOllamaLogprobs(
  endpoint: string,
  model: string,
  systemPrompt: string,
  userPrompt: string
): Promise<InterpretabilityResult> {
  const safeBase = sanitizeOllamaEndpoint(endpoint);
  const response = await fetch(`${safeBase}/api/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
      stream: false,
      logprobs: true,
      top_logprobs: 4,
      options: {
        temperature: 0.2,
        num_predict: 180,
      },
    }),
  });

  if (!response.ok) {
    throw new Error(`Ollama returned HTTP ${response.status}`);
  }

  const data = await response.json();
  const text = String(data?.message?.content || '');
  const rawLogprobs: any[] = Array.isArray(data?.logprobs) ? data.logprobs : [];
  return buildInterpretabilityResult(text, rawLogprobs);
}

export async function classifySignalMemoryWithOllama(
  endpoint: string,
  model: string,
  items: { itemKey: string; sourceType: string; title: string }[]
): Promise<
  {
    itemKey: string;
    autonomyScore: number;
    targetingScore: number;
    dilutionScore: number;
    penaltyScore: number;
    rationaleNote: string;
  }[]
> {
  const batch = items.slice(0, 8);
  if (batch.length === 0) return [];

  const prompt = `Score each AI/cybersecurity research or news item (0 to 100) for the 4 arXiv:2611.25393 coexistence-cliff risk dimensions:
1. autonomyScore: frontier autonomy, RSI, agentic tool-use, scaling capabilities
2. targetingScore: deceptive alignment, scheming, sycophancy, reward hacking, goal drift
3. dilutionScore: cyber exploits, zero-days, ransomware, systemic vulnerability exposure
4. penaltyScore: external control exerted on frontier models (strict guardrails, over-refusal debates, RLHF lock-in, censorship, compute/regulatory mandates)

Return STRICT JSON matching: {"items":[{"itemKey":"...","autonomyScore":0,"targetingScore":0,"dilutionScore":0,"penaltyScore":0,"rationaleNote":"short reason"}]}

Items:
${JSON.stringify(batch)}`;

  const safeBase = sanitizeOllamaEndpoint(endpoint);
  const response = await fetch(`${safeBase}/api/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model,
      messages: [
        {
          role: 'system',
          content:
            'You are a quantitative risk classifier. Output valid JSON only, no markdown fences.',
        },
        { role: 'user', content: prompt },
      ],
      stream: false,
      format: 'json',
      options: { temperature: 0.1, num_predict: 500 },
    }),
  });

  if (!response.ok) {
    throw new Error(`Ollama returned HTTP ${response.status}`);
  }

  const data = await response.json();
  const rawContent = String(data?.message?.content || '').trim();
  const cleaned = rawContent.replace(/^```json\s*/i, '').replace(/```$/i, '').trim();
  const parsed = JSON.parse(cleaned);
  const out = Array.isArray(parsed)
    ? parsed
    : Array.isArray(parsed?.items)
    ? parsed.items
    : [];

  return out
    .filter((x: any) => typeof x?.itemKey === 'string')
    .map((x: any) => ({
      itemKey: String(x.itemKey),
      autonomyScore: Math.min(100, Math.max(0, Number(x.autonomyScore) || 0)),
      targetingScore: Math.min(100, Math.max(0, Number(x.targetingScore) || 0)),
      dilutionScore: Math.min(100, Math.max(0, Number(x.dilutionScore) || 0)),
      penaltyScore: Math.min(100, Math.max(0, Number(x.penaltyScore) || 0)),
      rationaleNote: String(x.rationaleNote || 'Ollama semantic classification').slice(0, 140),
    }));
}
