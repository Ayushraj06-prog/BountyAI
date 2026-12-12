const MAX_HAR_INPUT_BYTES = 250 * 1024 * 1024; // 250 MB raw browser HAR
const MAX_UPLOAD_CHARS = 15_000_000; // 15 MB sent to API (backend accepts 20 MB)

const STATIC_ASSET_EXT_RE =
  /\.(?:png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|mp3|webm|wav|css|map|pdf|zip)(?:\?.*)?$/i;

const EXTENSION_OR_INTERNAL_RE = /^(?:chrome-extension|edge-extension|moz-extension|safari-extension|data|blob|about):/i;

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  return `${bytes} B`;
}

interface RawHarEntry {
  request?: {
    method?: string;
    url?: string;
    postData?: {
      mimeType?: string;
      text?: string;
    };
  };
  response?: {
    status?: number;
    content?: {
      mimeType?: string;
      text?: string;
    };
  };
}

function compactHarJson(rawText: string, originalBytes: number): { content: string; notice: string } | null {
  let parsed: { log?: { version?: string; entries?: RawHarEntry[] } };
  try {
    parsed = JSON.parse(rawText) as { log?: { version?: string; entries?: RawHarEntry[] } };
  } catch {
    return null;
  }

  if (!parsed?.log || !Array.isArray(parsed.log.entries)) {
    return null;
  }

  const totalEntries = parsed.log.entries.length;
  const seen = new Set<string>();
  const kept: RawHarEntry[] = [];
  let droppedStaticOrExt = 0;

  for (const entry of parsed.log.entries) {
    const method = (entry.request?.method || 'GET').toUpperCase();
    const url = entry.request?.url || '';
    if (!url || EXTENSION_OR_INTERNAL_RE.test(url)) {
      droppedStaticOrExt += 1;
      continue;
    }

    // Drop pure static media/font/CSS GET requests that carry no API signal
    if (method === 'GET' && STATIC_ASSET_EXT_RE.test(url)) {
      droppedStaticOrExt += 1;
      continue;
    }

    const dedupKey = `${method} ${url}`;
    if (seen.has(dedupKey)) {
      continue;
    }
    seen.add(dedupKey);

    const reqPostText = entry.request?.postData?.text;
    const postData =
      reqPostText && reqPostText.length <= 4000
        ? {
            mimeType: entry.request?.postData?.mimeType,
            text: reqPostText,
          }
        : undefined;

    const respMime = (entry.response?.content?.mimeType || '').toLowerCase();
    const respText = entry.response?.content?.text;
    const keepRespText =
      respText &&
      respMime.includes('json') &&
      respText.length <= 4000
        ? respText
        : undefined;

    kept.push({
      request: {
        method,
        url,
        ...(postData ? { postData } : {}),
      },
      response: {
        status: entry.response?.status ?? 200,
        ...(keepRespText ? { content: { mimeType: respMime, text: keepRespText } } : {}),
      },
    });
  }

  let compacted = JSON.stringify({
    log: {
      version: parsed.log.version || '1.2',
      entries: kept,
    },
  });

  // Fallback pass: if still over limit, strip optional JSON bodies so all unique endpoints fit
  if (compacted.length > MAX_UPLOAD_CHARS) {
    const urlsOnly = kept.map((item) => ({
      request: {
        method: item.request?.method || 'GET',
        url: item.request?.url || '',
      },
      response: {
        status: item.response?.status ?? 200,
      },
    }));
    compacted = JSON.stringify({
      log: {
        version: parsed.log.version || '1.2',
        entries: urlsOnly,
      },
    });
  }

  if (compacted.length > MAX_UPLOAD_CHARS) {
    throw new Error(
      `Even after compacting, this HAR has ${kept.length} unique URLs (${formatBytes(compacted.length)}). Filter to Fetch/XHR or capture a shorter session.`,
    );
  }

  const notice = `Auto-compacted HAR: ${formatBytes(originalBytes)} → ${formatBytes(compacted.length)} (kept ${kept.length} unique API/page requests from ${totalEntries} entries; stripped ${droppedStaticOrExt} static/extension items and heavy binary bodies).`;
  return { content: compacted, notice };
}

export async function prepareUploadedFileContent(
  file: File,
): Promise<{ content: string; notice: string | null }> {
  const isLikelyHar =
    file.name.toLowerCase().endsWith('.har') || file.name.toLowerCase().endsWith('.json');

  if (file.size > MAX_HAR_INPUT_BYTES) {
    throw new Error(
      `File is ${formatBytes(file.size)}, which exceeds the 250 MB browser processing limit. Filter by Fetch/XHR or capture a shorter session before exporting.`,
    );
  }

  if (!isLikelyHar && file.size > MAX_UPLOAD_CHARS) {
    throw new Error(
      `File is ${formatBytes(file.size)}, which exceeds the 15 MB limit for non-HAR files. Split or trim the export before uploading.`,
    );
  }

  const text = await file.text();

  if (isLikelyHar) {
    const harResult = compactHarJson(text, file.size);
    if (harResult) {
      return harResult;
    }
  }

  if (text.length > MAX_UPLOAD_CHARS) {
    throw new Error(
      `File is ${formatBytes(text.length)}, which exceeds the 15 MB upload limit. For HAR captures, ensure the file is a valid .har JSON export so it can be auto-compacted.`,
    );
  }

  return { content: text, notice: null };
}
