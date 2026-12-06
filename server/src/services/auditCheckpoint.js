import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

let activeCheckpointConfig = {
  filePath: null,
  secret: null,
};

export function setAuditCheckpointConfig({ filePath = null, secret = null } = {}) {
  activeCheckpointConfig = {
    filePath: filePath || null,
    secret: secret || null,
  };
}

export function getAuditCheckpointConfig() {
  return { ...activeCheckpointConfig };
}

export function computeCheckpointHmac({ id, occurred_at, hash }, secret) {
  const payload = JSON.stringify({
    id: Number(id),
    occurred_at: new Date(occurred_at).toISOString(),
    hash: String(hash),
  });
  return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

export function appendAuditCheckpoint(row, overrideConfig = null) {
  const cfg = overrideConfig ?? activeCheckpointConfig;
  if (!cfg?.filePath || !cfg?.secret || !row) {
    return null;
  }

  const entry = {
    id: Number(row.id),
    occurred_at: new Date(row.occurred_at).toISOString(),
    hash: String(row.hash),
    hmac: computeCheckpointHmac(row, cfg.secret),
  };

  fs.mkdirSync(path.dirname(cfg.filePath), { recursive: true });
  fs.appendFileSync(cfg.filePath, `${JSON.stringify(entry)}\n`, 'utf8');
  return entry;
}

export function readAuditCheckpoints({ filePath, secret }) {
  if (!filePath || !fs.existsSync(filePath)) {
    return { ok: true, checkpoints: [], reason: null };
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const checkpoints = [];
  for (let i = 0; i < lines.length; i += 1) {
    let parsed;
    try {
      parsed = JSON.parse(lines[i]);
    } catch {
      return {
        ok: false,
        checkpoints: [],
        reason: `Malformed external checkpoint JSON at line ${i + 1}`,
      };
    }

    if (
      !parsed ||
      !Number.isInteger(parsed.id) ||
      typeof parsed.occurred_at !== 'string' ||
      typeof parsed.hash !== 'string' ||
      typeof parsed.hmac !== 'string'
    ) {
      return {
        ok: false,
        checkpoints: [],
        reason: `Invalid external checkpoint fields at line ${i + 1}`,
      };
    }

    const expectedHmac = computeCheckpointHmac(parsed, secret);
    const actualBuf = Buffer.from(parsed.hmac, 'hex');
    const expectedBuf = Buffer.from(expectedHmac, 'hex');

    if (
      actualBuf.length !== expectedBuf.length ||
      !crypto.timingSafeEqual(actualBuf, expectedBuf)
    ) {
      return {
        ok: false,
        checkpoints: [],
        reason: `Forged or corrupted external checkpoint HMAC at audit_log.id=${parsed.id}`,
        badId: parsed.id,
      };
    }

    checkpoints.push(parsed);
  }

  return { ok: true, checkpoints, reason: null };
}
