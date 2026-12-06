import crypto from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';

  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return output;
}

export function base32Decode(base32) {
  const cleaned = String(base32 || '')
    .toUpperCase()
    .replace(/=+$/g, '')
    .replace(/\s+/g, '');

  let bits = 0;
  let value = 0;
  const bytes = [];

  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error('Invalid Base32 character');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

export function generateTotpSecret(byteLength = 20) {
  return base32Encode(crypto.randomBytes(byteLength));
}

export function buildOtpAuthUri({ secret, username, issuer = 'TrustVault' }) {
  const label = encodeURIComponent(`${issuer}:${username}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

export function generateTotpCode(secret, timeMs = Date.now(), stepSeconds = 30) {
  const key = base32Decode(secret);
  const counter = Math.floor(timeMs / 1000 / stepSeconds);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);

  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const codeInt =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  return String(codeInt % 1000000).padStart(6, '0');
}

export function verifyTotpCode(secret, code, { window = 1, nowMs = Date.now() } = {}) {
  const normalized = String(code || '').trim();
  if (!/^\d{6}$/.test(normalized) || !secret) {
    return false;
  }

  const normalizedBuf = Buffer.from(normalized, 'utf8');
  for (let stepOffset = -window; stepOffset <= window; stepOffset += 1) {
    const candidate = generateTotpCode(secret, nowMs + stepOffset * 30 * 1000);
    const candidateBuf = Buffer.from(candidate, 'utf8');
    if (crypto.timingSafeEqual(normalizedBuf, candidateBuf)) {
      return true;
    }
  }

  return false;
}

function deriveEncryptionKey(appSecret) {
  return crypto.createHash('sha256').update(String(appSecret)).digest();
}

export function encryptTotpSecret(totpSecret, appSecret) {
  const iv = crypto.randomBytes(12);
  const key = deriveEncryptionKey(appSecret);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(totpSecret, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${ciphertext.toString('base64url')}`;
}

export function decryptTotpSecret(encoded, appSecret) {
  if (!encoded || typeof encoded !== 'string') {
    return null;
  }
  const parts = encoded.split('.');
  if (parts.length !== 3) {
    return null;
  }
  const [ivSeg, tagSeg, dataSeg] = parts;
  try {
    const iv = Buffer.from(ivSeg, 'base64url');
    const tag = Buffer.from(tagSeg, 'base64url');
    const data = Buffer.from(dataSeg, 'base64url');
    const key = deriveEncryptionKey(appSecret);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}
