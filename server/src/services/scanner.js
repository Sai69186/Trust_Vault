import net from 'node:net';

const PDF_ACTIVE_CONTENT_PATTERNS = [
  /\/JavaScript\b/i,
  /\/JS\b/,
  /\/OpenAction\b/i,
  /\/AA\b/,
  /\/Launch\b/i,
  /\/EmbeddedFile\b/i,
  /\/RichMedia\b/i,
];

const POLYGLOT_HTML_PATTERN = /<(?:script|iframe|object|embed)\b|<\?php\b/i;

const MAX_ZIP_ENTRIES = 500;
const MAX_ZIP_UNCOMPRESSED_BYTES = 50 * 1024 * 1024; // 50 MB decompression cap
const MAX_ZIP_COMPRESSION_RATIO = 100;

function findEndOfCentralDirectory(buffer) {
  const minOffset = Math.max(0, buffer.length - 65557);
  for (let i = buffer.length - 22; i >= minOffset; i -= 1) {
    if (
      buffer[i] === 0x50 &&
      buffer[i + 1] === 0x4b &&
      buffer[i + 2] === 0x05 &&
      buffer[i + 3] === 0x06
    ) {
      return i;
    }
  }
  return -1;
}

/**
 * Inspects OOXML (.docx) ZIP central directory entries for macro payloads (vbaProject.bin),
 * path traversal entry names, and ZIP decompression bombs without extracting to disk.
 */
export function scanDocxStructure(buffer) {
  const eocdOffset = findEndOfCentralDirectory(buffer);
  if (eocdOffset < 0) {
    const err = new Error('Invalid .docx archive structure');
    err.status = 400;
    throw err;
  }

  const totalEntries = buffer.readUInt16LE(eocdOffset + 10);
  const centralDirSize = buffer.readUInt32LE(eocdOffset + 12);
  const centralDirOffset = buffer.readUInt32LE(eocdOffset + 16);

  if (totalEntries > MAX_ZIP_ENTRIES) {
    const err = new Error('DOCX archive exceeds maximum allowed entry count');
    err.status = 400;
    throw err;
  }

  if (
    centralDirOffset + centralDirSize > eocdOffset ||
    centralDirOffset + centralDirSize > buffer.length
  ) {
    const err = new Error('Corrupted DOCX central directory');
    err.status = 400;
    throw err;
  }

  let cursor = centralDirOffset;
  let totalUncompressed = 0;
  let hasContentTypes = false;

  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > buffer.length || buffer.readUInt32LE(cursor) !== 0x02014b50) {
      const err = new Error('Corrupted DOCX entry header');
      err.status = 400;
      throw err;
    }

    const compressedSize = buffer.readUInt32LE(cursor + 20);
    const uncompressedSize = buffer.readUInt32LE(cursor + 24);
    const fileNameLen = buffer.readUInt16LE(cursor + 28);
    const extraLen = buffer.readUInt16LE(cursor + 30);
    const commentLen = buffer.readUInt16LE(cursor + 32);

    const nameEnd = cursor + 46 + fileNameLen;
    if (nameEnd + extraLen + commentLen > buffer.length) {
      const err = new Error('Corrupted DOCX entry metadata');
      err.status = 400;
      throw err;
    }

    const entryName = buffer.toString('utf8', cursor + 46, nameEnd);
    const normalized = entryName.replace(/\\/g, '/').toLowerCase();

    if (normalized.includes('..') || normalized.startsWith('/')) {
      const err = new Error('DOCX archive contains unsafe entry path');
      err.status = 400;
      throw err;
    }

    if (
      normalized.endsWith('vbaproject.bin') ||
      normalized.includes('/activex/') ||
      normalized.endsWith('.bin')
    ) {
      const err = new Error('Macro-enabled or binary embedded payloads in DOCX are not allowed');
      err.status = 400;
      throw err;
    }

    if (normalized === '[content_types].xml') {
      hasContentTypes = true;
    }

    totalUncompressed += uncompressedSize;
    if (
      totalUncompressed > MAX_ZIP_UNCOMPRESSED_BYTES ||
      (uncompressedSize > 1024 * 1024 &&
        uncompressedSize > Math.max(compressedSize, 1) * MAX_ZIP_COMPRESSION_RATIO)
    ) {
      const err = new Error('DOCX archive exceeds safe decompression limits');
      err.status = 400;
      throw err;
    }

    cursor = nameEnd + extraLen + commentLen;
  }

  if (!hasContentTypes) {
    const err = new Error('DOCX archive is missing [Content_Types].xml');
    err.status = 400;
    throw err;
  }
}

export function scanPdfActiveContent(buffer) {
  const latin1 = buffer.toString('latin1');
  for (const pattern of PDF_ACTIVE_CONTENT_PATTERNS) {
    if (pattern.test(latin1)) {
      const err = new Error(
        'PDF files containing JavaScript, embedded files, or automatic actions are not permitted'
      );
      err.status = 400;
      throw err;
    }
  }
}

export function scanImagePolyglot(buffer) {
  const ascii = buffer.toString('latin1');
  if (POLYGLOT_HTML_PATTERN.test(ascii)) {
    const err = new Error('Image payload contains disallowed embedded script content');
    err.status = 400;
    throw err;
  }
}

/**
 * Optional ClamAV daemon (`clamd`) INSTREAM malware scan when `CLAMAV_HOST` is configured.
 * Fails closed (`503`) if configured scanner is unreachable and rejects (`400`) on `FOUND`.
 */
export function scanWithClamAv(buffer, { host, port = 3310, timeoutMs = 10000 } = {}) {
  if (!host) {
    return Promise.resolve({ scanned: false });
  }

  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    let response = '';
    let settled = false;

    const failService = (msg) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      const err = new Error(msg);
      err.status = 503;
      reject(err);
    };

    socket.setTimeout(timeoutMs, () => failService('Malware scanner timed out'));
    socket.on('error', () => failService('Malware scanner is unavailable'));

    socket.on('connect', () => {
      socket.write('zINSTREAM\0');
      const chunkSize = 64 * 1024;
      for (let offset = 0; offset < buffer.length; offset += chunkSize) {
        const slice = buffer.subarray(offset, offset + chunkSize);
        const lenBuf = Buffer.allocUnsafe(4);
        lenBuf.writeUInt32BE(slice.length, 0);
        socket.write(lenBuf);
        socket.write(slice);
      }
      const zeroBuf = Buffer.alloc(4, 0);
      socket.write(zeroBuf);
    });

    socket.on('data', (chunk) => {
      response += chunk.toString('utf8');
    });

    socket.on('end', () => {
      if (settled) return;
      settled = true;
      const trimmed = response.replace(/\0/g, '').trim();
      if (trimmed.endsWith('OK')) {
        resolve({ scanned: true });
        return;
      }
      if (trimmed.includes('FOUND')) {
        const err = new Error('Upload rejected: malware signature detected');
        err.status = 400;
        reject(err);
        return;
      }
      const err = new Error('Malware scanner returned an unexpected response');
      err.status = 503;
      reject(err);
    });
  });
}

export async function runThreatScan(buffer, mimeType, clamAvConfig = {}) {
  if (mimeType === 'application/pdf') {
    scanPdfActiveContent(buffer);
  } else if (
    mimeType === 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
  ) {
    scanDocxStructure(buffer);
  } else if (mimeType === 'image/png' || mimeType === 'image/jpeg') {
    scanImagePolyglot(buffer);
  }

  if (clamAvConfig?.host) {
    await scanWithClamAv(buffer, clamAvConfig);
  }
}
