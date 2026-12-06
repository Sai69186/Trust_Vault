import net from 'node:net';
import tls from 'node:tls';

function readSmtpReply(socket) {
  return new Promise((resolve, reject) => {
    let buffer = '';

    function onData(chunk) {
      buffer += chunk.toString('utf8');
      const lines = buffer.split(/\r?\n/);
      // Multi-line SMTP responses use `NNN-`, final line uses `NNN `.
      for (const line of lines) {
        if (/^\d{3} /.test(line)) {
          cleanup();
          resolve({ code: Number(line.slice(0, 3)), raw: buffer.trim() });
          return;
        }
      }
    }

    function onError(err) {
      cleanup();
      reject(err);
    }

    function cleanup() {
      socket.off('data', onData);
      socket.off('error', onError);
    }

    socket.on('data', onData);
    socket.on('error', onError);
  });
}

async function sendSmtpCommand(socket, command, expectedCodes) {
  socket.write(`${command}\r\n`);
  const reply = await readSmtpReply(socket);
  if (!expectedCodes.includes(reply.code)) {
    throw new Error(`SMTP error (${reply.code}): ${reply.raw}`);
  }
  return reply;
}

/**
 * Minimal dependency-free SMTP sender for password reset links when `SMTP_HOST` is configured.
 * Uses direct TLS on port 465 or STARTTLS/PLAIN on other ports.
 */
export async function sendPasswordResetEmail(smtpConfig, { to, username, resetUrl }) {
  if (!smtpConfig?.host) {
    return { sent: false, reason: 'smtp_not_configured' };
  }

  const useDirectTls = Number(smtpConfig.port) === 465;
  let socket = useDirectTls
    ? tls.connect({ host: smtpConfig.host, port: smtpConfig.port, servername: smtpConfig.host })
    : net.createConnection({ host: smtpConfig.host, port: smtpConfig.port });

  socket.setTimeout(10000, () => socket.destroy(new Error('SMTP connection timed out')));

  try {
    const greeting = await readSmtpReply(socket);
    if (greeting.code !== 220) {
      throw new Error(`SMTP greeting failed (${greeting.code})`);
    }

    await sendSmtpCommand(socket, 'EHLO trustvault.local', [250]);

    if (!useDirectTls && Number(smtpConfig.port) === 587) {
      await sendSmtpCommand(socket, 'STARTTLS', [220]);
      socket = await new Promise((resolve, reject) => {
        const tlsSocket = tls.connect({ socket, servername: smtpConfig.host }, () =>
          resolve(tlsSocket)
        );
        tlsSocket.once('error', reject);
      });
      await sendSmtpCommand(socket, 'EHLO trustvault.local', [250]);
    }

    if (smtpConfig.user && smtpConfig.pass) {
      const authPlain = Buffer.from(`\0${smtpConfig.user}\0${smtpConfig.pass}`, 'utf8').toString(
        'base64'
      );
      await sendSmtpCommand(socket, `AUTH PLAIN ${authPlain}`, [235]);
    }

    await sendSmtpCommand(socket, `MAIL FROM:<${smtpConfig.from}>`, [250]);
    await sendSmtpCommand(socket, `RCPT TO:<${to}>`, [250, 251]);
    await sendSmtpCommand(socket, 'DATA', [354]);

    const body = [
      `From: TrustVault <${smtpConfig.from}>`,
      `To: <${to}>`,
      'Subject: TrustVault Password Reset',
      'Content-Type: text/plain; charset=utf-8',
      '',
      `Hello ${username},`,
      '',
      'Use this single-use link (valid for 15 minutes) to reset your TrustVault password:',
      resetUrl,
      '',
      'If you did not request this reset, you can safely ignore this email.',
      '.',
    ].join('\r\n');

    await sendSmtpCommand(socket, body, [250]);
    await sendSmtpCommand(socket, 'QUIT', [221]).catch(() => {});
    return { sent: true };
  } finally {
    socket.destroy();
  }
}
