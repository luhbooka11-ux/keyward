// Outbound email. With SMTP configured, mail is sent for real; otherwise it is
// written to the server console (development) so flows remain usable locally.
import nodemailer from 'nodemailer';
import { config } from '../config.js';

export const devOutbox = []; // last messages when SMTP is not configured (used by tests)
export const mailConfigured = () => Boolean(config.smtp);

let transport;
function getTransport() {
  if (!transport) {
    transport = nodemailer.createTransport({
      host: config.smtp.host,
      port: config.smtp.port,
      secure: config.smtp.secure,
      auth: config.smtp.user ? { user: config.smtp.user, pass: config.smtp.pass } : undefined,
    });
  }
  return transport;
}

export async function sendMail({ to, subject, text }) {
  if (!config.smtp) {
    devOutbox.push({ to, subject, text, at: Date.now() });
    if (devOutbox.length > 50) devOutbox.shift();
    if (!config.isTest) console.log(`\n[mail:dev] To: ${to}\n[mail:dev] Subject: ${subject}\n${text}\n`);
    return { delivered: false };
  }
  try {
    await getTransport().sendMail({ from: config.smtp.from, to, subject, text });
    return { delivered: true };
  } catch (err) {
    console.error('[mail] delivery failed:', err.message);
    return { delivered: false, error: err.message };
  }
}
