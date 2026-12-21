import nodemailer from 'nodemailer';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function getSmtpConfig() {
  const host = process.env['SMTP_HOST']?.trim() ?? '';
  const port = Number(process.env['SMTP_PORT'] ?? 587);
  const user = process.env['SMTP_USER']?.trim() ?? '';
  const pass = process.env['SMTP_PASS']?.trim() ?? '';
  const from = process.env['SMTP_FROM']?.trim() || user || 'noreply@spytech94.local';
  const secure = process.env['SMTP_SECURE'] === 'true' || port === 465;
  const configured = Boolean(host && (user ? pass : true));
  return { host, port, user, pass, from, secure, configured };
}

export function getMailerStatus() {
  const cfg = getSmtpConfig();
  return {
    configured: cfg.configured,
    from: cfg.configured ? cfg.from : null,
    label: cfg.configured ? 'SMTP email delivery enabled' : 'SMTP not configured (manual share available)',
  };
}

export async function sendApprovalCredentialsEmail(input: {
  to: string;
  fullName: string;
  loginId: string;
  tempPassword: string;
  role: string;
  appUrl: string;
  reviewNote?: string;
}): Promise<{ status: 'sent' | 'manual_required' | 'failed'; error?: string }> {
  const cfg = getSmtpConfig();
  if (!cfg.configured) {
    return { status: 'manual_required' };
  }

  const transporter = nodemailer.createTransport({
    host: cfg.host,
    port: Number.isFinite(cfg.port) ? cfg.port : 587,
    secure: cfg.secure,
    ...(cfg.user ? { auth: { user: cfg.user, pass: cfg.pass } } : {}),
  });

  const safeName = escapeHtml(input.fullName);
  const safeLoginId = escapeHtml(input.loginId);
  const safePassword = escapeHtml(input.tempPassword);
  const safeRole = escapeHtml(input.role);
  const safeUrl = escapeHtml(input.appUrl);
  const safeNote = input.reviewNote ? escapeHtml(input.reviewNote) : '';

  const textBody = [
    `Hello ${input.fullName},`,
    '',
    'Your access request to the spytech94 SIEM platform has been approved by an administrator.',
    '',
    `Role: ${input.role}`,
    `Login ID: ${input.loginId}`,
    `Temporary Password: ${input.tempPassword}`,
    `Sign In URL: ${input.appUrl}`,
    input.reviewNote ? `Admin Note: ${input.reviewNote}` : '',
    '',
    'For security, please change your temporary password immediately after signing in.',
    '',
    '— spytech94 Security Operations',
  ]
    .filter(Boolean)
    .join('\n');

  const htmlBody = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #0f172a; max-width: 560px; margin: 0 auto; padding: 24px;">
      <h2 style="margin: 0 0 12px; font-size: 20px;">spytech94 SIEM — Access Approved</h2>
      <p style="margin: 0 0 16px; font-size: 14px; color: #334155;">
        Hello ${safeName}, your registration request has been approved by an administrator. Use the credentials below to sign in:
      </p>
      <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; font-size: 13px; line-height: 1.8;">
        <div><strong>Role:</strong> ${safeRole}</div>
        <div><strong>Login ID:</strong> <code>${safeLoginId}</code></div>
        <div><strong>Temporary Password:</strong> <code>${safePassword}</code></div>
        <div><strong>Sign In:</strong> <a href="${safeUrl}">${safeUrl}</a></div>
        ${safeNote ? `<div><strong>Admin Note:</strong> ${safeNote}</div>` : ''}
      </div>
      <p style="margin: 16px 0 0; font-size: 12px; color: #64748b;">
        Please change your temporary password immediately after your first sign-in.
      </p>
    </div>
  `;

  try {
    await transporter.sendMail({
      from: cfg.from,
      to: input.to,
      subject: 'Your spytech94 SIEM Login ID & Password',
      text: textBody,
      html: htmlBody,
    });
    return { status: 'sent' };
  } catch (error) {
    console.error('Failed to send approval email:', error);
    return {
      status: 'failed',
      error: error instanceof Error ? error.message : 'SMTP delivery failed.',
    };
  }
}

export async function sendRejectionEmail(input: {
  to: string;
  fullName: string;
  reviewNote?: string;
}): Promise<{ status: 'sent' | 'manual_required' | 'failed' }> {
  const cfg = getSmtpConfig();
  if (!cfg.configured) {
    return { status: 'manual_required' };
  }

  const transporter = nodemailer.createTransport({
    host: cfg.host,
    port: Number.isFinite(cfg.port) ? cfg.port : 587,
    secure: cfg.secure,
    ...(cfg.user ? { auth: { user: cfg.user, pass: cfg.pass } } : {}),
  });

  const textBody = [
    `Hello ${input.fullName},`,
    '',
    'Your access request for the spytech94 SIEM platform was not approved at this time.',
    input.reviewNote ? `Reason: ${input.reviewNote}` : '',
    '',
    'Contact your administrator if you believe this was an error.',
  ]
    .filter(Boolean)
    .join('\n');

  try {
    await transporter.sendMail({
      from: cfg.from,
      to: input.to,
      subject: 'spytech94 SIEM — Access Request Update',
      text: textBody,
    });
    return { status: 'sent' };
  } catch (error) {
    console.error('Failed to send rejection email:', error);
    return { status: 'failed' };
  }
}
