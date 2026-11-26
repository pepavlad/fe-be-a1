/** Reads what a confirmation email carries, for tests that capture MailService.send. */
export interface SentMail {
  to: string;
  subject: string;
  text: string;
}

const LINK_PATTERN = /https?:\/\/\S+/;
const OTP_PATTERN = /\b(\d{6})\b/;

export function linkIn(text: string): URL | null {
  const match = LINK_PATTERN.exec(text);
  return match ? new URL(match[0]) : null;
}

export function linkFrom(text: string): URL {
  const url = linkIn(text);
  if (!url) {
    throw new Error(`No link in mail text: ${text}`);
  }
  return url;
}

export function otpFrom(text: string): string {
  const match = OTP_PATTERN.exec(text);
  if (!match) {
    throw new Error(`No 6-digit code in mail text: ${text}`);
  }
  return match[1];
}
