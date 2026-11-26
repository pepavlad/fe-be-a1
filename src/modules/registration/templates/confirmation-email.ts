import type { MailMessage } from '@/modules/mail/mail.types';

export type EmailContent = Omit<MailMessage, 'to'>;

const SUBJECT = 'Подтверждение регистрации';
const SECONDS_PER_MINUTE = 60;

export function otpEmail(code: string, ttlSeconds: number): EmailContent {
  return {
    subject: SUBJECT,
    text: `Ваш код подтверждения: ${code}\nКод действует ${minutes(ttlSeconds)} мин.`,
  };
}

export function magicLinkEmail(url: string, ttlSeconds: number): EmailContent {
  return {
    subject: SUBJECT,
    text: `Для подтверждения регистрации перейдите по ссылке:\n${url}\nСсылка действует ${minutes(ttlSeconds)} мин.`,
  };
}

function minutes(seconds: number): number {
  return Math.ceil(seconds / SECONDS_PER_MINUTE);
}
