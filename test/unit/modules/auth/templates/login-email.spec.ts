import {
  loginLinkEmail,
  loginOtpEmail,
} from '@/modules/auth/templates/login-email';

describe('login email templates', () => {
  it('puts the code and the TTL in minutes into the OTP mail', () => {
    const mail = loginOtpEmail('123456', 600);

    expect(mail.subject).toBe('Подтверждение входа');
    expect(mail.text).toContain('123456');
    expect(mail.text).toContain('10 мин');
  });

  it('puts the url and the TTL in minutes into the link mail', () => {
    const mail = loginLinkEmail('https://app.example.com/x#token=a.b', 600);

    expect(mail.subject).toBe('Подтверждение входа');
    expect(mail.text).toContain('https://app.example.com/x#token=a.b');
    expect(mail.text).toContain('10 мин');
  });
});
