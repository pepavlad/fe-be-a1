import {
  magicLinkEmail,
  otpEmail,
} from '@/modules/registration/templates/confirmation-email';

describe('confirmation email templates', () => {
  it('otp: carries the code and the lifetime in minutes', () => {
    const email = otpEmail('012345', 600);

    expect(email.subject).toBe('Подтверждение регистрации');
    expect(email.text).toContain('012345');
    expect(email.text).toContain('10 мин');
  });

  it('magic link: carries the url and the lifetime in minutes', () => {
    const url = 'https://app.example.com/confirm?token=abc';
    const email = magicLinkEmail(url, 600);

    expect(email.subject).toBe('Подтверждение регистрации');
    expect(email.text).toContain(url);
    expect(email.text).toContain('10 мин');
  });

  it('rounds a partial minute up', () => {
    expect(otpEmail('000000', 61).text).toContain('2 мин');
  });
});
