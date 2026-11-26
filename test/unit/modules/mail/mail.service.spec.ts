import * as nodemailer from 'nodemailer';

import { MailService } from '@/modules/mail/mail.service';

jest.mock('nodemailer');

const CONFIG: Record<string, string> = {
  SMTP_HOST: 'smtp.local',
  SMTP_PORT: '1025',
  SMTP_USER: '',
  SMTP_PASSWORD: '',
  MAIL_FROM: 'noreply@example.com',
};

const MESSAGE = {
  to: 'user@example.com',
  subject: 'Hello',
  text: 'Body text',
};

describe('MailService', () => {
  const sendMail = jest.fn();
  const createTransport = nodemailer.createTransport as jest.Mock;

  function createService(overrides: Record<string, string> = {}) {
    const values = { ...CONFIG, ...overrides };
    return new MailService({ get: (key: string) => values[key] } as never);
  }

  beforeEach(() => {
    sendMail.mockReset().mockResolvedValue(undefined);
    createTransport.mockReset().mockReturnValue({ sendMail });
  });

  it('builds the transport from config without auth when no user is set', () => {
    createService();

    expect(createTransport).toHaveBeenCalledWith(
      expect.objectContaining({ host: 'smtp.local', port: 1025 }),
    );
    const [options] = createTransport.mock.calls[0] as [{ auth?: unknown }];
    expect(options.auth).toBeUndefined();
  });

  it('uses auth when SMTP_USER is set', () => {
    createService({ SMTP_USER: 'u', SMTP_PASSWORD: 'p' });

    const [options] = createTransport.mock.calls[0] as [{ auth?: unknown }];
    expect(options.auth).toEqual({ user: 'u', pass: 'p' });
  });

  it('send passes recipient, subject and text through, from MAIL_FROM', async () => {
    await createService().send(MESSAGE);

    expect(sendMail).toHaveBeenCalledWith({
      from: 'noreply@example.com',
      to: 'user@example.com',
      subject: 'Hello',
      text: 'Body text',
    });
  });

  it('propagates transport failures', async () => {
    sendMail.mockRejectedValue(new Error('smtp down'));

    await expect(createService().send(MESSAGE)).rejects.toThrow('smtp down');
  });
});
