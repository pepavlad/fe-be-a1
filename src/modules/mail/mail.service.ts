import { Injectable } from '@nestjs/common';
import * as nodemailer from 'nodemailer';
import type { Transporter } from 'nodemailer';

import { ConfigService } from '@/core/config/config.service';

import { MailMessage } from './mail.types';

/**
 * Sends plain-text emails over SMTP. Knows nothing about what the email is
 * for: subject and text are built by the calling feature module.
 */
@Injectable()
export class MailService {
  private readonly transporter: Transporter;
  private readonly from: string;

  constructor(config: ConfigService) {
    const user = config.get('SMTP_USER');

    this.from = config.get('MAIL_FROM');
    this.transporter = nodemailer.createTransport({
      host: config.get('SMTP_HOST'),
      port: Number(config.get('SMTP_PORT')),
      auth: user ? { user, pass: config.get('SMTP_PASSWORD') } : undefined,
    });
  }

  async send(message: MailMessage): Promise<void> {
    await this.transporter.sendMail({ from: this.from, ...message });
  }
}
