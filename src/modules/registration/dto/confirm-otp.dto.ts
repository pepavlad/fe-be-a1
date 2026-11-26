import { IsString, IsUUID, Matches } from 'class-validator';

import { OTP_LENGTH } from '../registration.constants';

const OTP_PATTERN = new RegExp(`^\\d{${OTP_LENGTH}}$`);

export class ConfirmOtpDto {
  @IsUUID()
  attemptId!: string;

  @IsString()
  @Matches(OTP_PATTERN)
  code!: string;
}
