import { Transform } from 'class-transformer';
import { IsEmail, IsNotEmpty, IsString, MaxLength } from 'class-validator';

import { transformEmail } from '@/modules/users/utils/normalize-email';

const EMAIL_MAX_LENGTH = 320;

export class LoginDto {
  @Transform(transformEmail)
  @IsString()
  @MaxLength(EMAIL_MAX_LENGTH)
  @IsEmail()
  email!: string;

  /** Not trimmed or normalized: compared exactly as typed. */
  @IsString()
  @IsNotEmpty()
  password!: string;
}
