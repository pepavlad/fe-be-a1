import { Transform } from 'class-transformer';
import { IsEmail, IsString, MaxLength } from 'class-validator';

import { transformEmail } from '@/modules/users/utils/normalize-email';
import { EMAIL_MAX_LENGTH } from '../registration.constants';

export class ResendDto {
  @Transform(transformEmail)
  @IsString()
  @MaxLength(EMAIL_MAX_LENGTH)
  @IsEmail()
  email!: string;
}
