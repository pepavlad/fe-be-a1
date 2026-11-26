import { Transform } from 'class-transformer';
import { IsEmail, IsString, MaxLength } from 'class-validator';

import { transformEmail } from '../utils/normalize';
import { EMAIL_MAX_LENGTH } from '../registration.constants';

export class ResendDto {
  @Transform(transformEmail)
  @IsString()
  @MaxLength(EMAIL_MAX_LENGTH)
  @IsEmail()
  email!: string;
}
