import { Transform } from 'class-transformer';
import { IsEmail, IsString, MaxLength, Validate } from 'class-validator';

import { transformEmail } from '../utils/normalize';
import { EMAIL_MAX_LENGTH } from '../registration.constants';
import { PasswordPolicyConstraint } from './password-policy.constraint';

export class RegisterDto {
  @Transform(transformEmail)
  @IsString()
  @MaxLength(EMAIL_MAX_LENGTH)
  @IsEmail()
  email!: string;

  @IsString()
  @Validate(PasswordPolicyConstraint)
  password!: string;
}
