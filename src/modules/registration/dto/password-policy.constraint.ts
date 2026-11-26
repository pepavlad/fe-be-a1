import {
  ValidatorConstraint,
  ValidatorConstraintInterface,
} from 'class-validator';

import { isPasswordPolicyValid } from '../utils/normalize';

@ValidatorConstraint({ name: 'passwordPolicy', async: false })
export class PasswordPolicyConstraint implements ValidatorConstraintInterface {
  validate(value: unknown): boolean {
    return typeof value === 'string' && isPasswordPolicyValid(value);
  }

  defaultMessage(): string {
    return 'password must be 8-72 bytes (UTF-8) and contain at least one letter and one digit';
  }
}
