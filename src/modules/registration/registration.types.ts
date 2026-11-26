import type { UserStatus } from '@/modules/users/users.types';

import {
  CONFIRMATION_TTL_SECONDS,
  ConfirmationMethod,
  RESEND_AFTER_SECONDS,
} from './registration.constants';

export interface ActivatedUserBody {
  id: string;
  email: string;
  status: UserStatus.Active;
}

export interface ConfirmationRequiredBody {
  confirmationRequired: true;
  method: ConfirmationMethod;
  attemptId: string;
  expiresInSeconds: typeof CONFIRMATION_TTL_SECONDS;
  resendAfterSeconds: typeof RESEND_AFTER_SECONDS;
}

export type RegisterResult =
  | { status: 201; body: ActivatedUserBody }
  | { status: 202; body: ConfirmationRequiredBody };
