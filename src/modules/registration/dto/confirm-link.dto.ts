import { IsString, Matches } from 'class-validator';

import { LINK_TOKEN_LENGTH } from '../registration.constants';

const LINK_TOKEN_PATTERN = new RegExp(`^[A-Za-z0-9_-]{${LINK_TOKEN_LENGTH}}$`);

export class ConfirmLinkDto {
  @IsString()
  @Matches(LINK_TOKEN_PATTERN)
  token!: string;
}
