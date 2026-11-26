import { IsUUID } from 'class-validator';

export class ResendLoginDto {
  /** Validated here so a malformed id never reaches Postgres as a bad uuid cast. */
  @IsUUID('4')
  attemptId!: string;
}
