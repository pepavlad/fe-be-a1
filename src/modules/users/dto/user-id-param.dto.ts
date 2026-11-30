import { IsString, Matches } from 'class-validator';

export class UserIdParamDto {
  @IsString()
  @Matches(/^[A-Za-z0-9_-]{1,128}$/)
  userId!: string;
}
