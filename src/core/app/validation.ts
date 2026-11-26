import { ValidationPipeOptions } from '@nestjs/common';

/** Shared by main.ts and the HTTP tests so they validate exactly alike. */
export const validationPipeOptions: ValidationPipeOptions = {
  whitelist: true,
  transform: true,
};
