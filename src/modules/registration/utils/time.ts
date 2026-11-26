import { MS_PER_SECOND } from '../registration.constants';

export function addSeconds(date: Date, seconds: number): Date {
  return new Date(date.getTime() + seconds * MS_PER_SECOND);
}

export function elapsedMs(from: Date, to: Date): number {
  return to.getTime() - from.getTime();
}
