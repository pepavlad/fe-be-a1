import { ConfirmationMethod } from '@/modules/registration/registration.constants';
import { RegistrationConfig } from '@/modules/registration/registration.config';

function createConfig(values: Record<string, unknown>) {
  const get = jest.fn((key: string) => values[key]);
  return { get, config: new RegistrationConfig({ get } as never) };
}

describe('RegistrationConfig', () => {
  it.each([
    [true, true],
    ['true', true],
    [false, false],
    ['false', false],
    [undefined, false],
  ])('confirmationEnabled: %p -> %p', (raw, expected) => {
    const { config } = createConfig({
      REGISTRATION_CONFIRMATION_ENABLED: raw,
    });

    expect(config.confirmationEnabled).toBe(expected);
  });

  it('method returns the configured ConfirmationMethod', () => {
    expect(
      createConfig({ REGISTRATION_CONFIRMATION_METHOD: 'magic_link' }).config
        .method,
    ).toBe(ConfirmationMethod.MagicLink);
    expect(
      createConfig({ REGISTRATION_CONFIRMATION_METHOD: 'otp' }).config.method,
    ).toBe(ConfirmationMethod.Otp);
  });

  it('exposes the link base url and the hmac secret', () => {
    const { config } = createConfig({
      CONFIRMATION_LINK_BASE_URL: 'https://app.example.com/c',
      CONFIRMATION_HMAC_SECRET: 's'.repeat(32),
    });

    expect(config.linkBaseUrl).toBe('https://app.example.com/c');
    expect(config.hmacSecret).toBe('s'.repeat(32));
  });

  it('reads lazily on every access, so a changed value is picked up', () => {
    const values: Record<string, unknown> = {
      REGISTRATION_CONFIRMATION_ENABLED: false,
    };
    const { config } = createConfig(values);

    expect(config.confirmationEnabled).toBe(false);
    values.REGISTRATION_CONFIRMATION_ENABLED = true;
    expect(config.confirmationEnabled).toBe(true);
  });
});
