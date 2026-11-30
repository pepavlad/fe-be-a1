import { ConfigService } from '@/core/config/config.service';
import { s3ClientConfig } from '@/core/object-storage/s3-client-config';

const cfg = (values: Record<string, unknown>) =>
  ({ get: (k: string) => values[k] }) as unknown as ConfigService;

describe('s3ClientConfig', () => {
  const base = {
    OBJECT_STORAGE_S3_REGION: 'eu-1',
    OBJECT_STORAGE_S3_ENDPOINT: '',
    OBJECT_STORAGE_S3_FORCE_PATH_STYLE: false,
    OBJECT_STORAGE_S3_ACCESS_KEY_ID: '',
    OBJECT_STORAGE_S3_SECRET_ACCESS_KEY: '',
  };

  it('sets region, omits endpoint and credentials when unset', () => {
    const c = s3ClientConfig(cfg(base));
    expect(c.region).toBe('eu-1');
    expect(c.endpoint).toBeUndefined();
    expect(c.credentials).toBeUndefined();
    expect(c.forcePathStyle).toBe(false);
  });

  it('passes endpoint, forcePathStyle and credentials when set', () => {
    const c = s3ClientConfig(
      cfg({
        ...base,
        OBJECT_STORAGE_S3_ENDPOINT: 'http://minio:9000',
        OBJECT_STORAGE_S3_FORCE_PATH_STYLE: 'true',
        OBJECT_STORAGE_S3_ACCESS_KEY_ID: 'id',
        OBJECT_STORAGE_S3_SECRET_ACCESS_KEY: 'sec',
      }),
    );
    expect(c.endpoint).toBe('http://minio:9000');
    expect(c.forcePathStyle).toBe(true);
    expect(c.credentials).toEqual({
      accessKeyId: 'id',
      secretAccessKey: 'sec',
    });
  });

  it('needs both keys for credentials', () => {
    const c = s3ClientConfig(
      cfg({ ...base, OBJECT_STORAGE_S3_ACCESS_KEY_ID: 'id' }),
    );
    expect(c.credentials).toBeUndefined();
  });

  it('configures connection and request timeouts', () => {
    expect(s3ClientConfig(cfg(base)).requestHandler).toEqual({
      connectionTimeout: 3000,
      requestTimeout: 10000,
    });
  });
});
