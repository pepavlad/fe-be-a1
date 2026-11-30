export interface Config {
  PORT: number;
  NODE_ENV: 'development' | 'production';

  /**
   * Cookie secret
   */
  COOKIE_SECRET: string;

  /**
   * Health check options
   */
  HEALTH_CHECK_ENABLED?: boolean;

  /**
   * Throttler options
   */
  THROTTLE_GLOBAL_TTL?: number;
  THROTTLE_GLOBAL_LIMIT?: number;

  /**
   * Reverse proxy: trust X-Forwarded-For (only if the proxy overwrites it)
   */
  TRUST_PROXY?: boolean;

  /**
   * Registration options
   */
  REGISTRATION_CONFIRMATION_ENABLED?: boolean;
  REGISTRATION_CONFIRMATION_METHOD?: 'otp' | 'magic_link';
  REGISTRATION_THROTTLE_TTL?: number;
  REGISTRATION_THROTTLE_LIMIT?: number;

  /**
   * Email confirmation secrets and links
   */
  CONFIRMATION_HMAC_SECRET: string;
  CONFIRMATION_LINK_BASE_URL: string;

  /**
   * Login, JWT and auth options
   */
  LOGIN_EMAIL_CONFIRMATION_ENABLED?: boolean;
  LOGIN_EMAIL_CONFIRMATION_METHOD?: 'otp' | 'magic_link';
  LOGIN_CHALLENGE_HMAC_KEY: string;
  JWT_ACCESS_SECRET: string;
  JWT_REFRESH_SECRET: string;
  JWT_ISSUER: string;
  JWT_AUDIENCE: string;
  LOGIN_LINK_BASE_URL: string;
  /** Public https origin of this API, used to build photo URLs */
  PUBLIC_API_BASE_URL: string;
  AUTH_THROTTLE_TTL?: number;
  AUTH_THROTTLE_LIMIT?: number;
  /**
   * Exact trusted frontend origin (no path, no trailing slash); empty = same origin only
   */
  FRONTEND_ORIGIN?: string;
  AUTH_COOKIE_CROSS_SITE?: boolean;

  /**
   * RBAC: user who gets role `admin` from the one-time bootstrap; empty = skip
   */
  RBAC_BOOTSTRAP_ADMIN_USER_ID?: string;

  /**
   * Object storage: `local` is for one development instance only
   */
  OBJECT_STORAGE_DRIVER?: 'local' | 's3';
  OBJECT_STORAGE_LOCAL_DIR?: string;
  /** S3 driver: bucket and region are required when the driver is `s3` */
  OBJECT_STORAGE_S3_BUCKET?: string;
  OBJECT_STORAGE_S3_REGION?: string;
  /** Empty = AWS */
  OBJECT_STORAGE_S3_ENDPOINT?: string;
  OBJECT_STORAGE_S3_FORCE_PATH_STYLE?: boolean;
  /** Both or neither; empty = the SDK's default credential chain */
  OBJECT_STORAGE_S3_ACCESS_KEY_ID?: string;
  OBJECT_STORAGE_S3_SECRET_ACCESS_KEY?: string;

  /**
   * SMTP options
   */
  SMTP_HOST: string;
  SMTP_PORT: number;
  SMTP_USER?: string;
  SMTP_PASSWORD?: string;
  MAIL_FROM: string;

  /**
   * PostgreSQL database options
   */
  POSTGRES_HOST: string;
  POSTGRES_PORT: number;
  POSTGRES_USER: string;
  POSTGRES_PASSWORD: string;
  POSTGRES_DB: string;
  POSTGRES_SYNCHRONIZE?: boolean;
  POSTGRES_LOGGING?: boolean;
  POSTGRES_MIGRATIONS_RUN?: boolean;
}
