import { MigrationInterface, QueryRunner } from 'typeorm';

export class CreateLoginAttempts1795651200000 implements MigrationInterface {
  name = 'CreateLoginAttempts1795651200000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `CREATE TABLE "login_attempts" ("id" uuid NOT NULL, "user_id" uuid NOT NULL, "method" character varying(16) NOT NULL, "secret_hash" character varying(64) NOT NULL, "last_sent_at" TIMESTAMP WITH TIME ZONE NOT NULL, "attempts" integer NOT NULL DEFAULT '0', "consumed_reason" character varying(32), "consumed_at" TIMESTAMP WITH TIME ZONE, "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "PK_login_attempts" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_login_attempts_open_user" ON "login_attempts" ("user_id") WHERE "consumed_reason" IS NULL`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `DROP INDEX "public"."UQ_login_attempts_open_user"`,
    );
    await queryRunner.query(`DROP TABLE "login_attempts"`);
  }
}
