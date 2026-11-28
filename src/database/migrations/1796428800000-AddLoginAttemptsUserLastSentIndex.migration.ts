import { MigrationInterface, QueryRunner } from 'typeorm';

export class AddLoginAttemptsUserLastSentIndex1796428800000
  implements MigrationInterface
{
  name = 'AddLoginAttemptsUserLastSentIndex1796428800000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `CREATE INDEX "IDX_login_attempts_user_last_sent" ON "login_attempts" ("user_id", "last_sent_at") `,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `DROP INDEX "public"."IDX_login_attempts_user_last_sent"`,
    );
  }
}
