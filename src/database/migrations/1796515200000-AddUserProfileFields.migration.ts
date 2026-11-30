import { MigrationInterface, QueryRunner } from "typeorm";

export class AddUserProfileFields1796515200000 implements MigrationInterface {
    name = 'AddUserProfileFields1796515200000'

    public async up(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`ALTER TABLE "users" ADD "display_name" character varying(80)`);
        await queryRunner.query(`ALTER TABLE "users" ADD "photo_key" character varying(512)`);
        await queryRunner.query(`ALTER TABLE "users" ADD "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()`);
    }

    public async down(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`ALTER TABLE "users" DROP COLUMN "updated_at"`);
        await queryRunner.query(`ALTER TABLE "users" DROP COLUMN "photo_key"`);
        await queryRunner.query(`ALTER TABLE "users" DROP COLUMN "display_name"`);
    }

}
