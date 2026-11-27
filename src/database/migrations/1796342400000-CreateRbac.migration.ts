import { MigrationInterface, QueryRunner } from "typeorm";

export class CreateRbac1796342400000 implements MigrationInterface {
    name = 'CreateRbac1796342400000'

    public async up(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`CREATE TABLE "roles" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "name" character varying(64) NOT NULL, "description" character varying(500), "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "UQ_roles_name" UNIQUE ("name"), CONSTRAINT "PK_roles" PRIMARY KEY ("id"))`);
        await queryRunner.query(`CREATE TABLE "user_roles" ("user_id" uuid NOT NULL, "role_id" uuid NOT NULL, "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "PK_user_roles" PRIMARY KEY ("user_id", "role_id"))`);
        await queryRunner.query(`CREATE INDEX "IDX_user_roles_role_id" ON "user_roles" ("role_id") `);
        await queryRunner.query(`CREATE TABLE "rbac_policy_state" ("id" smallint NOT NULL, "version" integer NOT NULL, CONSTRAINT "CHK_rbac_policy_state_singleton" CHECK ("id" = 1), CONSTRAINT "PK_rbac_policy_state" PRIMARY KEY ("id"))`);
        await queryRunner.query(`CREATE TABLE "permissions" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "name" character varying(64) NOT NULL, "description" character varying(500), "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "UQ_permissions_name" UNIQUE ("name"), CONSTRAINT "PK_permissions" PRIMARY KEY ("id"))`);
        await queryRunner.query(`CREATE TABLE "permission_actions" ("permission_id" uuid NOT NULL, "name" character varying(64) NOT NULL, CONSTRAINT "PK_permission_actions" PRIMARY KEY ("permission_id", "name"))`);
        await queryRunner.query(`CREATE TABLE "role_grants" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "role_id" uuid NOT NULL, "permission_id" uuid NOT NULL, "all_actions" boolean NOT NULL, "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "UQ_role_grants_role_permission" UNIQUE ("role_id", "permission_id"), CONSTRAINT "PK_role_grants" PRIMARY KEY ("id"))`);
        await queryRunner.query(`CREATE INDEX "IDX_role_grants_permission_id" ON "role_grants" ("permission_id") `);
        await queryRunner.query(`CREATE TABLE "role_grant_actions" ("grant_id" uuid NOT NULL, "action" character varying(64) NOT NULL, CONSTRAINT "PK_role_grant_actions" PRIMARY KEY ("grant_id", "action"))`);
        await queryRunner.query(`INSERT INTO "rbac_policy_state" ("id", "version") VALUES (1, 0)`);
        await queryRunner.query(`ALTER TABLE "user_roles" ADD CONSTRAINT "FK_user_roles_role_id" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE RESTRICT ON UPDATE NO ACTION`);
        await queryRunner.query(`ALTER TABLE "permission_actions" ADD CONSTRAINT "FK_permission_actions_permission_id" FOREIGN KEY ("permission_id") REFERENCES "permissions"("id") ON DELETE CASCADE ON UPDATE NO ACTION`);
        await queryRunner.query(`ALTER TABLE "role_grants" ADD CONSTRAINT "FK_role_grants_role_id" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE RESTRICT ON UPDATE NO ACTION`);
        await queryRunner.query(`ALTER TABLE "role_grants" ADD CONSTRAINT "FK_role_grants_permission_id" FOREIGN KEY ("permission_id") REFERENCES "permissions"("id") ON DELETE RESTRICT ON UPDATE NO ACTION`);
        await queryRunner.query(`ALTER TABLE "role_grant_actions" ADD CONSTRAINT "FK_role_grant_actions_grant_id" FOREIGN KEY ("grant_id") REFERENCES "role_grants"("id") ON DELETE CASCADE ON UPDATE NO ACTION`);
    }

    public async down(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`ALTER TABLE "role_grant_actions" DROP CONSTRAINT "FK_role_grant_actions_grant_id"`);
        await queryRunner.query(`ALTER TABLE "role_grants" DROP CONSTRAINT "FK_role_grants_permission_id"`);
        await queryRunner.query(`ALTER TABLE "role_grants" DROP CONSTRAINT "FK_role_grants_role_id"`);
        await queryRunner.query(`ALTER TABLE "permission_actions" DROP CONSTRAINT "FK_permission_actions_permission_id"`);
        await queryRunner.query(`ALTER TABLE "user_roles" DROP CONSTRAINT "FK_user_roles_role_id"`);
        await queryRunner.query(`DROP TABLE "role_grant_actions"`);
        await queryRunner.query(`DROP INDEX "public"."IDX_role_grants_permission_id"`);
        await queryRunner.query(`DROP TABLE "role_grants"`);
        await queryRunner.query(`DROP TABLE "permission_actions"`);
        await queryRunner.query(`DROP TABLE "permissions"`);
        await queryRunner.query(`DROP TABLE "rbac_policy_state"`);
        await queryRunner.query(`DROP INDEX "public"."IDX_user_roles_role_id"`);
        await queryRunner.query(`DROP TABLE "user_roles"`);
        await queryRunner.query(`DROP TABLE "roles"`);
    }

}
