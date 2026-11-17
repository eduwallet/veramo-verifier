import { MigrationInterface, QueryRunner, TableColumn } from 'typeorm'
import { migrationGetTableName } from './migration-functions.js'

export class RedirectUris1789000000000 implements MigrationInterface {
  name = 'RedirectUris1789000000000';
  public transaction = false;

  async up(queryRunner: QueryRunner): Promise<void> {
    if (!await queryRunner.hasColumn(migrationGetTableName(queryRunner, 'verifier'), 'allowed_redirect_uris')) {
      await queryRunner.addColumn(
          migrationGetTableName(queryRunner, 'verifier'),
          new TableColumn({ name: 'allowed_redirect_uris', type: 'text', isNullable: true})
      );
    }
  }

  async down(queryRunner: QueryRunner): Promise<void> {
    if (await queryRunner.hasColumn(migrationGetTableName(queryRunner, 'verifier'), 'allowed_redirect_uris')) {
      await queryRunner.dropColumn(migrationGetTableName(queryRunner, 'verifier'), 'allowed_redirect_uris');
    }
  }
}
