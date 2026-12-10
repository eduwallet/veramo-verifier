import { MigrationInterface, QueryRunner } from 'typeorm'
import { migrationGetTableName } from './migration-functions.js'
import { Presentations1758721139150 } from './2.Presentations.js'
import { Verifiers1759493650000 } from './3.Verifiers.js'
import { VerMetadata1768311183222 } from './7.VerMetadata.js'
import { RedirectUris1789000000000 } from './8.RedirectUris.js'

// presentations and verifiers are configured using files only
export class DropConfigTables1796900000000 implements MigrationInterface {
  name = 'DropConfigTables1796900000000';

  async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.dropTable(migrationGetTableName(queryRunner, 'presentation'), true);
    await queryRunner.dropTable(migrationGetTableName(queryRunner, 'verifier'), true);
  }

  // recreates the (empty) tables
  async down(queryRunner: QueryRunner): Promise<void> {
    await new Presentations1758721139150().up(queryRunner);
    await new Verifiers1759493650000().up(queryRunner);
    await new VerMetadata1768311183222().up(queryRunner);
    await new RedirectUris1789000000000().up(queryRunner);
  }
}
