import { CreateDatabase1717127220001 } from './1.CreateDatabase.js';
import { Presentations1758721139150 } from './2.Presentations.js';
import { Verifiers1759493650000 } from './3.Verifiers.js';
import { DIDPath1760691999150 } from './4.DIDPath.js';
import { EncKey1762521078111 } from './5.EncKey.js';
import { Sessions1764077942111 } from './6.Sessions.js';
import { VerMetadata1768311183222 } from './7.VerMetadata.js';
import { RedirectUris1789000000000 } from './8.RedirectUris.js';
import { DropConfigTables1796900000000 } from './9.DropConfigTables.js';

export * from './migration-functions.js'

export const migrations = [
  CreateDatabase1717127220001,
  Presentations1758721139150,
  Verifiers1759493650000,
  DIDPath1760691999150,
  EncKey1762521078111,
  Sessions1764077942111,
  VerMetadata1768311183222,
  RedirectUris1789000000000,
  DropConfigTables1796900000000
]
