using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.PostgreSql.Internal;

internal readonly record struct PostgresVerifiedRecord(
   AuditRecord Record,
   bool HasInvalidSeverity);
