using Beskar.Audit.Contracts.Models;

namespace Beskar.Audit.EntityFrameworkCore.Internal;

internal readonly record struct EfCoreVerifiedRecord(
   AuditRecord Record,
   bool HasInvalidSeverity);
