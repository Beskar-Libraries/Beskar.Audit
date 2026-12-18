using Beskar.Audit.Contracts.Models;
using Beskar.Audit.EntityFrameworkCore.Entities;

namespace Beskar.Audit.EntityFrameworkCore.Internal;

internal readonly record struct EfCoreStagedAuditItem(
   AuditRecord Record,
   AuditEntryEntity Entry,
   AuditOutboxEntity? Outbox,
   EfCoreScopeHeadSnapshot? HeadSnapshot);
