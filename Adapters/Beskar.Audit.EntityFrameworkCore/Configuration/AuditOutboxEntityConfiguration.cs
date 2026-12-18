using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Audit.EntityFrameworkCore.Configuration;

/// <summary>
/// EF Core entity type configuration for <see cref="AuditOutboxEntity"/>.
/// </summary>
public sealed class AuditOutboxEntityConfiguration(BeskarAuditModelOptions? options = null)
   : IEntityTypeConfiguration<AuditOutboxEntity>
{
   private readonly BeskarAuditModelOptions _options = options ?? new BeskarAuditModelOptions();

   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<AuditOutboxEntity> builder)
   {
      ArgumentNullException.ThrowIfNull(builder);

      builder.ApplyTableMapping(_options.OutboxTableName, nameof(AuditOutboxEntity), _options.Schema);

      builder.HasKey(e => e.Id);

      builder.Property(e => e.PayloadLineJson).IsRequired();
      builder.Property(e => e.LastError).HasMaxLength(1024);

      builder.HasIndex(e => new { e.ProcessedAtUtcTicks, e.DeadLettered, e.NextAttemptAtUtcTicks });
      builder.HasIndex(e => e.AuditEntryId);
   }
}
