using Beskar.Audit.EntityFrameworkCore.Entities;
using Beskar.Audit.EntityFrameworkCore.Enums;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Audit.EntityFrameworkCore.Configuration;

/// <summary>
/// EF Core entity type configuration for <see cref="AuditEntryEntity"/>.
/// </summary>
public sealed class AuditEntryEntityConfiguration(BeskarAuditModelOptions? options = null)
   : IEntityTypeConfiguration<AuditEntryEntity>
{
   private readonly BeskarAuditModelOptions _options = options ?? new BeskarAuditModelOptions();

   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<AuditEntryEntity> builder)
   {
      ArgumentNullException.ThrowIfNull(builder);

      builder.ApplyTableMapping(_options.EntriesTableName, nameof(AuditEntryEntity), _options.Schema);

      builder.HasKey(e => e.Id);

      builder.Property(e => e.EventCode).HasMaxLength(128).IsRequired();
      builder.Property(e => e.Category).HasMaxLength(64).IsRequired();
      builder.Property(e => e.ScopeType).HasMaxLength(64);
      builder.Property(e => e.ScopeId).HasMaxLength(128);
      builder.Property(e => e.ActorId).HasMaxLength(128);
      builder.Property(e => e.TargetId).HasMaxLength(128);
      builder.Property(e => e.SubjectId).HasMaxLength(128);
      builder.Property(e => e.Message).HasMaxLength(1024);
      builder.Property(e => e.PayloadJson).IsRequired();
      builder.Property(e => e.TraceId).HasMaxLength(128);
      builder.Property(e => e.CorrelationId).HasMaxLength(128);
      builder.Property(e => e.ClientIp).HasMaxLength(64);
      builder.Property(e => e.UserAgent).HasMaxLength(512);
      builder.Property(e => e.PreviousHash).HasMaxLength(64);
      builder.Property(e => e.Hash).HasMaxLength(64);

      builder.HasIndex(e => new { e.ScopeType, e.ScopeId, e.OccurredAtUtcTicks });

      if (_options.IndexProfile is AuditIndexProfile.Full or AuditIndexProfile.HighThroughput)
      {
         builder.HasIndex(e => new { e.ScopeType, e.ScopeId, e.ScopeSequence });
      }

      if (_options.IndexProfile == AuditIndexProfile.Full)
      {
         builder.HasIndex(e => new { e.ActorId, e.OccurredAtUtcTicks });
         builder.HasIndex(e => new { e.TargetId, e.OccurredAtUtcTicks });
         builder.HasIndex(e => new { e.OperationId, e.OccurredAtUtcTicks });
         builder.HasIndex(e => new { e.EventCode, e.OccurredAtUtcTicks });
         builder.HasIndex(e => new { e.Severity, e.OccurredAtUtcTicks });
         builder.HasIndex(e => e.OccurredAtUtcTicks);
      }
   }
}
