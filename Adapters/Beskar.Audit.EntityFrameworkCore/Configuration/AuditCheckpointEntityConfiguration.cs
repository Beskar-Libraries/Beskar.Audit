using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Audit.EntityFrameworkCore.Configuration;

/// <summary>
/// EF Core entity type configuration for <see cref="AuditCheckpointEntity"/>.
/// </summary>
public sealed class AuditCheckpointEntityConfiguration(BeskarAuditModelOptions? options = null)
   : IEntityTypeConfiguration<AuditCheckpointEntity>
{
   private readonly BeskarAuditModelOptions _options = options ?? new BeskarAuditModelOptions();

   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<AuditCheckpointEntity> builder)
   {
      ArgumentNullException.ThrowIfNull(builder);

      builder.ApplyTableMapping(_options.CheckpointsTableName, nameof(AuditCheckpointEntity), _options.Schema);

      builder.HasKey(e => e.Id);

      builder.Property(e => e.ScopeType).HasMaxLength(64).IsRequired();
      builder.Property(e => e.ScopeId).HasMaxLength(128).IsRequired();
      builder.Property(e => e.HeadHash).HasMaxLength(64).IsRequired();
      builder.Property(e => e.KeyId).HasMaxLength(128).IsRequired();
      builder.Property(e => e.Algorithm).HasMaxLength(32).IsRequired();
      builder.Property(e => e.SignatureBase64).HasMaxLength(512).IsRequired();

      builder.HasIndex(e => new { e.ScopeType, e.ScopeId, e.UpToSequence });
   }
}
