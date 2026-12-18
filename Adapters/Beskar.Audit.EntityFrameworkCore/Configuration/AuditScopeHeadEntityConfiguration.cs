using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Audit.EntityFrameworkCore.Configuration;

/// <summary>
/// EF Core entity type configuration for <see cref="AuditScopeHeadEntity"/>.
/// </summary>
public sealed class AuditScopeHeadEntityConfiguration(BeskarAuditModelOptions? options = null)
   : IEntityTypeConfiguration<AuditScopeHeadEntity>
{
   private readonly BeskarAuditModelOptions _options = options ?? new BeskarAuditModelOptions();

   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<AuditScopeHeadEntity> builder)
   {
      ArgumentNullException.ThrowIfNull(builder);

      builder.ApplyTableMapping(_options.ScopeHeadsTableName, nameof(AuditScopeHeadEntity), _options.Schema);

      builder.HasKey(e => e.ScopeKey);

      builder.Property(e => e.ScopeKey).HasMaxLength(200).IsRequired();
      builder.Property(e => e.ScopeType).HasMaxLength(64);
      builder.Property(e => e.ScopeId).HasMaxLength(128);
      builder.Property(e => e.LastHash).HasMaxLength(64).IsRequired();

      builder.Property(e => e.Version).IsConcurrencyToken();
   }
}
