using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Audit.EntityFrameworkCore.Configuration;

/// <summary>
/// EF Core entity type configuration for <see cref="AuditSubjectKeyEntity"/>.
/// </summary>
public sealed class AuditSubjectKeyEntityConfiguration(BeskarAuditModelOptions? options = null)
   : IEntityTypeConfiguration<AuditSubjectKeyEntity>
{
   private readonly BeskarAuditModelOptions _options = options ?? new BeskarAuditModelOptions();

   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<AuditSubjectKeyEntity> builder)
   {
      ArgumentNullException.ThrowIfNull(builder);

      builder.ApplyTableMapping(_options.SubjectKeysTableName, nameof(AuditSubjectKeyEntity), _options.Schema);

      builder.HasKey(e => e.SubjectId);

      builder.Property(e => e.SubjectId).HasMaxLength(256).IsRequired();
   }
}
