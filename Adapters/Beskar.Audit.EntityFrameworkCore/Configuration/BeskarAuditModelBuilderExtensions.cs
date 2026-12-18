using Beskar.Audit.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Configuration;

/// <summary>
/// Extension members applying all Beskar.Audit entity configurations onto an EF Core <see cref="ModelBuilder"/>.
/// </summary>
public static class BeskarAuditModelBuilderExtensions
{
   extension(ModelBuilder modelBuilder)
   {
      /// <summary>
      /// Applies the entity configurations for <see cref="AuditEntryEntity"/>, <see cref="AuditScopeHeadEntity"/>,
      /// <see cref="AuditOutboxEntity"/>, <see cref="AuditCheckpointEntity"/>, and <see cref="AuditSubjectKeyEntity"/>.
      /// </summary>
      public ModelBuilder ConfigureBeskarAudit(Action<BeskarAuditModelOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(modelBuilder);

         var options = new BeskarAuditModelOptions();
         configure?.Invoke(options);

         modelBuilder.ApplyConfiguration(new AuditEntryEntityConfiguration(options));
         modelBuilder.ApplyConfiguration(new AuditScopeHeadEntityConfiguration(options));
         modelBuilder.ApplyConfiguration(new AuditOutboxEntityConfiguration(options));
         modelBuilder.ApplyConfiguration(new AuditCheckpointEntityConfiguration(options));
         modelBuilder.ApplyConfiguration(new AuditSubjectKeyEntityConfiguration(options));

         return modelBuilder;
      }
   }
}
