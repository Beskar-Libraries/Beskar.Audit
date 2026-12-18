using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Audit.EntityFrameworkCore.Configuration;

internal static class AuditEntityTypeBuilderExtensions
{
   extension<TEntity>(EntityTypeBuilder<TEntity> builder)
      where TEntity : class
   {
      public void ApplyTableMapping(string? explicitTableName, string defaultTableName, string? schema)
      {
         if (!string.IsNullOrWhiteSpace(explicitTableName))
         {
            builder.ToTable(explicitTableName, schema);
         }
         else if (!string.IsNullOrWhiteSpace(schema))
         {
            builder.ToTable(builder.Metadata.GetTableName() ?? defaultTableName, schema);
         }
      }
   }
}
