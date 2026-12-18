using System.Collections.Immutable;
using Beskar.Memory.Writers;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage;

namespace Beskar.Audit.EntityFrameworkCore.Bulk;

/// <summary>
/// Resolved relational table and delimited column metadata derived from an EF Core <see cref="IModel"/>.
/// </summary>
public readonly record struct EfCoreBulkTableMapping(
   string TableName,
   string? Schema,
   string QualifiedTableName,
   string DelimitedColumnList,
   ImmutableArray<string> DelimitedColumns)
{
   private const int StackCharThreshold = 512;

   /// <summary>
   /// Resolves the relational table name, schema, and provider-delimited column list for <paramref name="clrType"/>
   /// from <paramref name="db"/>'s model.
   /// </summary>
   public static EfCoreBulkTableMapping Resolve(
      DbContext db,
      ISqlGenerationHelper sql,
      Type clrType,
      ReadOnlySpan<string> propertyNames)
   {
      ArgumentNullException.ThrowIfNull(db);
      ArgumentNullException.ThrowIfNull(sql);
      ArgumentNullException.ThrowIfNull(clrType);

      var entityType = db.Model.FindEntityType(clrType)
         ?? throw new InvalidOperationException(
            $"Entity type '{clrType.Name}' is not mapped in DbContext '{db.GetType().Name}'. Call modelBuilder.ConfigureBeskarAudit().");

      var tableName = entityType.GetTableName()
         ?? throw new InvalidOperationException(
            $"Entity type '{clrType.Name}' is not mapped to a relational table.");

      var schema = entityType.GetSchema();
      var storeObject = StoreObjectIdentifier.Table(tableName, schema);
      var qualifiedTableName = sql.DelimitIdentifier(tableName, schema);

      var columnsBuilder = ImmutableArray.CreateBuilder<string>(propertyNames.Length);
      var columnListWriter = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         for (var i = 0; i < propertyNames.Length; i++)
         {
            var propertyName = propertyNames[i];
            var property = entityType.FindProperty(propertyName)
               ?? throw new InvalidOperationException(
                  $"Property '{propertyName}' was not found on mapped entity '{clrType.Name}'.");

            var columnName = property.GetColumnName(storeObject) ?? propertyName;
            var delimitedColumn = sql.DelimitIdentifier(columnName);

            columnsBuilder.Add(delimitedColumn);

            if (i > 0)
            {
               columnListWriter.Write(", ");
            }

            columnListWriter.Write(delimitedColumn);
         }

         var delimitedColumnList = columnListWriter.WrittenSpan.ToString();

         return new EfCoreBulkTableMapping(
            tableName,
            schema,
            qualifiedTableName,
            delimitedColumnList,
            columnsBuilder.MoveToImmutable());
      }
      finally
      {
         columnListWriter.Dispose();
      }
   }
}
