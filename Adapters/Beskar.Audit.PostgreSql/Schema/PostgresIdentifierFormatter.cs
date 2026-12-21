using Beskar.Memory.Writers;

namespace Beskar.Audit.PostgreSql.Schema;

internal static class PostgresIdentifierFormatter
{
   private const int StackCharThreshold = 128;

   public static string QuoteIdentifier(ReadOnlySpan<char> identifier)
   {
      if (identifier.IsWhiteSpace())
      {
         throw new ArgumentException("PostgreSQL identifier cannot be empty or whitespace.", nameof(identifier));
      }

      if (identifier.IndexOf('\0') >= 0)
      {
         throw new ArgumentException("PostgreSQL identifier cannot contain NUL characters.", nameof(identifier));
      }

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         WriteQuotedIdentifier(ref writer, identifier);
         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static string QualifyTable(string tableName, string? schema)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(tableName);

      if (tableName.IndexOf('\0') >= 0)
      {
         throw new ArgumentException("PostgreSQL identifier cannot contain NUL characters.", nameof(tableName));
      }

      if (string.IsNullOrWhiteSpace(schema))
      {
         return QuoteIdentifier(tableName.AsSpan());
      }

      if (schema.IndexOf('\0') >= 0)
      {
         throw new ArgumentException("PostgreSQL identifier cannot contain NUL characters.", nameof(schema));
      }

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         WriteQuotedIdentifier(ref writer, schema.AsSpan());
         writer.Add('.');
         WriteQuotedIdentifier(ref writer, tableName.AsSpan());

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static string FormatColumn(string pascalName, bool useSnakeCase)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(pascalName);

      if (pascalName.IndexOf('\0') >= 0)
      {
         throw new ArgumentException("PostgreSQL identifier cannot contain NUL characters.", nameof(pascalName));
      }

      if (!useSnakeCase)
      {
         return QuoteIdentifier(pascalName.AsSpan());
      }

      var writer = new BufferWriter<char>(stackalloc char[StackCharThreshold]);

      try
      {
         writer.Add('"');

         for (var i = 0; i < pascalName.Length; i++)
         {
            var ch = pascalName[i];

            if (char.IsUpper(ch))
            {
               if (i > 0)
               {
                  writer.Add('_');
               }

               writer.Add(char.ToLowerInvariant(ch));
            }
            else if (ch == '"')
            {
               writer.Write("\"\"");
            }
            else
            {
               writer.Add(ch);
            }
         }

         writer.Add('"');
         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static void WriteQuotedIdentifier(ref BufferWriter<char> writer, ReadOnlySpan<char> identifier)
   {
      writer.Add('"');

      for (var i = 0; i < identifier.Length; i++)
      {
         var ch = identifier[i];
         writer.Add(ch);

         if (ch == '"')
         {
            writer.Add('"');
         }
      }

      writer.Add('"');
   }
}
