using System.Globalization;
using System.Text.Json;

namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Zero-boxing, span-first JSON writer for attaching ad-hoc extra fields to an audit record.
/// </summary>
public ref struct AuditExtraFieldsWriter(Utf8JsonWriter writer)
{
   private readonly Utf8JsonWriter _writer = writer ?? throw new ArgumentNullException(nameof(writer));
   private int _count;

   /// <summary>Gets the total number of extra fields written.</summary>
   public readonly int Count => _count;

   /// <summary>Writes a string field (or JSON null when <paramref name="value"/> is null).</summary>
   public void Add(ReadOnlySpan<char> name, string? value)
   {
      if (value is null)
      {
         _writer.WriteNull(name);
      }
      else
      {
         _writer.WriteString(name, value);
      }

      _count++;
   }

   /// <summary>Writes a character span string field.</summary>
   public void Add(ReadOnlySpan<char> name, ReadOnlySpan<char> value)
   {
      _writer.WriteString(name, value);
      _count++;
   }

   /// <summary>Writes a UTF-8 encoded property name and string value.</summary>
   public void Add(ReadOnlySpan<byte> utf8Name, ReadOnlySpan<byte> utf8Value)
   {
      _writer.WriteString(utf8Name, utf8Value);
      _count++;
   }

   /// <summary>Writes a 32-bit signed integer field.</summary>
   public void Add(ReadOnlySpan<char> name, int value)
   {
      _writer.WriteNumber(name, value);
      _count++;
   }

   /// <summary>Writes a nullable 32-bit signed integer field.</summary>
   public void Add(ReadOnlySpan<char> name, int? value)
   {
      if (value.HasValue)
      {
         _writer.WriteNumber(name, value.Value);
      }
      else
      {
         _writer.WriteNull(name);
      }

      _count++;
   }

   /// <summary>Writes a 64-bit signed integer field.</summary>
   public void Add(ReadOnlySpan<char> name, long value)
   {
      _writer.WriteNumber(name, value);
      _count++;
   }

   /// <summary>Writes a nullable 64-bit signed integer field.</summary>
   public void Add(ReadOnlySpan<char> name, long? value)
   {
      if (value.HasValue)
      {
         _writer.WriteNumber(name, value.Value);
      }
      else
      {
         _writer.WriteNull(name);
      }

      _count++;
   }

   /// <summary>Writes a 64-bit unsigned integer field.</summary>
   public void Add(ReadOnlySpan<char> name, ulong value)
   {
      _writer.WriteNumber(name, value);
      _count++;
   }

   /// <summary>Writes a double-precision floating-point field.</summary>
   public void Add(ReadOnlySpan<char> name, double value)
   {
      _writer.WriteNumber(name, value);
      _count++;
   }

   /// <summary>Writes a decimal field.</summary>
   public void Add(ReadOnlySpan<char> name, decimal value)
   {
      _writer.WriteNumber(name, value);
      _count++;
   }

   /// <summary>Writes a boolean field.</summary>
   public void Add(ReadOnlySpan<char> name, bool value)
   {
      _writer.WriteBoolean(name, value);
      _count++;
   }

   /// <summary>Writes a GUID field.</summary>
   public void Add(ReadOnlySpan<char> name, Guid value)
   {
      _writer.WriteString(name, value);
      _count++;
   }

   /// <summary>Writes a nullable GUID field.</summary>
   public void Add(ReadOnlySpan<char> name, Guid? value)
   {
      if (value.HasValue)
      {
         _writer.WriteString(name, value.Value);
      }
      else
      {
         _writer.WriteNull(name);
      }

      _count++;
   }

   /// <summary>Writes a strongly-typed <see cref="AuditRecordId"/> field.</summary>
   public void Add(ReadOnlySpan<char> name, AuditRecordId value)
   {
      _writer.WriteString(name, value.Value);
      _count++;
   }

   /// <summary>Writes an ISO-8601 <see cref="DateTimeOffset"/> field.</summary>
   public void Add(ReadOnlySpan<char> name, DateTimeOffset value)
   {
      _writer.WriteString(name, value);
      _count++;
   }

   /// <summary>Writes an ISO-8601 <see cref="DateTime"/> field.</summary>
   public void Add(ReadOnlySpan<char> name, DateTime value)
   {
      _writer.WriteString(name, value);
      _count++;
   }

   /// <summary>Writes a constant-format <see cref="TimeSpan"/> field without intermediate string allocation.</summary>
   public void Add(ReadOnlySpan<char> name, TimeSpan value)
   {
      Span<char> buffer = stackalloc char[64];

      if (value.TryFormat(buffer, out var written, "c", CultureInfo.InvariantCulture))
      {
         _writer.WriteString(name, buffer[..written]);
      }
      else
      {
         _writer.WriteString(name, value.ToString("c", CultureInfo.InvariantCulture));
      }

      _count++;
   }

   /// <summary>Writes an explicit JSON null field.</summary>
   public void AddNull(ReadOnlySpan<char> name)
   {
      _writer.WriteNull(name);
      _count++;
   }

   /// <summary>Writes a validated raw UTF-8 JSON value under <paramref name="name"/>.</summary>
   public void AddRawJson(ReadOnlySpan<char> name, ReadOnlySpan<byte> utf8JsonValue)
   {
      if (utf8JsonValue.IsEmpty)
      {
         throw new JsonException("Raw JSON value cannot be empty.");
      }

      var validator = new Utf8JsonReader(utf8JsonValue);

      if (!validator.Read())
      {
         throw new JsonException("Raw JSON value is invalid.");
      }

      if (validator.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
      {
         validator.Skip();
      }

      if (validator.Read())
      {
         throw new JsonException("Raw JSON value contains unexpected trailing tokens.");
      }

      _writer.WritePropertyName(name);
      _writer.WriteRawValue(utf8JsonValue, skipInputValidation: false);
      _count++;
   }
}
