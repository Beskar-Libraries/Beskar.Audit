using System.Buffers;
using System.Globalization;
using System.Text.Json;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class AuditExtraFieldsWriterEdgeTests
{
   [Test]
   public async Task AddRawJsonRejectsEmptyAndWhitespaceSpans()
   {
      var buffer = new ArrayBufferWriter<byte>();

      using var jsonWriter = new Utf8JsonWriter(buffer);
      jsonWriter.WriteStartObject();

      var emptyThrew = false;

      try
      {
         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.AddRawJson("empty", ReadOnlySpan<byte>.Empty);
      }
      catch (JsonException)
      {
         emptyThrew = true;
      }

      var whitespaceThrew = false;

      try
      {
         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.AddRawJson("ws", "   \t\r\n  "u8);
      }
      catch (JsonException)
      {
         whitespaceThrew = true;
      }

      await Assert.That(emptyThrew).IsTrue();
      await Assert.That(whitespaceThrew).IsTrue();
   }

   [Test]
   public async Task AddRawJsonRejectsTrailingTokens()
   {
      var buffer = new ArrayBufferWriter<byte>();

      using var jsonWriter = new Utf8JsonWriter(buffer);
      jsonWriter.WriteStartObject();

      var objectTrailingThrew = false;

      try
      {
         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.AddRawJson("obj", "{\"a\":1}{\"b\":2}"u8);
      }
      catch (JsonException)
      {
         objectTrailingThrew = true;
      }

      var scalarTrailingThrew = false;

      try
      {
         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.AddRawJson("num", "123 456"u8);
      }
      catch (JsonException)
      {
         scalarTrailingThrew = true;
      }

      await Assert.That(objectTrailingThrew).IsTrue();
      await Assert.That(scalarTrailingThrew).IsTrue();
   }

   [Test]
   public async Task AddRawJsonRejectsIncompleteObject()
   {
      var buffer = new ArrayBufferWriter<byte>();

      using var jsonWriter = new Utf8JsonWriter(buffer);
      jsonWriter.WriteStartObject();

      var threw = false;

      try
      {
         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.AddRawJson("broken", "{\"a\":1"u8);
      }
      catch (JsonException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   public async Task AddRawJsonAcceptsArrayAndScalars()
   {
      var buffer = new ArrayBufferWriter<byte>();
      int count;

      using (var jsonWriter = new Utf8JsonWriter(buffer))
      {
         jsonWriter.WriteStartObject();

         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.AddRawJson("arr", "[1,2,3]"u8);
         extra.AddRawJson("num", "42.5"u8);
         extra.AddRawJson("str", "\"raw-text\""u8);
         extra.AddRawJson("boolVal", "false"u8);
         extra.AddRawJson("nullVal", "null"u8);
         count = extra.Count;

         jsonWriter.WriteEndObject();
         jsonWriter.Flush();
      }

      await Assert.That(count).IsEqualTo(5);

      using var doc = JsonDocument.Parse(buffer.WrittenMemory);
      var root = doc.RootElement;

      await Assert.That(root.GetProperty("arr").GetArrayLength()).IsEqualTo(3);
      await Assert.That(root.GetProperty("num").GetDouble()).IsEqualTo(42.5);
      await Assert.That(root.GetProperty("str").GetString()).IsEqualTo("raw-text");
      await Assert.That(root.GetProperty("boolVal").GetBoolean()).IsFalse();
      await Assert.That(root.GetProperty("nullVal").ValueKind).IsEqualTo(JsonValueKind.Null);
   }

   [Test]
   public async Task AddEscapesQuotesNewlinesControlCharsAndUnicode()
   {
      var buffer = new ArrayBufferWriter<byte>();
      var value = "quote\"slash\\line1\nline2\tctrl\u0001emoji\U0001F680umlaut\u00E4";

      using (var jsonWriter = new Utf8JsonWriter(buffer))
      {
         jsonWriter.WriteStartObject();

         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.Add("special", value);

         jsonWriter.WriteEndObject();
         jsonWriter.Flush();
      }

      using var doc = JsonDocument.Parse(buffer.WrittenMemory);

      await Assert.That(doc.RootElement.GetProperty("special").GetString()).IsEqualTo(value);
   }

   [Test]
   public async Task AddWritesFalseBoolean()
   {
      var buffer = new ArrayBufferWriter<byte>();

      using (var jsonWriter = new Utf8JsonWriter(buffer))
      {
         jsonWriter.WriteStartObject();

         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.Add("enabled", false);

         jsonWriter.WriteEndObject();
         jsonWriter.Flush();
      }

      using var doc = JsonDocument.Parse(buffer.WrittenMemory);

      await Assert.That(doc.RootElement.GetProperty("enabled").GetBoolean()).IsFalse();
   }

   [Test]
   public async Task AddHandlesExtremeNumericAndNegativeTimeSpanValues()
   {
      var buffer = new ArrayBufferWriter<byte>();
      var negativeSpan = -new TimeSpan(2, 3, 4, 5, 678);

      using (var jsonWriter = new Utf8JsonWriter(buffer))
      {
         jsonWriter.WriteStartObject();

         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.Add("minInt", int.MinValue);
         extra.Add("minLong", long.MinValue);
         extra.Add("maxUlong", ulong.MaxValue);
         extra.Add("minDec", decimal.MinValue);
         extra.Add("negSpan", negativeSpan);

         jsonWriter.WriteEndObject();
         jsonWriter.Flush();
      }

      using var doc = JsonDocument.Parse(buffer.WrittenMemory);
      var root = doc.RootElement;

      await Assert.That(root.GetProperty("minInt").GetInt32()).IsEqualTo(int.MinValue);
      await Assert.That(root.GetProperty("minLong").GetInt64()).IsEqualTo(long.MinValue);
      await Assert.That(root.GetProperty("maxUlong").GetUInt64()).IsEqualTo(ulong.MaxValue);
      await Assert.That(root.GetProperty("minDec").GetDecimal()).IsEqualTo(decimal.MinValue);
      await Assert.That(root.GetProperty("negSpan").GetString()).IsEqualTo(negativeSpan.ToString("c", CultureInfo.InvariantCulture));
   }

   [Test]
   public async Task AddHandlesLargePayloadExceedingFourKilobytes()
   {
      var buffer = new ArrayBufferWriter<byte>(64);
      var largeText = new string('X', 8192);

      using (var jsonWriter = new Utf8JsonWriter(buffer))
      {
         jsonWriter.WriteStartObject();

         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.Add("blob", largeText);

         jsonWriter.WriteEndObject();
         jsonWriter.Flush();
      }

      await Assert.That(buffer.WrittenCount).IsGreaterThan(8192);

      using var doc = JsonDocument.Parse(buffer.WrittenMemory);

      await Assert.That(doc.RootElement.GetProperty("blob").GetString()).IsEqualTo(largeText);
   }
}
