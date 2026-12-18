using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Contracts.Tests.Primitives;

public sealed class AuditExtraFieldsWriterTests
{
   [Test]
   public async Task AllAddOverloadsSerializeExpectedJsonAndTrackCount()
   {
      var buffer = new ArrayBufferWriter<byte>(512);
      var fixedGuid = new Guid("11111111-2222-3333-4444-555555555555");
      var recordId = new AuditRecordId(fixedGuid);
      var dto = new DateTimeOffset(2026, 3, 14, 9, 26, 53, TimeSpan.Zero);
      var dt = new DateTime(2026, 3, 14, 9, 26, 53, DateTimeKind.Utc);
      var span = new TimeSpan(1, 2, 3, 4);

      int writtenCount;

      using (var jsonWriter = new Utf8JsonWriter(buffer))
      {
         jsonWriter.WriteStartObject();

         var extra = new AuditExtraFieldsWriter(jsonWriter);
         extra.Add("str", "hello");
         extra.Add("nullStr", (string?)null);
         extra.Add("spanStr", "world".AsSpan());
         extra.Add("utf8Str"u8, "bytes"u8);
         extra.Add("i32", 42);
         extra.Add("ni32Some", (int?)7);
         extra.Add("ni32Null", (int?)null);
         extra.Add("i64", 1234567890123L);
         extra.Add("ni64Some", (long?)99L);
         extra.Add("ni64Null", (long?)null);
         extra.Add("u64", 999UL);
         extra.Add("dbl", 3.5d);
         extra.Add("dec", 19.99m);
         extra.Add("flag", true);
         extra.Add("guid", fixedGuid);
         extra.Add("nguidSome", (Guid?)fixedGuid);
         extra.Add("nguidNull", (Guid?)null);
         extra.Add("recId", recordId);
         extra.Add("dto", dto);
         extra.Add("dt", dt);
         extra.Add("ts", span);
         extra.AddNull("explicitNull");
         extra.AddRawJson("nested", "{\"a\":1}"u8);

         writtenCount = extra.Count;

         jsonWriter.WriteEndObject();
         jsonWriter.Flush();
      }

      await Assert.That(writtenCount).IsEqualTo(23);

      using var doc = JsonDocument.Parse(buffer.WrittenMemory);
      var root = doc.RootElement;

      await Assert.That(root.GetProperty("str").GetString()).IsEqualTo("hello");
      await Assert.That(root.GetProperty("nullStr").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(root.GetProperty("spanStr").GetString()).IsEqualTo("world");
      await Assert.That(root.GetProperty("utf8Str").GetString()).IsEqualTo("bytes");
      await Assert.That(root.GetProperty("i32").GetInt32()).IsEqualTo(42);
      await Assert.That(root.GetProperty("ni32Some").GetInt32()).IsEqualTo(7);
      await Assert.That(root.GetProperty("ni32Null").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(root.GetProperty("i64").GetInt64()).IsEqualTo(1234567890123L);
      await Assert.That(root.GetProperty("ni64Some").GetInt64()).IsEqualTo(99L);
      await Assert.That(root.GetProperty("ni64Null").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(root.GetProperty("u64").GetUInt64()).IsEqualTo(999UL);
      await Assert.That(root.GetProperty("dbl").GetDouble()).IsEqualTo(3.5d);
      await Assert.That(root.GetProperty("dec").GetDecimal()).IsEqualTo(19.99m);
      await Assert.That(root.GetProperty("flag").GetBoolean()).IsTrue();
      await Assert.That(root.GetProperty("guid").GetGuid()).IsEqualTo(fixedGuid);
      await Assert.That(root.GetProperty("nguidSome").GetGuid()).IsEqualTo(fixedGuid);
      await Assert.That(root.GetProperty("nguidNull").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(root.GetProperty("recId").GetGuid()).IsEqualTo(fixedGuid);
      await Assert.That(root.GetProperty("dto").GetDateTimeOffset()).IsEqualTo(dto);
      await Assert.That(root.GetProperty("dt").GetDateTime()).IsEqualTo(dt);
      await Assert.That(root.GetProperty("ts").GetString()).IsEqualTo(span.ToString("c", CultureInfo.InvariantCulture));
      await Assert.That(root.GetProperty("explicitNull").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(root.GetProperty("nested").GetProperty("a").GetInt32()).IsEqualTo(1);
   }

   [Test]
   public async Task NullUtf8JsonWriterThrowsArgumentNullException()
   {
      await Assert.That(() => new AuditExtraFieldsWriter(null!)).Throws<ArgumentNullException>();
   }
}
