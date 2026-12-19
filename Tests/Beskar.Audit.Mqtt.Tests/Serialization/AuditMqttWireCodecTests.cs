using System.Buffers;
using System.Globalization;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Mqtt.Serialization;

namespace Beskar.Audit.Mqtt.Tests.Serialization;

public sealed class AuditMqttWireCodecTests
{
   private const int MaxPayloadBytes = 4 * 1024 * 1024;
   private const int MaxBatchRecords = 10_000;

   [Test]
   public async Task TryDeserializeRecordRejectsPayloadExceedingMaxPayloadBytes()
   {
      var oversized = new byte[MaxPayloadBytes + 1];
      Array.Fill(oversized, (byte)' ');

      var minimal = "{\"code\":\"ok\"}"u8;
      minimal.CopyTo(oversized);

      var ok = AuditMqttWireCodec.TryDeserializeRecord(oversized, out var record);

      await Assert.That(ok).IsFalse();
      await Assert.That(record).IsNull();
   }

   [Test]
   public async Task TryDeserializeRecordAcceptsValidPayloadAtExactMaxPayloadBytes()
   {
      var exact = new byte[MaxPayloadBytes];
      Array.Fill(exact, (byte)' ');

      var minimal = "{\"code\":\"exact.max\"}"u8;
      minimal.CopyTo(exact);

      var ok = AuditMqttWireCodec.TryDeserializeRecord(exact, out var record);

      await Assert.That(ok).IsTrue();
      await Assert.That(record).IsNotNull();
      await Assert.That(record!.EventCode).IsEqualTo("exact.max");
   }

   [Test]
   public async Task TryDeserializePayloadRejectsPayloadExceedingMaxPayloadBytes()
   {
      var oversized = new byte[MaxPayloadBytes + 1];
      Array.Fill(oversized, (byte)' ');

      var minimal = "{\"code\":\"ok\"}"u8;
      minimal.CopyTo(oversized);

      var destination = new List<AuditRecord>();
      var ok = AuditMqttWireCodec.TryDeserializePayload(oversized, destination, out var failedLines);

      await Assert.That(ok).IsFalse();
      await Assert.That(failedLines).IsEqualTo(1);
      await Assert.That(destination.Count).IsEqualTo(0);
   }

   [Test]
   public async Task TryDeserializePayloadRejectsBatchExceedingMaxBatchRecords()
   {
      var line = "{\"code\":\"b\"}\n"u8;
      var totalCount = MaxBatchRecords + 1;
      var payload = new byte[line.Length * totalCount];

      for (var i = 0; i < totalCount; i++)
      {
         line.CopyTo(payload.AsSpan(i * line.Length));
      }

      var destination = new List<AuditRecord>(MaxBatchRecords);
      var ok = AuditMqttWireCodec.TryDeserializePayload(payload, destination, out var failedLines);

      await Assert.That(ok).IsFalse();
      await Assert.That(failedLines).IsEqualTo(1);
      await Assert.That(destination.Count).IsEqualTo(MaxBatchRecords);
   }

   [Test]
   public async Task TryDeserializePayloadAcceptsExactMaxBatchRecordsWithTrailingBlankLines()
   {
      var line = "{\"code\":\"b\"}\n"u8;
      var trailer = "\r\n   \r\n"u8;
      var payload = new byte[(line.Length * MaxBatchRecords) + trailer.Length];

      for (var i = 0; i < MaxBatchRecords; i++)
      {
         line.CopyTo(payload.AsSpan(i * line.Length));
      }

      trailer.CopyTo(payload.AsSpan(line.Length * MaxBatchRecords));

      var destination = new List<AuditRecord>(MaxBatchRecords);
      var ok = AuditMqttWireCodec.TryDeserializePayload(payload, destination, out var failedLines);

      await Assert.That(ok).IsTrue();
      await Assert.That(failedLines).IsEqualTo(0);
      await Assert.That(destination.Count).IsEqualTo(MaxBatchRecords);
   }

   [Test]
   public async Task TryDeserializeRecordRejectsMissingAndEmptyEventCode()
   {
      var missingOk = AuditMqttWireCodec.TryDeserializeRecord("{}"u8, out var missing);
      var emptyOk = AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"\"}"u8, out var empty);
      var nullCodeOk = AuditMqttWireCodec.TryDeserializeRecord("{\"code\":null}"u8, out var nullCode);

      await Assert.That(missingOk).IsFalse();
      await Assert.That(missing).IsNull();
      await Assert.That(emptyOk).IsFalse();
      await Assert.That(empty).IsNull();
      await Assert.That(nullCodeOk).IsFalse();
      await Assert.That(nullCode).IsNull();
   }

   [Test]
   public async Task TryDeserializeRecordRejectsWhitespaceOnlyEventCode()
   {
      var ok = AuditMqttWireCodec.TryDeserializeRecord("""{"code":"   "}"""u8, out var record);

      await Assert.That(ok).IsFalse();
      await Assert.That(record).IsNull();
   }

   [Test]
   public async Task TryDeserializeRecordRejectsNonObjectRootsAndEmptyInputs()
   {
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord([] , out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("   \r\n\t  "u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("[]"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("123"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("null"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("\"text\""u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("true"u8, out _)).IsFalse();
   }

   [Test]
   public async Task TryDeserializeRecordRejectsTruncatedJson()
   {
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\""u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"unk\":"u8, out _)).IsFalse();
   }

   [Test]
   public async Task TryDeserializeRecordRejectsZeroNegativeAndNonNumericEventVersion()
   {
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"ver\":0}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"ver\":-5}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"ver\":\"1\"}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"ver\":1.5}"u8, out _)).IsFalse();
   }

   [Test]
   public async Task TryDeserializeRecordRejectsNegativeAndInvalidScopeSequence()
   {
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"seq\":-1}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"seq\":\"5\"}"u8, out _)).IsFalse();

      var zeroOk = AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"seq\":0}"u8, out var record);

      await Assert.That(zeroOk).IsTrue();
      await Assert.That(record!.ScopeSequence).IsEqualTo(AuditSequenceNumber.Genesis);
   }

   [Test]
   public async Task TryDeserializeRecordRejectsSeverityByteOverflowAndFallsBackForUndefinedEnum()
   {
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"sev\":256}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"sev\":-1}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"sev\":\"Info\"}"u8, out _)).IsFalse();

      var undefinedOk = AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"sev\":200}"u8, out var record);

      await Assert.That(undefinedOk).IsTrue();
      await Assert.That(record!.Severity).IsEqualTo(AuditSeverity.Info);
   }

   [Test]
   public async Task TryDeserializeRecordRejectsInvalidIdAndTimestamp()
   {
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"id\":\"not-a-guid\"}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"id\":123}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"id\":null}"u8, out _)).IsFalse();

      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"ts\":\"not-a-date\"}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"ts\":12345}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"ts\":null}"u8, out _)).IsFalse();
   }

   [Test]
   public async Task TryDeserializeRecordValidatesOperationIdNullAndInvalidValues()
   {
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"op\":\"not-a-guid\"}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"op\":42}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"op\":{}}"u8, out _)).IsFalse();

      var nullOpOk = AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"op\":null}"u8, out var nullOpRecord);

      await Assert.That(nullOpOk).IsTrue();
      await Assert.That(nullOpRecord!.OperationId).IsNull();
   }

   [Test]
   public async Task TryDeserializeRecordValidatesPreviousHashAndHashFields()
   {
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"ph\":\"not-a-hash\"}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"ph\":123}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"h\":\"zzzz\"}"u8, out _)).IsFalse();
      await Assert.That(AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"h\":true}"u8, out _)).IsFalse();

      var emptyHashesOk = AuditMqttWireCodec.TryDeserializeRecord(
         "{\"code\":\"a\",\"ph\":null,\"h\":\"\"}"u8,
         out var record);

      await Assert.That(emptyHashesOk).IsTrue();
      await Assert.That(record!.PreviousHash).IsEqualTo(AuditHash.Empty);
      await Assert.That(record.Hash).IsEqualTo(AuditHash.Empty);
   }

   [Test]
   public async Task TryDeserializeRecordRejectsInvalidTypesForCategoryAndNullableStringFields()
   {
      ReadOnlyMemory<byte>[] invalidCases =
      [
         "{\"code\":\"a\",\"cat\":null}"u8.ToArray(),
         "{\"code\":\"a\",\"cat\":1}"u8.ToArray(),
         "{\"code\":\"a\",\"st\":1}"u8.ToArray(),
         "{\"code\":\"a\",\"si\":true}"u8.ToArray(),
         "{\"code\":\"a\",\"act\":[]}"u8.ToArray(),
         "{\"code\":\"a\",\"tgt\":{}}"u8.ToArray(),
         "{\"code\":\"a\",\"sub\":5}"u8.ToArray(),
         "{\"code\":\"a\",\"msg\":false}"u8.ToArray(),
         "{\"code\":\"a\",\"pl\":9}"u8.ToArray(),
         "{\"code\":\"a\",\"ex\":3}"u8.ToArray(),
         "{\"code\":\"a\",\"tr\":1}"u8.ToArray(),
         "{\"code\":\"a\",\"cor\":2}"u8.ToArray(),
         "{\"code\":\"a\",\"ip\":4}"u8.ToArray(),
         "{\"code\":\"a\",\"ua\":6}"u8.ToArray()
      ];

      for (var i = 0; i < invalidCases.Length; i++)
      {
         await Assert.That(AuditMqttWireCodec.TryDeserializeRecord(invalidCases[i].Span, out _)).IsFalse();
      }
   }

   [Test]
   public async Task TryDeserializeRecordDefaultsNullOrWhitespacePayloadJsonToEmptyObject()
   {
      var nullPlOk = AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"pl\":null}"u8, out var nullPl);
      var emptyPlOk = AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"pl\":\"\"}"u8, out var emptyPl);
      var spacePlOk = AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"a\",\"pl\":\"   \"}"u8, out var spacePl);

      await Assert.That(nullPlOk).IsTrue();
      await Assert.That(nullPl!.PayloadJson).IsEqualTo("{}");
      await Assert.That(emptyPlOk).IsTrue();
      await Assert.That(emptyPl!.PayloadJson).IsEqualTo("{}");
      await Assert.That(spacePlOk).IsTrue();
      await Assert.That(spacePl!.PayloadJson).IsEqualTo("{}");
   }

   [Test]
   public async Task TryDeserializeRecordSkipsUnknownPrimitiveNestedObjectAndArrayProperties()
   {
      var json = """{"extraNum":42,"extraBool":true,"extraNull":null,"extraStr":"ignored","extraObj":{"deep":{"code":"spoofed","arr":[1,2,{"x":"y"}]}},"extraArr":[1,"two",{"nested":[3,4]}],"code":"real.event","cat":"sec"}"""u8;

      var ok = AuditMqttWireCodec.TryDeserializeRecord(json, out var record);

      await Assert.That(ok).IsTrue();
      await Assert.That(record).IsNotNull();
      await Assert.That(record!.EventCode).IsEqualTo("real.event");
      await Assert.That(record.Category).IsEqualTo("sec");
   }

   [Test]
   public async Task MinimalRecordWithOnlyEventCodePopulatesExpectedDefaults()
   {
      var ok = AuditMqttWireCodec.TryDeserializeRecord("{\"code\":\"min.event\"}"u8, out var record);

      await Assert.That(ok).IsTrue();
      await Assert.That(record).IsNotNull();
      await Assert.That(record!.Id).IsEqualTo(AuditRecordId.Empty);
      await Assert.That(record.OccurredAtUtc).IsEqualTo(default(DateTimeOffset));
      await Assert.That(record.EventCode).IsEqualTo("min.event");
      await Assert.That(record.EventVersion).IsEqualTo(1);
      await Assert.That(record.Category).IsEqualTo(string.Empty);
      await Assert.That(record.Severity).IsEqualTo(AuditSeverity.Info);
      await Assert.That(record.PayloadJson).IsEqualTo("{}");
      await Assert.That(record.ScopeType).IsNull();
      await Assert.That(record.ScopeId).IsNull();
      await Assert.That(record.ActorId).IsNull();
      await Assert.That(record.OperationId).IsNull();
      await Assert.That(record.ScopeSequence).IsEqualTo(AuditSequenceNumber.Genesis);
      await Assert.That(record.PreviousHash).IsEqualTo(AuditHash.Empty);
      await Assert.That(record.Hash).IsEqualTo(AuditHash.Empty);
   }

   [Test]
   public async Task TryDeserializePayloadHandlesBlankLinesAndCrLfLineEndings()
   {
      var r1 = Encoding.UTF8.GetString(AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "crlf.one", sequence: 1)));
      var r2 = Encoding.UTF8.GetString(AuditMqttWireCodec.SerializeRecord(MqttTestHarness.CreateRecord(eventCode: "crlf.two", sequence: 2)));
      var ndjson = Encoding.UTF8.GetBytes($"\r\n  \r\n{r1}\r\n\r\n   \t  \r\n{r2}\r\n\r\n");

      var destination = new List<AuditRecord>();
      var ok = AuditMqttWireCodec.TryDeserializePayload(ndjson, destination, out var failedLines);

      await Assert.That(ok).IsTrue();
      await Assert.That(failedLines).IsEqualTo(0);
      await Assert.That(destination.Count).IsEqualTo(2);
      await Assert.That(destination[0].EventCode).IsEqualTo("crlf.one");
      await Assert.That(destination[1].EventCode).IsEqualTo("crlf.two");
   }

   [Test]
   public async Task TryDeserializePayloadReturnsFalseForEmptyOrWhitespacePayload()
   {
      var destination = new List<AuditRecord>();

      var emptyOk = AuditMqttWireCodec.TryDeserializePayload([], destination, out var emptyFailed);
      var spaceOk = AuditMqttWireCodec.TryDeserializePayload("  \r\n\t\n  "u8, destination, out var spaceFailed);

      await Assert.That(emptyOk).IsFalse();
      await Assert.That(emptyFailed).IsEqualTo(0);
      await Assert.That(spaceOk).IsFalse();
      await Assert.That(spaceFailed).IsEqualTo(0);
      await Assert.That(destination.Count).IsEqualTo(0);
   }

   [Test]
   public async Task NdjsonFramingPreservesSingleLinePerRecordWithSpecialCharsNewlinesQuotesAndUtf8()
   {
      var first = new AuditRecord
      {
         Id = AuditRecordId.NewId(MqttTestHarness.FixedUtc),
         OccurredAtUtc = MqttTestHarness.FixedUtc,
         EventCode = "unicode.line\nbreak\"quote\\slash",
         EventVersion = 1,
         Category = "i18n",
         Severity = AuditSeverity.Notice,
         Message = "Line 1\nLine 2\r\n\"quoted\" \\ path 日本語 🚀 \u0000",
         PayloadJson = "{\"note\":\"line1\\nline2\",\"emoji\":\"🛡️\",\"quote\":\"a\\\"b\"}",
         ExtraJson = "{\"multi\":\"alpha\nbeta\"}",
         ScopeSequence = new AuditSequenceNumber(1),
         PreviousHash = AuditHash.Genesis,
         Hash = AuditHash.Parse(new string('b', 64), CultureInfo.InvariantCulture)
      };

      var second = MqttTestHarness.CreateRecord(eventCode: "second.clean", sequence: 2);

      var batchBytes = AuditMqttWireCodec.SerializeBatch([first, second]);
      var newlineCount = batchBytes.Count(static b => b == (byte)'\n');

      var decoded = new List<AuditRecord>();
      var ok = AuditMqttWireCodec.TryDeserializePayload(batchBytes, decoded, out var failedLines);

      await Assert.That(newlineCount).IsEqualTo(2);
      await Assert.That(ok).IsTrue();
      await Assert.That(failedLines).IsEqualTo(0);
      await Assert.That(decoded.Count).IsEqualTo(2);
      await Assert.That(decoded[0].EventCode).IsEqualTo(first.EventCode);
      await Assert.That(decoded[0].Message).IsEqualTo(first.Message);
      await Assert.That(decoded[0].PayloadJson).IsEqualTo(first.PayloadJson);
      await Assert.That(decoded[0].ExtraJson).IsEqualTo(first.ExtraJson);
      await Assert.That(decoded[1].EventCode).IsEqualTo("second.clean");
   }

   [Test]
   public async Task WriteRecordToBufferWriterMatchesSerializeRecordAndGuardsNullArguments()
   {
      var record = MqttTestHarness.CreateRecord(eventCode: "writer.single");
      var buffer = new ArrayBufferWriter<byte>();

      AuditMqttWireCodec.WriteRecord(buffer, record);
      var serialized = AuditMqttWireCodec.SerializeRecord(record);

      await Assert.That(buffer.WrittenSpan.SequenceEqual(serialized)).IsTrue();
      await Assert.That(() => AuditMqttWireCodec.WriteRecord(null!, record)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditMqttWireCodec.WriteRecord(buffer, null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditMqttWireCodec.SerializeRecord(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task WriteBatchToBufferWriterMatchesSerializeBatchAndHandlesEmptyAndNullGuards()
   {
      var first = MqttTestHarness.CreateRecord(eventCode: "writer.batch.1", sequence: 1);
      var second = MqttTestHarness.CreateRecord(eventCode: "writer.batch.2", sequence: 2);

      var emptyBuffer = new ArrayBufferWriter<byte>();
      AuditMqttWireCodec.WriteBatch(emptyBuffer, []);

      var batchBuffer = new ArrayBufferWriter<byte>();
      AuditMqttWireCodec.WriteBatch(batchBuffer, [first, second]);
      var serialized = AuditMqttWireCodec.SerializeBatch([first, second]);

      await Assert.That(emptyBuffer.WrittenCount).IsEqualTo(0);
      await Assert.That(batchBuffer.WrittenSpan.SequenceEqual(serialized)).IsTrue();
      await Assert.That(() => AuditMqttWireCodec.WriteBatch(null!, [first])).Throws<ArgumentNullException>();
      await Assert.That(() => AuditMqttWireCodec.WriteBatch(batchBuffer, null!)).Throws<ArgumentNullException>();

      var partialGuardBuffer = new ArrayBufferWriter<byte>();
      await Assert.That(() => AuditMqttWireCodec.WriteBatch(partialGuardBuffer, [first, null!])).Throws<ArgumentNullException>();
      await Assert.That(partialGuardBuffer.WrittenCount).IsEqualTo(0);
   }

   [Test]
   public async Task SerializeBatchHandlesEmptyAndGuardsNullArgumentsAndNullElements()
   {
      var empty = AuditMqttWireCodec.SerializeBatch([]);
      var record = MqttTestHarness.CreateRecord();

      await Assert.That(empty.Length).IsEqualTo(0);
      await Assert.That(() => AuditMqttWireCodec.SerializeBatch(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => AuditMqttWireCodec.SerializeBatch([record, null!])).Throws<ArgumentNullException>();
      await Assert.That(() => AuditMqttWireCodec.TryDeserializePayload("{}"u8, null!, out _)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task WriteRecordFollowedBySerializeRecordReusesPooledWriterCleanly()
   {
      var first = MqttTestHarness.CreateRecord(eventCode: "pool.first");
      var second = MqttTestHarness.CreateRecord(eventCode: "pool.second");

      var externalBuffer = new ArrayBufferWriter<byte>();
      AuditMqttWireCodec.WriteRecord(externalBuffer, first);

      var serializedSecond = AuditMqttWireCodec.SerializeRecord(second);
      var ok = AuditMqttWireCodec.TryDeserializeRecord(serializedSecond, out var decodedSecond);

      await Assert.That(ok).IsTrue();
      await Assert.That(decodedSecond!.EventCode).IsEqualTo("pool.second");
   }
}
