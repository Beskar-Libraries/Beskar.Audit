using System.Globalization;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;

namespace Beskar.Audit.Generator.Tests.Scenarios;

public sealed class ClrTypesAndPersonalDataExecutionTests
{
   [Test]
   public async Task AllPrimitivesAndTypeSafeIdsRoundTripNonNullValues()
   {
      var recorder = CreateRecorder();
      var guid = Guid.Parse("11223344-5566-7788-99aa-bbccddeeff00");
      var utcDateTime = new DateTime(2026, 6, 15, 10, 30, 45, DateTimeKind.Utc);
      var offset = new DateTimeOffset(2026, 6, 15, 12, 30, 45, TimeSpan.FromHours(2));
      var recordId = AuditRecordId.NewId();
      var operationId = AuditOperationId.NewId();
      var nullableRecordId = AuditRecordId.NewId();

      var ev = new AllPrimitivesEvent(
         BoolVal: true,
         NullableBool: false,
         SByteVal: -120,
         NullableSByte: 120,
         ByteVal: 250,
         NullableByte: 12,
         ShortVal: -32000,
         NullableShort: 32000,
         UShortVal: 65000,
         NullableUShort: 1000,
         IntVal: -2_000_000,
         NullableInt: 2_000_000,
         UIntVal: 4_000_000_000U,
         NullableUInt: 99U,
         LongVal: -9_000_000_000_000L,
         NullableLong: 9_000_000_000_000L,
         ULongVal: 18_000_000_000_000_000_000UL,
         NullableULong: 777UL,
         FloatVal: 3.5f,
         NullableFloat: -1.25f,
         DoubleVal: 12345.6789d,
         NullableDouble: -0.005d,
         DecimalVal: 9876543210.1234m,
         NullableDecimal: -42.50m,
         CharVal: 'Z',
         NullableChar: '!',
         GuidVal: guid,
         NullableGuid: guid,
         DateTimeVal: utcDateTime,
         NullableDateTime: utcDateTime,
         DateTimeOffsetVal: offset,
         NullableDateTimeOffset: offset,
         DateOnlyVal: new DateOnly(2026, 12, 31),
         NullableDateOnly: new DateOnly(2025, 1, 2),
         TimeOnlyVal: new TimeOnly(23, 59, 58, 123),
         NullableTimeOnly: new TimeOnly(0, 15, 30),
         TimeSpanVal: new TimeSpan(1, 2, 3, 4, 500),
         NullableTimeSpan: TimeSpan.FromSeconds(90),
         PlainEnumVal: StandardPlainEnum.Approved,
         NullablePlainEnum: StandardPlainEnum.Rejected,
         FlagsEnumVal: AuditFlagOptions.Read | AuditFlagOptions.Admin,
         UlongEnumVal: UlongBackedEnum.BeyondInt64Max,
         EndpointUri: new Uri("https://audit.beskar.dev/events/42"),
         RawBytes: [0, 1, 127, 255],
         SchemaVersion: new Version(2, 5, 1, 9),
         RecordIdVal: recordId,
         OperationIdVal: operationId,
         NullableRecordId: nullableRecordId);

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).Contains("https://audit.beskar.dev/events/42");
      await Assert.That(record.PayloadJson).Contains("2.5.1.9");
      await Assert.That(record.TryReadPayload<AllPrimitivesEvent>(out var restored)).IsTrue();

      await Assert.That(restored.BoolVal).IsTrue();
      await Assert.That(restored.NullableBool).IsFalse();
      await Assert.That(restored.SByteVal).IsEqualTo((sbyte)-120);
      await Assert.That(restored.NullableSByte).IsEqualTo((sbyte)120);
      await Assert.That(restored.ByteVal).IsEqualTo((byte)250);
      await Assert.That(restored.NullableByte).IsEqualTo((byte)12);
      await Assert.That(restored.ShortVal).IsEqualTo((short)-32000);
      await Assert.That(restored.NullableShort).IsEqualTo((short)32000);
      await Assert.That(restored.UShortVal).IsEqualTo((ushort)65000);
      await Assert.That(restored.NullableUShort).IsEqualTo((ushort)1000);
      await Assert.That(restored.IntVal).IsEqualTo(-2_000_000);
      await Assert.That(restored.NullableInt).IsEqualTo(2_000_000);
      await Assert.That(restored.UIntVal).IsEqualTo(4_000_000_000U);
      await Assert.That(restored.NullableUInt).IsEqualTo(99U);
      await Assert.That(restored.LongVal).IsEqualTo(-9_000_000_000_000L);
      await Assert.That(restored.NullableLong).IsEqualTo(9_000_000_000_000L);
      await Assert.That(restored.ULongVal).IsEqualTo(18_000_000_000_000_000_000UL);
      await Assert.That(restored.NullableULong).IsEqualTo(777UL);
      await Assert.That(restored.FloatVal).IsEqualTo(3.5f);
      await Assert.That(restored.NullableFloat).IsEqualTo(-1.25f);
      await Assert.That(restored.DoubleVal).IsEqualTo(12345.6789d);
      await Assert.That(restored.NullableDouble).IsEqualTo(-0.005d);
      await Assert.That(restored.DecimalVal).IsEqualTo(9876543210.1234m);
      await Assert.That(restored.NullableDecimal).IsEqualTo(-42.50m);
      await Assert.That(restored.CharVal).IsEqualTo('Z');
      await Assert.That(restored.NullableChar).IsEqualTo('!');
      await Assert.That(restored.GuidVal).IsEqualTo(guid);
      await Assert.That(restored.NullableGuid).IsEqualTo(guid);
      await Assert.That(restored.DateTimeVal).IsEqualTo(utcDateTime);
      await Assert.That(restored.DateTimeVal.Kind).IsEqualTo(DateTimeKind.Utc);
      await Assert.That(restored.NullableDateTime).IsEqualTo(utcDateTime);
      await Assert.That(restored.DateTimeOffsetVal).IsEqualTo(offset);
      await Assert.That(restored.NullableDateTimeOffset).IsEqualTo(offset);
      await Assert.That(restored.DateOnlyVal).IsEqualTo(new DateOnly(2026, 12, 31));
      await Assert.That(restored.NullableDateOnly).IsEqualTo(new DateOnly(2025, 1, 2));
      await Assert.That(restored.TimeOnlyVal).IsEqualTo(new TimeOnly(23, 59, 58, 123));
      await Assert.That(restored.NullableTimeOnly).IsEqualTo(new TimeOnly(0, 15, 30));
      await Assert.That(restored.TimeSpanVal).IsEqualTo(new TimeSpan(1, 2, 3, 4, 500));
      await Assert.That(restored.NullableTimeSpan).IsEqualTo(TimeSpan.FromSeconds(90));
      await Assert.That(restored.PlainEnumVal).IsEqualTo(StandardPlainEnum.Approved);
      await Assert.That(restored.NullablePlainEnum).IsEqualTo(StandardPlainEnum.Rejected);
      await Assert.That(restored.FlagsEnumVal).IsEqualTo(AuditFlagOptions.Read | AuditFlagOptions.Admin);
      await Assert.That(restored.UlongEnumVal).IsEqualTo(UlongBackedEnum.BeyondInt64Max);
      await Assert.That(restored.RawBytes).IsEquivalentTo([(byte)0, (byte)1, (byte)127, (byte)255]);
      await Assert.That(restored.RecordIdVal).IsEqualTo(recordId);
      await Assert.That(restored.OperationIdVal).IsEqualTo(operationId);
      await Assert.That(restored.NullableRecordId).IsEqualTo(nullableRecordId);
      await Assert.That(record.PayloadJson).Contains($"\"recordIdVal\":\"{recordId.ToString(null, CultureInfo.InvariantCulture)}\"");
      await Assert.That(record.PayloadJson).Contains($"\"operationIdVal\":\"{operationId.ToString(null, CultureInfo.InvariantCulture)}\"");
   }

   [Test]
   public async Task AllPrimitivesEventRoundTripsAllNullableFieldsAsNull()
   {
      var recorder = CreateRecorder();
      var ev = new AllPrimitivesEvent(
         BoolVal: false,
         NullableBool: null,
         SByteVal: 0,
         NullableSByte: null,
         ByteVal: 0,
         NullableByte: null,
         ShortVal: 0,
         NullableShort: null,
         UShortVal: 0,
         NullableUShort: null,
         IntVal: 0,
         NullableInt: null,
         UIntVal: 0U,
         NullableUInt: null,
         LongVal: 0L,
         NullableLong: null,
         ULongVal: 0UL,
         NullableULong: null,
         FloatVal: 0f,
         NullableFloat: null,
         DoubleVal: 0d,
         NullableDouble: null,
         DecimalVal: 0m,
         NullableDecimal: null,
         CharVal: 'a',
         NullableChar: null,
         GuidVal: Guid.Empty,
         NullableGuid: null,
         DateTimeVal: new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
         NullableDateTime: null,
         DateTimeOffsetVal: DateTimeOffset.UnixEpoch,
         NullableDateTimeOffset: null,
         DateOnlyVal: new DateOnly(2026, 1, 1),
         NullableDateOnly: null,
         TimeOnlyVal: TimeOnly.MinValue,
         NullableTimeOnly: null,
         TimeSpanVal: TimeSpan.Zero,
         NullableTimeSpan: null,
         PlainEnumVal: StandardPlainEnum.None,
         NullablePlainEnum: null,
         FlagsEnumVal: AuditFlagOptions.None,
         UlongEnumVal: UlongBackedEnum.Zero,
         EndpointUri: null,
         RawBytes: null,
         SchemaVersion: null,
         RecordIdVal: default,
         OperationIdVal: default,
         NullableRecordId: null);

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.TryReadPayload<AllPrimitivesEvent>(out var restored)).IsTrue();
      await Assert.That(restored.NullableBool).IsNull();
      await Assert.That(restored.NullableSByte).IsNull();
      await Assert.That(restored.NullableByte).IsNull();
      await Assert.That(restored.NullableShort).IsNull();
      await Assert.That(restored.NullableUShort).IsNull();
      await Assert.That(restored.NullableInt).IsNull();
      await Assert.That(restored.NullableUInt).IsNull();
      await Assert.That(restored.NullableLong).IsNull();
      await Assert.That(restored.NullableULong).IsNull();
      await Assert.That(restored.NullableFloat).IsNull();
      await Assert.That(restored.NullableDouble).IsNull();
      await Assert.That(restored.NullableDecimal).IsNull();
      await Assert.That(restored.NullableChar).IsNull();
      await Assert.That(restored.NullableGuid).IsNull();
      await Assert.That(restored.NullableDateTime).IsNull();
      await Assert.That(restored.NullableDateTimeOffset).IsNull();
      await Assert.That(restored.NullableDateOnly).IsNull();
      await Assert.That(restored.NullableTimeOnly).IsNull();
      await Assert.That(restored.NullableTimeSpan).IsNull();
      await Assert.That(restored.NullablePlainEnum).IsNull();
      await Assert.That(restored.EndpointUri).IsNull();
      await Assert.That(restored.RawBytes).IsNull();
      await Assert.That(restored.SchemaVersion).IsNull();
      await Assert.That(restored.NullableRecordId).IsNull();
   }

   [Test]
   public async Task AllPersonalDataTypesRoundTripEncryptDecryptAndCryptoShredding()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var recorder = new AuditRecorder(
         new InMemoryAuditSink(),
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
         personalDataProtector: protector);

      var guid = Guid.Parse("aabbccdd-1122-3344-5566-77889900aabb");
      var utcDateTime = new DateTime(2026, 4, 5, 6, 7, 8, DateTimeKind.Utc);
      var offset = new DateTimeOffset(2026, 4, 5, 8, 7, 8, TimeSpan.FromHours(2));
      var recordId = AuditRecordId.NewId();

      var ev = new AllPersonalDataTypesEvent(
         SubjectKey: "gdpr-user-1",
         PiiString: "sensitive-name",
         PiiBool: true,
         PiiSByte: -42,
         PiiByte: 200,
         PiiShort: -12345,
         PiiUShort: 54321,
         PiiInt: -987654,
         PiiUInt: 3000000000U,
         PiiLong: -1234567890123L,
         PiiULong: 12345678901234567890UL,
         PiiFloat: 2.5f,
         PiiDouble: 98.765d,
         PiiDecimal: 1234.56m,
         PiiChar: 'Q',
         PiiGuid: guid,
         PiiDateTime: utcDateTime,
         PiiDateTimeOffset: offset,
         PiiTimeSpan: new TimeSpan(2, 3, 4),
         PiiDateOnly: new DateOnly(1990, 5, 20),
         PiiTimeOnly: new TimeOnly(17, 45, 12),
         PiiEnum: StandardPlainEnum.Pending,
         PiiTag: new CustomTagId("pii-tag-7"),
         PiiRecordId: recordId);

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).DoesNotContain("sensitive-name");
      await Assert.That(record.PayloadJson).DoesNotContain("1990");
      await Assert.That(record.PayloadJson).DoesNotContain(guid.ToString());
      await Assert.That(record.PayloadJson).DoesNotContain(recordId.ToString(null, CultureInfo.InvariantCulture));

      await Assert.That(record.TryReadPayload<AllPersonalDataTypesEvent>(out var decrypted, protector: protector)).IsTrue();
      await Assert.That(decrypted.PiiString).IsEqualTo("sensitive-name");
      await Assert.That(decrypted.PiiBool).IsTrue();
      await Assert.That(decrypted.PiiSByte).IsEqualTo((sbyte)-42);
      await Assert.That(decrypted.PiiByte).IsEqualTo((byte)200);
      await Assert.That(decrypted.PiiShort).IsEqualTo((short)-12345);
      await Assert.That(decrypted.PiiUShort).IsEqualTo((ushort)54321);
      await Assert.That(decrypted.PiiInt).IsEqualTo(-987654);
      await Assert.That(decrypted.PiiUInt).IsEqualTo(3000000000U);
      await Assert.That(decrypted.PiiLong).IsEqualTo(-1234567890123L);
      await Assert.That(decrypted.PiiULong).IsEqualTo(12345678901234567890UL);
      await Assert.That(decrypted.PiiFloat).IsEqualTo(2.5f);
      await Assert.That(decrypted.PiiDouble).IsEqualTo(98.765d);
      await Assert.That(decrypted.PiiDecimal).IsEqualTo(1234.56m);
      await Assert.That(decrypted.PiiChar).IsEqualTo('Q');
      await Assert.That(decrypted.PiiGuid).IsEqualTo(guid);
      await Assert.That(decrypted.PiiDateTime).IsEqualTo(utcDateTime);
      await Assert.That(decrypted.PiiDateTimeOffset).IsEqualTo(offset);
      await Assert.That(decrypted.PiiTimeSpan).IsEqualTo(new TimeSpan(2, 3, 4));
      await Assert.That(decrypted.PiiDateOnly).IsEqualTo(new DateOnly(1990, 5, 20));
      await Assert.That(decrypted.PiiTimeOnly).IsEqualTo(new TimeOnly(17, 45, 12));
      await Assert.That(decrypted.PiiEnum).IsEqualTo(StandardPlainEnum.Pending);
      await Assert.That(decrypted.PiiTag).IsEqualTo(new CustomTagId("pii-tag-7"));
      await Assert.That(decrypted.PiiRecordId).IsEqualTo(recordId);

      keyStore.ShredSubject("gdpr-user-1");

      await Assert.That(record.TryReadPayload<AllPersonalDataTypesEvent>(out var shredded, protector: protector)).IsTrue();
      await Assert.That(shredded.PiiString).IsEqualTo("[ERASED]");
      await Assert.That(shredded.PiiBool).IsFalse();
      await Assert.That(shredded.PiiInt).IsEqualTo(0);
      await Assert.That(shredded.PiiLong).IsEqualTo(0L);
      await Assert.That(shredded.PiiDecimal).IsEqualTo(0m);
      await Assert.That(shredded.PiiChar).IsEqualTo('\0');
      await Assert.That(shredded.PiiGuid).IsEqualTo(Guid.Empty);
      await Assert.That(shredded.PiiDateTime).IsEqualTo(default(DateTime));
      await Assert.That(shredded.PiiDateTimeOffset).IsEqualTo(default(DateTimeOffset));
      await Assert.That(shredded.PiiTimeSpan).IsEqualTo(TimeSpan.Zero);
      await Assert.That(shredded.PiiDateOnly).IsEqualTo(default(DateOnly));
      await Assert.That(shredded.PiiTimeOnly).IsEqualTo(default(TimeOnly));
      await Assert.That(shredded.PiiEnum).IsEqualTo(default(StandardPlainEnum));
      await Assert.That(shredded.PiiTag).IsEqualTo(new CustomTagId("[ERASED]"));
      await Assert.That(shredded.PiiRecordId).IsEqualTo(default(AuditRecordId));
   }

   [Test]
   public async Task PersonalDataWithoutProtectorFallsBackToFullRedactionOnWrite()
   {
      var recorder = CreateRecorder();
      var ev = new AllPersonalDataTypesEvent(
         SubjectKey: "user-no-protector",
         PiiString: "plain-secret",
         PiiBool: true,
         PiiSByte: 1,
         PiiByte: 2,
         PiiShort: 3,
         PiiUShort: 4,
         PiiInt: 5,
         PiiUInt: 6U,
         PiiLong: 7L,
         PiiULong: 8UL,
         PiiFloat: 1f,
         PiiDouble: 2d,
         PiiDecimal: 3m,
         PiiChar: 'A',
         PiiGuid: Guid.NewGuid(),
         PiiDateTime: DateTime.UtcNow,
         PiiDateTimeOffset: DateTimeOffset.UtcNow,
         PiiTimeSpan: TimeSpan.FromMinutes(1),
         PiiDateOnly: new DateOnly(2026, 1, 1),
         PiiTimeOnly: new TimeOnly(1, 2, 3),
         PiiEnum: StandardPlainEnum.Approved,
         PiiTag: new CustomTagId("plain-tag"),
         PiiRecordId: AuditRecordId.NewId());

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).DoesNotContain("plain-secret");
      await Assert.That(record.PayloadJson).Contains("\"piiString\":\"***\"");
      await Assert.That(record.TryReadPayload<AllPersonalDataTypesEvent>(out var readBack, protector: null)).IsTrue();
      await Assert.That(readBack.PiiString).IsEqualTo("***");
      await Assert.That(readBack.PiiInt).IsEqualTo(0);
   }

   [Test]
   public async Task InterfaceCollectionsNestedStructsProtectionAndDepthCutoffRoundTrip()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var recorder = new AuditRecorder(
         new InMemoryAuditSink(),
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
         personalDataProtector: protector);

      var ev = new InterfaceCollectionsEvent(
         OwnerId: "owner-42",
         ReadOnlyStrings: ["ro1", "ro2"],
         MutableInts: [1, 2, 3],
         TagCollection: ["t1", "t2"],
         ReadOnlyInts: [9, 8],
         EnumerableStrings: ["e1", "e2"],
         MutableMap: new Dictionary<string, int> { ["k1"] = 10, ["k2"] = 20 },
         ReadOnlyMap: new Dictionary<string, string> { ["env"] = "prod" },
         NestedList: [new NestedAuditPayload("a", 1), new NestedAuditPayload("b", 2)],
         NestedMap: new Dictionary<string, NestedAuditPayload> { ["primary"] = new("p", 99) },
         NullableElements: ["ok", null, "tail"],
         IntKeyedMap: new Dictionary<int, string> { [1] = "one" },
         StructDetail: new NestedStructPayload("S1", 5),
         OptionalStructDetail: new NestedStructPayload("S2", 8),
         ProtectedDetail: new ProtectedNestedDetail("nested@example.com", "4111222233334444", "fp-nested"),
         DeepHierarchy: new DepthLevel1("L1", new DepthLevel2("L2", new DepthLevel3("L3", new DepthLevel4("L4")))));

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).DoesNotContain("nested@example.com");
      await Assert.That(record.PayloadJson).DoesNotContain("4111222233334444");
      await Assert.That(record.PayloadJson).DoesNotContain("fp-nested");
      await Assert.That(record.PayloadJson).Contains("enc:v1:owner-42:");

      using var doc = JsonDocument.Parse(record.PayloadJson);
      var root = doc.RootElement;

      await Assert.That(root.GetProperty("intKeyedMap").ValueKind).IsEqualTo(JsonValueKind.String);

      var level3 = root.GetProperty("deepHierarchy").GetProperty("level2").GetProperty("level3");

      await Assert.That(level3.ValueKind).IsEqualTo(JsonValueKind.Object);
      await Assert.That(level3.GetProperty("level4").ValueKind).IsEqualTo(JsonValueKind.String);
      await Assert.That(level3.GetProperty("level4").GetString()).IsEqualTo("Depth4:L4");

      await Assert.That(record.TryReadPayload<InterfaceCollectionsEvent>(out var restored, protector: protector)).IsTrue();
      await Assert.That(restored.ReadOnlyStrings).IsEquivalentTo(["ro1", "ro2"]);
      await Assert.That(restored.MutableInts).IsEquivalentTo([1, 2, 3]);
      await Assert.That(restored.TagCollection).IsEquivalentTo(["t1", "t2"]);
      await Assert.That(restored.ReadOnlyInts).IsEquivalentTo([9, 8]);
      await Assert.That(restored.EnumerableStrings).IsEquivalentTo(["e1", "e2"]);
      await Assert.That(restored.MutableMap["k1"]).IsEqualTo(10);
      await Assert.That(restored.MutableMap["k2"]).IsEqualTo(20);
      await Assert.That(restored.ReadOnlyMap["env"]).IsEqualTo("prod");
      await Assert.That(restored.NestedList).IsEquivalentTo([new NestedAuditPayload("a", 1), new NestedAuditPayload("b", 2)]);
      await Assert.That(restored.NestedMap["primary"]).IsEqualTo(new NestedAuditPayload("p", 99));
      await Assert.That(restored.NullableElements.Count).IsEqualTo(3);
      await Assert.That(restored.NullableElements[0]).IsEqualTo("ok");
      await Assert.That(restored.NullableElements[1]).IsNull();
      await Assert.That(restored.NullableElements[2]).IsEqualTo("tail");
      await Assert.That(restored.StructDetail).IsEqualTo(new NestedStructPayload("S1", 5));
      await Assert.That(restored.OptionalStructDetail).IsEqualTo(new NestedStructPayload("S2", 8));
      await Assert.That(restored.ProtectedDetail).IsNotNull();
      await Assert.That(restored.ProtectedDetail!.SecretEmail).IsEqualTo("nested@example.com");
      await Assert.That(restored.ProtectedDetail.CardLast4).EndsWith("4444");
      await Assert.That(restored.ProtectedDetail.DeviceFingerprint).IsNotEqualTo("fp-nested");
      await Assert.That(restored.DeepHierarchy!.Level1Name).IsEqualTo("L1");
      await Assert.That(restored.DeepHierarchy.Level2!.Level2Name).IsEqualTo("L2");
      await Assert.That(restored.DeepHierarchy.Level2.Level3!.Level3Name).IsEqualTo("L3");
      await Assert.That(restored.DeepHierarchy.Level2.Level3.Level4).IsNull();
   }

   [Test]
   public async Task NullableNestedStructSerializesNullAndReadsBackNull()
   {
      var recorder = CreateRecorder();
      var ev = new InterfaceCollectionsEvent(
         OwnerId: "owner-null",
         ReadOnlyStrings: [],
         MutableInts: [],
         TagCollection: [],
         ReadOnlyInts: [],
         EnumerableStrings: [],
         MutableMap: new Dictionary<string, int>(),
         ReadOnlyMap: new Dictionary<string, string>(),
         NestedList: [],
         NestedMap: new Dictionary<string, NestedAuditPayload>(),
         NullableElements: [],
         IntKeyedMap: null,
         StructDetail: new NestedStructPayload("Base", 1),
         OptionalStructDetail: null,
         ProtectedDetail: null,
         DeepHierarchy: null);

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).Contains("\"optionalStructDetail\":null");
      await Assert.That(record.TryReadPayload<InterfaceCollectionsEvent>(out var restored)).IsTrue();
      await Assert.That(restored.OptionalStructDetail).IsNull();
      await Assert.That(restored.ProtectedDetail).IsNull();
      await Assert.That(restored.DeepHierarchy).IsNull();
   }

   [Test]
   public async Task AllPrimitivesDiffSnapshotComparesAndWritesAllClrTypesAndReadOnlyDictionary()
   {
      var g1 = Guid.Parse("11111111-1111-1111-1111-111111111111");
      var g2 = Guid.Parse("22222222-2222-2222-2222-222222222222");
      var dt1 = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
      var dt2 = new DateTime(2026, 2, 2, 12, 0, 0, DateTimeKind.Utc);
      var dto1 = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
      var dto2 = new DateTimeOffset(2026, 2, 2, 12, 0, 0, TimeSpan.FromHours(1));
      var r1 = AuditRecordId.NewId();
      var r2 = AuditRecordId.NewId();

      var before = new AllPrimitivesDiffSnapshot(
         BoolVal: false,
         NullableBool: null,
         SByteVal: -1,
         ByteVal: 1,
         ShortVal: -2,
         UShortVal: 2,
         IntVal: -3,
         UIntVal: 3U,
         LongVal: -4L,
         ULongVal: 4UL,
         FloatVal: 1.5f,
         DoubleVal: 2.5d,
         DecimalVal: 3.5m,
         CharVal: 'A',
         GuidVal: g1,
         DateTimeVal: dt1,
         DateTimeOffsetVal: dto1,
         DateOnlyVal: new DateOnly(2026, 1, 1),
         TimeOnlyVal: new TimeOnly(1, 0, 0),
         TimeSpanVal: TimeSpan.FromMinutes(1),
         PlainEnumVal: StandardPlainEnum.Pending,
         FlagsEnumVal: AuditFlagOptions.Read,
         UlongEnumVal: UlongBackedEnum.Small,
         EndpointUri: new Uri("https://v1.example.com"),
         RawBytes: [1, 2],
         SchemaVersion: new Version(1, 0),
         RecordIdVal: r1,
         ReadOnlyMetrics: new Dictionary<string, int> { ["a"] = 1, ["b"] = 2 });

      var equalCopy = before with
      {
         RawBytes = [1, 2],
         ReadOnlyMetrics = new Dictionary<string, int> { ["b"] = 2, ["a"] = 1 }
      };

      var unchangedRecorder = CreateRecorder();
      var unchangedRecord = await unchangedRecorder.RecordDiffAsync("sys", "s1", "u1", "t1", in before, in equalCopy);

      await Assert.That(unchangedRecord).IsNull();

      var after = new AllPrimitivesDiffSnapshot(
         BoolVal: true,
         NullableBool: true,
         SByteVal: 10,
         ByteVal: 20,
         ShortVal: 30,
         UShortVal: 40,
         IntVal: 50,
         UIntVal: 60U,
         LongVal: 70L,
         ULongVal: 80UL,
         FloatVal: 9.5f,
         DoubleVal: 10.5d,
         DecimalVal: 11.5m,
         CharVal: 'Z',
         GuidVal: g2,
         DateTimeVal: dt2,
         DateTimeOffsetVal: dto2,
         DateOnlyVal: new DateOnly(2026, 12, 31),
         TimeOnlyVal: new TimeOnly(23, 59, 0),
         TimeSpanVal: TimeSpan.FromHours(2),
         PlainEnumVal: StandardPlainEnum.Approved,
         FlagsEnumVal: AuditFlagOptions.Read | AuditFlagOptions.Write,
         UlongEnumVal: UlongBackedEnum.BeyondInt64Max,
         EndpointUri: new Uri("https://v2.example.com"),
         RawBytes: [1, 2, 3],
         SchemaVersion: new Version(2, 0),
         RecordIdVal: r2,
         ReadOnlyMetrics: new Dictionary<string, int> { ["a"] = 1, ["b"] = 99 });

      var diffRecord = await unchangedRecorder.RecordDiffAsync("sys", "s1", "u1", "t1", in before, in after);

      await Assert.That(diffRecord).IsNotNull();

      using var doc = JsonDocument.Parse(diffRecord!.PayloadJson);
      var changes = doc.RootElement.GetProperty("changes");
      var fieldCount = changes.EnumerateObject().Count();

      await Assert.That(fieldCount).IsEqualTo(28);
      await Assert.That(changes.GetProperty("nullableBool").GetProperty("before").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(changes.GetProperty("nullableBool").GetProperty("after").GetBoolean()).IsTrue();
      await Assert.That(changes.GetProperty("ulongEnumVal").GetProperty("after").GetString()).IsEqualTo("BeyondInt64Max");
   }

   private static AuditRecorder CreateRecorder()
      => new(new InMemoryAuditSink(), new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });
}
