using System.Buffers;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Generated;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;

namespace Beskar.Audit.Generator.Tests.Scenarios;

public sealed class TypeShapesAndDiffExecutionTests
{
   [Test]
   public async Task ReadonlyPartialStructEventRoundTripsAtRuntime()
   {
      var recorder = CreateRecorder();
      var ev = new ReadonlyStructEvent { ActorId = "actor-struct", Count = 17 };

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.EventCode).IsEqualTo("shape.readonly.struct");
      await Assert.That(record.ActorId).IsEqualTo("actor-struct");
      await Assert.That(record.Message).IsEqualTo("Struct actor-struct -> 17");
      await Assert.That(record.TryReadPayload<ReadonlyStructEvent>(out var restored)).IsTrue();
      await Assert.That(restored.ActorId).IsEqualTo("actor-struct");
      await Assert.That(restored.Count).IsEqualTo(17);
   }

   [Test]
   public async Task MutablePartialRecordStructEventRoundTripsAtRuntime()
   {
      var recorder = CreateRecorder();

      var record = await recorder.RecordMutableRecordStructAsync("alpha", 99);

      await Assert.That(record.EventCode).IsEqualTo("shape.mutable.recordstruct");
      await Assert.That(record.TryReadPayload<MutableRecordStructEvent>(out var restored)).IsTrue();
      await Assert.That(restored.Label).IsEqualTo("alpha");
      await Assert.That(restored.Sequence).IsEqualTo(99);
   }

   [Test]
   public async Task PartialClassEventHandlesRequiredComputedPrivateSetStaticAndIndexer()
   {
      var recorder = CreateRecorder();
      var ev = new PartialClassEvent { RequiredTitle = "Report", OptionalScore = 42 };
      ev.UpdateStamp("custom-stamp");

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).Contains("\"requiredTitle\":\"Report\"");
      await Assert.That(record.PayloadJson).Contains("\"optionalScore\":42");
      await Assert.That(record.PayloadJson).Contains("\"internalStamp\":\"custom-stamp\"");
      await Assert.That(record.PayloadJson).Contains("\"computedSummary\":\"Report:42\"");
      await Assert.That(record.PayloadJson).DoesNotContain("staticConstant");
      await Assert.That(record.PayloadJson).DoesNotContain("never-serialized");

      await Assert.That(record.TryReadPayload<PartialClassEvent>(out var restored)).IsTrue();
      await Assert.That(restored.RequiredTitle).IsEqualTo("Report");
      await Assert.That(restored.OptionalScore).IsEqualTo(42);
      await Assert.That(restored.InternalStamp).IsEqualTo("initial-stamp");
      await Assert.That(restored.ComputedSummary).IsEqualTo("Report:42");
   }

   [Test]
   public async Task MutablePartialStructEventRoundTripsAtRuntime()
   {
      var recorder = CreateRecorder();
      var ev = new MutableStructEvent { Key = "k-1", Version = 555L };

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.TryReadPayload<MutableStructEvent>(out var restored)).IsTrue();
      await Assert.That(restored.Key).IsEqualTo("k-1");
      await Assert.That(restored.Version).IsEqualTo(555L);
   }

   [Test]
   public async Task GlobalNamespaceEventRoundTripsAndFormatsAtRuntime()
   {
      var recorder = CreateRecorder();

      var record = await recorder.RecordGlobalNamespaceAsync("global-hit", 3);

      await Assert.That(record.EventCode).IsEqualTo("shape.global.event");
      await Assert.That(record.Message).IsEqualTo("Global global-hit");
      await Assert.That(record.TryReadPayload<GlobalNamespaceEvent>(out var restored)).IsTrue();
      await Assert.That(restored.Marker).IsEqualTo("global-hit");
      await Assert.That(restored.Rank).IsEqualTo(3);
      await Assert.That(AuditEventCatalog.FormatRecord(record, "de")).IsEqualTo("GlobalDE global-hit");
   }

   [Test]
   public async Task ThreeLevelNestedAndProtectedInternalEventsRoundTripAtRuntime()
   {
      var recorder = CreateRecorder();

      var deepRecord = await recorder.RecordInnerNestedAsync("leaf-node", 3);
      var protIntEvent = new MultiLevelContainer.ProtectedInternalNestedEvent("pi-7");
      var protIntRecord = await recorder.RecordAsync(in protIntEvent);

      await Assert.That(deepRecord.TryReadPayload<MultiLevelContainer.MiddleContainer.InnerNestedEvent>(out var deepRestored)).IsTrue();
      await Assert.That(deepRestored.Leaf).IsEqualTo("leaf-node");
      await Assert.That(deepRestored.Depth).IsEqualTo(3);

      await Assert.That(protIntRecord.TryReadPayload<MultiLevelContainer.ProtectedInternalNestedEvent>(out var piRestored)).IsTrue();
      await Assert.That(piRestored.Code).IsEqualTo("pi-7");
      await Assert.That(AuditEventCatalog.FormatRecord(protIntRecord, "de")).IsEqualTo("ProtIntDE pi-7");
   }

   [Test]
   public async Task DerivedEventInheritsBasePropertiesAndRoleAttributes()
   {
      var recorder = CreateRecorder();
      var ev = new DerivedAuditEvent
      {
         ActorId = "u-base",
         BaseTag = "v1",
         TargetId = "t-derived",
         DerivedNote = "updated"
      };

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.ActorId).IsEqualTo("u-base");
      await Assert.That(record.TargetId).IsEqualTo("t-derived");
      await Assert.That(record.SubjectId).IsEqualTo("t-derived");
      await Assert.That(record.Message).IsEqualTo("u-base -> updated");
      await Assert.That(record.TryReadPayload<DerivedAuditEvent>(out var restored)).IsTrue();
      await Assert.That(restored.ActorId).IsEqualTo("u-base");
      await Assert.That(restored.BaseTag).IsEqualTo("v1");
      await Assert.That(restored.TargetId).IsEqualTo("t-derived");
      await Assert.That(restored.DerivedNote).IsEqualTo("updated");
   }

   [Test]
   public async Task NonPrimaryParameterizedCtorEventRoundTripsAtRuntime()
   {
      var recorder = CreateRecorder();

      var record = await recorder.RecordNonPrimaryCtorAsync("ctor-actor", 204);

      await Assert.That(record.ActorId).IsEqualTo("ctor-actor");
      await Assert.That(record.TryReadPayload<NonPrimaryCtorEvent>(out var restored)).IsTrue();
      await Assert.That(restored.ActorId).IsEqualTo("ctor-actor");
      await Assert.That(restored.Code).IsEqualTo(204);
   }

   [Test]
   public async Task DefaultParameterLiteralsCompileExecuteAndPreserveDefaults()
   {
      var method = typeof(AuditRecorderExtensions).GetMethod("RecordDefaultLiteralsAsync");

      await Assert.That(method).IsNotNull();

      var parameters = method!.GetParameters();

      await Assert.That(parameters.First(static p => p.Name == "nullableText").DefaultValue).IsNull();
      await Assert.That((bool)parameters.First(static p => p.Name == "flag").DefaultValue!).IsTrue();
      await Assert.That(parameters.First(static p => p.Name == "symbol").DefaultValue).IsEqualTo('\'');
      await Assert.That(float.IsNaN((float)parameters.First(static p => p.Name == "floatNaN").DefaultValue!)).IsTrue();
      await Assert.That(float.IsPositiveInfinity((float)parameters.First(static p => p.Name == "floatPosInf").DefaultValue!)).IsTrue();
      await Assert.That(float.IsNegativeInfinity((float)parameters.First(static p => p.Name == "floatNegInf").DefaultValue!)).IsTrue();
      await Assert.That(double.IsNaN((double)parameters.First(static p => p.Name == "doubleNaN").DefaultValue!)).IsTrue();
      await Assert.That(double.IsPositiveInfinity((double)parameters.First(static p => p.Name == "doublePosInf").DefaultValue!)).IsTrue();
      await Assert.That(double.IsNegativeInfinity((double)parameters.First(static p => p.Name == "doubleNegInf").DefaultValue!)).IsTrue();
      await Assert.That(parameters.First(static p => p.Name == "bigSigned").DefaultValue).IsEqualTo(-9_000_000_000L);
      await Assert.That(parameters.First(static p => p.Name == "bigUnsigned").DefaultValue).IsEqualTo(18_000_000_000_000_000_000UL);
      await Assert.That(parameters.First(static p => p.Name == "unsignedCount").DefaultValue).IsEqualTo(42U);
      await Assert.That(parameters.First(static p => p.Name == "enumVal").DefaultValue).IsEqualTo(UlongBackedEnum.BeyondInt64Max);
      await Assert.That(parameters.First(static p => p.Name == "escapedText").DefaultValue).IsEqualTo("line1\n\"quoted\"\\end");

      var recorder = CreateRecorder();
      var record = await recorder.RecordDefaultLiteralsAsync(
         "finite-run",
         floatNaN: 0f,
         floatPosInf: 1f,
         floatNegInf: -1f,
         doubleNaN: 0d,
         doublePosInf: 2d,
         doubleNegInf: -2d);

      await Assert.That(record.TryReadPayload<DefaultLiteralsEvent>(out var restored)).IsTrue();
      await Assert.That(restored.NullableText).IsNull();
      await Assert.That(restored.Flag).IsTrue();
      await Assert.That(restored.Symbol).IsEqualTo('\'');
      await Assert.That(restored.FloatFinite).IsEqualTo(1.5f);
      await Assert.That(restored.DoubleFinite).IsEqualTo(2.25d);
      await Assert.That(restored.Price).IsEqualTo(19.95m);
      await Assert.That(restored.BigSigned).IsEqualTo(-9_000_000_000L);
      await Assert.That(restored.BigUnsigned).IsEqualTo(18_000_000_000_000_000_000UL);
      await Assert.That(restored.UnsignedCount).IsEqualTo(42U);
      await Assert.That(restored.EnumVal).IsEqualTo(UlongBackedEnum.BeyondInt64Max);
      await Assert.That(restored.EscapedText).IsEqualTo("line1\n\"quoted\"\\end");
   }

   [Test]
   public async Task ValueTypeDiffDetectsChangesHonorsRemovePropertyNameSetEqualityNullTransitionsAndProtector()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var before = new ValueTypeDiffSnapshot(
         Title: "Alpha",
         Quota: 10,
         Labels: ["b", "a"],
         Buckets: null,
         DroppedSecret: "secret-1",
         OwnerContact: "alice@example.com",
         IgnoredToken: "ig-1");

      var equalOrderInsensitive = new ValueTypeDiffSnapshot(
         Title: "Alpha",
         Quota: 10,
         Labels: ["a", "b"],
         Buckets: null,
         DroppedSecret: "secret-2",
         OwnerContact: "alice@example.com",
         IgnoredToken: "ig-2");

      var unchangedCount = WriteDiff(in before, in equalOrderInsensitive, protector, "subj-1", out _);

      await Assert.That(unchangedCount).IsEqualTo(0);

      var after = new ValueTypeDiffSnapshot(
         Title: "Beta",
         Quota: 10,
         Labels: ["a", "b", "c"],
         Buckets: [1, 2],
         DroppedSecret: "secret-3",
         OwnerContact: "bob@example.com",
         IgnoredToken: "ig-3");

      var changedCount = WriteDiff(in before, in after, protector, "subj-1", out var json);

      await Assert.That(changedCount).IsEqualTo(4);
      await Assert.That(json).Contains("\"display_title\"");
      await Assert.That(json).DoesNotContain("\"title\"");
      await Assert.That(json).DoesNotContain("droppedSecret");
      await Assert.That(json).DoesNotContain("secret-3");
      await Assert.That(json).DoesNotContain("ignoredToken");
      await Assert.That(json).DoesNotContain("alice@example.com");
      await Assert.That(json).DoesNotContain("bob@example.com");
      await Assert.That(json).Contains("enc:v1:subj-1:");

      using var doc = JsonDocument.Parse(json);
      var buckets = doc.RootElement.GetProperty("buckets");

      await Assert.That(buckets.GetProperty("before").ValueKind).IsEqualTo(JsonValueKind.Null);
      await Assert.That(buckets.GetProperty("after").GetArrayLength()).IsEqualTo(2);

      var contact = doc.RootElement.GetProperty("ownerContact");
      var decryptedBefore = protector.Unprotect("ownerContact", contact.GetProperty("before").GetString());
      var decryptedAfter = protector.Unprotect("ownerContact", contact.GetProperty("after").GetString());

      await Assert.That(decryptedBefore).IsEqualTo("alice@example.com");
      await Assert.That(decryptedAfter).IsEqualTo("bob@example.com");

      var listToNullCount = WriteDiff(in after, in before, protector, "subj-1", out var reverseJson);

      await Assert.That(listToNullCount).IsEqualTo(4);

      using var reverseDoc = JsonDocument.Parse(reverseJson);
      var reverseBuckets = reverseDoc.RootElement.GetProperty("buckets");

      await Assert.That(reverseBuckets.GetProperty("before").GetArrayLength()).IsEqualTo(2);
      await Assert.That(reverseBuckets.GetProperty("after").ValueKind).IsEqualTo(JsonValueKind.Null);
   }

   [Test]
   public async Task ReferenceTypeDiffHandlesReferenceEqualsNullAfterRemoveProtectorPropertyNameAndSetEquality()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);

      var before = new ReferenceTypeDiffSnapshot(
         Name: "OrgA",
         Roles: ["admin", "editor"],
         Limits: [10],
         Attributes: new Dictionary<string, string> { ["tier"] = "pro", ["region"] = "eu" },
         TransientSecret: "s1",
         BillingEmail: "bill1@example.com",
         Etag: "e1");

      var sameRefCount = WriteRefDiff(in before, in before, protector, "subj-2", out _);

      await Assert.That(sameRefCount).IsEqualTo(0);

      var reorderedEqual = new ReferenceTypeDiffSnapshot(
         Name: "OrgA",
         Roles: ["editor", "admin"],
         Limits: [10],
         Attributes: new Dictionary<string, string> { ["region"] = "eu", ["tier"] = "pro" },
         TransientSecret: "s2",
         BillingEmail: "bill1@example.com",
         Etag: "e2");

      var reorderedCount = WriteRefDiff(in before, in reorderedEqual, protector, "subj-2", out _);

      await Assert.That(reorderedCount).IsEqualTo(0);

      ReferenceTypeDiffSnapshot? absentAfter = null;
      var deletedCount = WriteRefDiff(in before, in absentAfter!, protector, "subj-2", out var deletedJson);

      await Assert.That(deletedCount).IsEqualTo(5);
      await Assert.That(deletedJson).Contains("\"profile_name\"");
      await Assert.That(deletedJson).DoesNotContain("transientSecret");
      await Assert.That(deletedJson).DoesNotContain("bill1@example.com");
      await Assert.That(deletedJson).Contains("enc:v1:subj-2:");

      using var deletedDoc = JsonDocument.Parse(deletedJson);
      var nameNode = deletedDoc.RootElement.GetProperty("profile_name");

      await Assert.That(nameNode.GetProperty("before").GetString()).IsEqualTo("OrgA");
      await Assert.That(nameNode.GetProperty("after").ValueKind).IsEqualTo(JsonValueKind.Null);

      var billingNode = deletedDoc.RootElement.GetProperty("billingEmail");
      var decryptedBefore = protector.Unprotect("billingEmail", billingNode.GetProperty("before").GetString());

      await Assert.That(decryptedBefore).IsEqualTo("bill1@example.com");
      await Assert.That(billingNode.GetProperty("after").ValueKind).IsEqualTo(JsonValueKind.Null);

      var nullListAfter = before with { Limits = null };
      var nullTransitionCount = WriteRefDiff(in before, in nullListAfter, protector, "subj-2", out var nullTransitionJson);

      await Assert.That(nullTransitionCount).IsEqualTo(1);
      await Assert.That(nullTransitionJson).Contains("\"limits\"");
   }

   private static AuditRecorder CreateRecorder()
      => new(new InMemoryAuditSink(), new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

   private static int WriteDiff(
      in ValueTypeDiffSnapshot before,
      in ValueTypeDiffSnapshot after,
      AesGcmAuditPersonalDataProtector protector,
      string subjectId,
      out string json)
   {
      var buffer = new ArrayBufferWriter<byte>();
      using var writer = new Utf8JsonWriter(buffer);
      writer.WriteStartObject();
      var changed = ValueTypeDiffSnapshot.WriteDiffJson(writer, in before, in after, DefaultAuditRedactor.Instance, protector, subjectId);
      writer.WriteEndObject();
      writer.Flush();

      json = Encoding.UTF8.GetString(buffer.WrittenSpan);
      return changed;
   }

   private static int WriteRefDiff(
      in ReferenceTypeDiffSnapshot before,
      in ReferenceTypeDiffSnapshot after,
      AesGcmAuditPersonalDataProtector protector,
      string subjectId,
      out string json)
   {
      var buffer = new ArrayBufferWriter<byte>();
      using var writer = new Utf8JsonWriter(buffer);
      writer.WriteStartObject();
      var changed = ReferenceTypeDiffSnapshot.WriteDiffJson(writer, in before, in after, DefaultAuditRedactor.Instance, protector, subjectId);
      writer.WriteEndObject();
      writer.Flush();

      json = Encoding.UTF8.GetString(buffer.WrittenSpan);
      return changed;
   }
}
