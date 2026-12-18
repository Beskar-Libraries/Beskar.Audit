using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Generated;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;

namespace Beskar.Audit.Generator.Tests.Scenarios;

public sealed class GeneratedEdgeExecutionTests
{
   [Test]
   public async Task NestedCollectionsSerializeAsJsonArraysAndRoundTrip()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

      var ev = new NestedCollectionEvent(
         "n-1",
         new Dictionary<string, List<string>> { ["team"] = ["alpha", "beta"] });

      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).Contains("""["alpha","beta"]""");
      await Assert.That(record.TryReadPayload<NestedCollectionEvent>(out var restored)).IsTrue();
      await Assert.That(restored.Groups["team"]).IsEquivalentTo(["alpha", "beta"]);
   }

   [Test]
   public async Task NonStringPersonalDataPropertyDecryptsOnTryReadPayload()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
         personalDataProtector: protector);

      var ev = new NonStringPersonalDataEvent("user-1", new DateOnly(1995, 7, 14));
      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).DoesNotContain("1995");
      await Assert.That(record.TryReadPayload<NonStringPersonalDataEvent>(out var restored, protector: protector)).IsTrue();
      await Assert.That(restored.BirthDate).IsEqualTo(new DateOnly(1995, 7, 14));
   }

   [Test]
   public async Task RenamedPersonalDataPropertyDecryptsInFormatRecordLocalized()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
         personalDataProtector: protector);

      var ev = new RenamedPersonalDataEvent("user-1", "alice@example.com");
      var record = await recorder.RecordAsync(in ev);

      var formatted = AuditEventCatalog.FormatRecordLocalized(
         record,
         static _ => "Email: {member_email}",
         protector);

      await Assert.That(formatted).IsEqualTo("Email: alice@example.com");
   }

   [Test]
   public async Task ExtractMetadataDoesNotLeakProtectedRolePropertyInPlaintext()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

      var ev = new ProtectedRoleMetadataEvent("alice@example.com");
      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.ActorId).IsNotEqualTo("alice@example.com");
   }

   [Test]
   public async Task AuditDiffHandlesNullBeforeAndNullAfterWithoutThrowing()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

      var snapshot = new SampleGuildSettings(
         "Alpha",
         50,
         ["pvp"],
         ["chat"],
         new Dictionary<string, int> { ["roles"] = 10 },
         "sec",
         "fp",
         "owner@example.com",
         "etag");

      SampleGuildSettings? absent = null;
      var createdDiff = await recorder.ForGuild("g-1").RecordDiffAsync("u-1", "g-1", in absent!, in snapshot);

      await Assert.That(createdDiff).IsNotNull();
      await Assert.That(createdDiff!.PayloadJson).Contains("\"name\"");
   }

   [Test]
   public async Task AuditRedactRemoveOmitsPropertyFromSerializedPayload()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

      var ev = new RemovedRedactionEvent("r-1", "top-secret");
      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.PayloadJson).DoesNotContain("\"secretNote\"");
   }

   [Test]
   public async Task PositionalEventWithExtraInitPropertyPreservesPropertyOnRoundTrip()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

      var ev = new PositionalWithExtraPropertyEvent("ord-1") { Notes = "priority-shipping" };
      var record = await recorder.RecordAsync(in ev);

      await Assert.That(record.TryReadPayload<PositionalWithExtraPropertyEvent>(out var restored)).IsTrue();
      await Assert.That(restored.Notes).IsEqualTo("priority-shipping");
   }

   [Test]
   public async Task TripleBraceTemplateSubstitutesPlaceholderInsideLiteralBraces()
   {
      var ev = new TripleBraceTemplateEvent("alice");
      var formatted = ev.FormatMessage(DefaultAuditRedactor.Instance);

      await Assert.That(formatted).IsEqualTo("{alice}");
   }
}
