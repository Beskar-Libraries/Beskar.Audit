using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Generated;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;

namespace Beskar.Audit.Generator.Tests.Scenarios;

public sealed class LiveGeneratedExecutionTests
{
   [Test]
   public async Task GeneratedEventRoundTripsMetadataJsonRedactionCryptoShreddingAndLocalization()
   {
      var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var redactor = DefaultAuditRedactor.Instance;

      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
         redactor: redactor,
         personalDataProtector: protector);

      var record = await recorder.ForGuild("g-42").MemberAddedAsync(
         actorId: "u-admin",
         memberId: "u-new",
         memberEmail: "alice@example.com",
         inviteCode: "INV-998877",
         clientFingerprint: "fp-xyz",
         roleName: "Officer");

      await Assert.That(record.EventCode).IsEqualTo("guild.member.added");
      await Assert.That(record.EventVersion).IsEqualTo(2);
      await Assert.That(record.ScopeType).IsEqualTo("guild");
      await Assert.That(record.ScopeId).IsEqualTo("g-42");
      await Assert.That(record.ActorId).IsEqualTo("u-admin");
      await Assert.That(record.TargetId).IsEqualTo("u-new");
      await Assert.That(record.SubjectId).IsEqualTo("u-new");
      await Assert.That(record.PayloadJson).Contains("\"role_label\":\"Officer\"");
      await Assert.That(record.PayloadJson).DoesNotContain("alice@example.com");
      await Assert.That(record.PayloadJson).DoesNotContain("INV-998877");
      await Assert.That(record.PayloadJson).DoesNotContain("fp-xyz");
      await Assert.That(record.PayloadJson).DoesNotContain("ignored");
      await Assert.That(record.Message).IsEqualTo("{Guild} u-admin added u-new ([PERSONAL_DATA])");

      await Assert.That(record.TryReadPayload<GuildMemberAddedEvent>(out var decrypted, protector: protector)).IsTrue();
      await Assert.That(decrypted.MemberEmail).IsEqualTo("alice@example.com");
      await Assert.That(decrypted.RoleName).IsEqualTo("Officer");

      var germanWithPii = AuditEventCatalog.FormatRecord(record, "de-AT", redactor, protector);
      var germanWithoutPii = AuditEventCatalog.FormatRecord(record, CultureInfo.GetCultureInfo("de-DE"), redactor);
      var acceptLangResult = AuditEventCatalog.FormatRecordForAcceptLanguage(record, "fr-CH, de-AT;q=0.9, en;q=0.5", redactor, protector);

      await Assert.That(germanWithPii).IsEqualTo("{Gilde} u-admin hat u-new (alice@example.com) hinzugefügt");
      await Assert.That(germanWithoutPii).IsEqualTo("{Gilde} u-admin hat u-new ([PERSONAL_DATA]) hinzugefügt");
      await Assert.That(acceptLangResult).IsEqualTo("{Gilde} u-admin hat u-new (alice@example.com) hinzugefügt");

      keyStore.ShredSubject("u-new");

      await Assert.That(record.TryReadPayload<GuildMemberAddedEvent>(out var shredded, protector: protector)).IsTrue();
      await Assert.That(shredded.MemberEmail).IsEqualTo("[ERASED]");

      await Assert.That(GuildMemberAddedEvent.TryReadPayloadJson(ReadOnlySpan<byte>.Empty, out _)).IsFalse();
      await Assert.That(GuildMemberAddedEvent.TryReadPayloadJson("not-json"u8, out _)).IsFalse();
   }

   [Test]
   public async Task ComplexPayloadEventRoundTripsCollectionsDictionariesDatesEnumsParsableAndNestedObjects()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

      var record = await recorder.RecordComplexPayloadAsync(
         tenantId: "t-1",
         label: "batch",
         eventDate: new DateOnly(2026, 8, 19),
         eventTime: new TimeOnly(14, 25, 30),
         elapsed: TimeSpan.FromMinutes(12),
         nestedSeverity: AuditSeverity.Critical,
         tag: new CustomTagId("tag-99"),
         optionalCount: 7,
         items: ["a", "b"],
         numbers: [10, 20],
         flags: ["f1", "f2"],
         counters: new Dictionary<string, int> { ["hits"] = 5 },
         detail: new NestedAuditPayload("sub", 3));

      await Assert.That(record.TryReadPayload<ComplexPayloadEvent>(out var restored)).IsTrue();
      await Assert.That(restored.TenantId).IsEqualTo("t-1");
      await Assert.That(restored.EventDate).IsEqualTo(new DateOnly(2026, 8, 19));
      await Assert.That(restored.EventTime).IsEqualTo(new TimeOnly(14, 25, 30));
      await Assert.That(restored.Elapsed).IsEqualTo(TimeSpan.FromMinutes(12));
      await Assert.That(restored.NestedSeverity).IsEqualTo(AuditSeverity.Critical);
      await Assert.That(restored.Tag).IsEqualTo(new CustomTagId("tag-99"));
      await Assert.That(restored.OptionalCount).IsEqualTo(7);
      await Assert.That(restored.Items).IsEquivalentTo(["a", "b"]);
      await Assert.That(restored.Numbers).IsEquivalentTo([10, 20]);
      await Assert.That(restored.Flags.SetEquals(["f1", "f2"])).IsTrue();
      await Assert.That(restored.Counters["hits"]).IsEqualTo(5);
      await Assert.That(restored.Detail).IsEqualTo(new NestedAuditPayload("sub", 3));

      var german = AuditEventCatalog.FormatRecord(record, "de");
      await Assert.That(german).IsEqualTo("Komplex batch");
   }

   [Test]
   public async Task GeneratedDiffCatalogExtractorsAndScopedFacadeWorkEndToEnd()
   {
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(sink, new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

      var before = new SampleGuildSettings(
         "Alpha",
         50,
         ["pvp"],
         ["chat", "voice"],
         new Dictionary<string, int> { ["roles"] = 10 },
         "sec-old",
         "key-old",
         "old@example.com",
         "etag-1");

      var sameExceptIgnored = before with { CachedEtag = "etag-2" };

      var unchangedRecord = await recorder.ForGuild("g-7").RecordDiffAsync("u-1", "g-7", in before, in sameExceptIgnored);
      await Assert.That(unchangedRecord).IsNull();

      var after = new SampleGuildSettings(
         "Omega",
         100,
         ["pvp", "raid"],
         ["chat", "voice"],
         new Dictionary<string, int> { ["roles"] = 25 },
         "sec-new",
         "key-new",
         "new@example.com",
         "etag-3");

      var diffRecord = await recorder.ForGuild("g-7").RecordDiffAsync("u-1", "g-7", in before, in after);

      await Assert.That(diffRecord).IsNotNull();
      await Assert.That(diffRecord!.EventCode).IsEqualTo("guild.settings.updated");
      await Assert.That(diffRecord.ScopeType).IsEqualTo("guild");
      await Assert.That(diffRecord.ScopeId).IsEqualTo("g-7");
      await Assert.That(diffRecord.PayloadJson).Contains("\"name\"");
      await Assert.That(diffRecord.PayloadJson).Contains("\"quotas\"");
      await Assert.That(diffRecord.PayloadJson).DoesNotContain("\"features\"");
      await Assert.That(diffRecord.PayloadJson).DoesNotContain("sec-new");
      await Assert.That(diffRecord.PayloadJson).DoesNotContain("key-new");
      await Assert.That(diffRecord.PayloadJson).DoesNotContain("new@example.com");

      var rawRecord = await recorder.ForGuild("g-7").RecordRawAsync("guild.ping", actorId: "u-1", message: "hello");
      await Assert.That(rawRecord.ScopeType).IsEqualTo("guild");
      await Assert.That(rawRecord.ScopeId).IsEqualTo("g-7");

      await using (var op = recorder.ForGuild("g-7").BeginOperation("cleanup", actorId: "u-1"))
      {
         await Assert.That(op.Scope).IsEqualTo(new AuditScopeKey("guild", "g-7"));
      }

      var catalog = AuditEventCatalog.Instance;
      await Assert.That(catalog.DefaultLanguage).IsEqualTo("en");
      await Assert.That(catalog.TryGetDescriptor("guild.member.added", out var descriptor)).IsTrue();
      await Assert.That(descriptor!.EntityFields!["actorId"]).IsEqualTo("user");
      await Assert.That(descriptor.EntityFields!["guildId"]).IsEqualTo("guild");
      await Assert.That(catalog.GetTranslationCoverage("de").IsComplete).IsTrue();
      await Assert.That(AuditEventCatalog.GetTranslationCoverage().Count).IsGreaterThanOrEqualTo(2);

      var extractors = AuditEventCatalog.CreateEntityExtractors();
      var userExtractor = extractors.First(static e => e.EntityType == "user");
      var sampleMemberRecord = await recorder.ForGuild("g-7").MemberAddedAsync("u-10", "u-20", "m@e.com", "CODE1234", "fp", "Mod");

      var userIds = new HashSet<string>(StringComparer.Ordinal);
      userExtractor.CollectIds(sampleMemberRecord, userIds);

      await Assert.That(userIds.SetEquals(["u-10", "u-20"])).IsTrue();

      var localized = AuditEventCatalog.FormatRecordLocalized(
         sampleMemberRecord,
         static code => code == "guild.member.added" ? "Custom {actorId} -> {memberId} ({role_label})" : null);

      await Assert.That(localized).IsEqualTo("Custom u-10 -> u-20 (Mod)");
   }
}
