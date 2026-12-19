using System.Globalization;
using System.Reflection;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Generated;
using Beskar.Audit.Generator.Tests.Helpers;
using Beskar.Audit.Recording;
using Beskar.Audit.Security;
using Beskar.Audit.Sinks.Memory;

namespace Beskar.Audit.Generator.Tests.Scenarios;

public sealed class LocalizationAndCatalogExecutionTests
{
   [Test]
   public async Task TemplateEdgeCasesHandleStandaloneBracesQuadBracesFormatSpecAndNullPlaceholder()
   {
      var redactor = DefaultAuditRedactor.Instance;
      var evWithNull = new TemplateEdgeSyntaxEvent("alice", 12.50m, null);
      var evWithCount = new TemplateEdgeSyntaxEvent("bob", 12.50m, 7);

      var enNull = evWithNull.FormatMessage("en", redactor);
      var deCount = evWithCount.FormatMessage("de", redactor);

      await Assert.That(enNull).IsEqualTo("Close} Quad={{Actor}} Fmt={Amount:C} Count= Actor=alice");
      await Assert.That(deCount).IsEqualTo("Zu} Quad={{Actor}} Fmt={Amount:C} Anzahl=7 Akteur=bob");
   }

   [Test]
   public async Task PlaceholderOnlyLiteralOnlyAndNoTemplateEventsFormatCorrectly()
   {
      var redactor = DefaultAuditRedactor.Instance;
      var placeholderOnly = new PlaceholderOnlyTemplateEvent("solo-actor");
      var literalOnly = new LiteralOnlyTemplateEvent("ignored-label");
      var noTemplate = new NoTemplateEvent("nobody", 5);

      await Assert.That(placeholderOnly.FormatMessage(redactor)).IsEqualTo("solo-actor");
      await Assert.That(literalOnly.FormatMessage("en", redactor)).IsEqualTo("Static system audit ping");
      await Assert.That(literalOnly.FormatMessage("de", redactor)).IsEqualTo("Statischer System-Audit-Ping");
      await Assert.That(noTemplate.FormatMessage(redactor)).IsNull();
      await Assert.That(noTemplate.FormatMessage("en", redactor)).IsNull();
   }

   [Test]
   public async Task FallbackTemplateSelectsEventDefaultLanguageOrFirstMergedLanguage()
   {
      using var compiled = CompiledGeneratedAssembly.Compile(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "fr", DefaultLanguage = "en")]

         namespace FallbackDemo;

         [AuditEvent("fb.customdefault", DefaultLanguage = "fr")]
         [AuditTemplate("fr", "FR {Actor}")]
         [AuditTemplate("en", "EN {Actor}")]
         public readonly partial record struct CustomDefaultEvent(string Actor);

         [AuditEvent("fb.noen")]
         [AuditTemplate("ko", "KO {Actor}")]
         [AuditTemplate("ja", "JA {Actor}")]
         public readonly partial record struct FirstMergedEvent(string Actor);
         """);

      var customType = compiled.GetRequiredType("FallbackDemo.CustomDefaultEvent");
      var customInstance = Activator.CreateInstance(customType, "alice")!;
      var formatMethod = customType.GetMethod("FormatMessage", [typeof(string), typeof(IAuditRedactor), typeof(bool), typeof(bool)])!;

      var customFallback = (string?)formatMethod.Invoke(customInstance, ["es-ES", DefaultAuditRedactor.Instance, false, false]);

      await Assert.That(customFallback).IsEqualTo("FR alice");

      var firstType = compiled.GetRequiredType("FallbackDemo.FirstMergedEvent");
      var firstInstance = Activator.CreateInstance(firstType, "bob")!;
      var firstFormat = firstType.GetMethod("FormatMessage", [typeof(string), typeof(IAuditRedactor), typeof(bool), typeof(bool)])!;

      var firstFallback = (string?)firstFormat.Invoke(firstInstance, ["es-ES", DefaultAuditRedactor.Instance, false, false]);

      await Assert.That(firstFallback).IsEqualTo("JA bob");
   }

   [Test]
   public async Task FormatRecordForAcceptLanguageHandlesNullEmptyWhitespaceAndUnknownEventCode()
   {
      var recorder = CreateRecorder();
      var record = await recorder.RecordMultiSubtagLocalizedAsync("alice");

      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, null)).IsEqualTo("EN alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, string.Empty)).IsEqualTo("EN alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "   ")).IsEqualTo("EN alice");

      var unknownRecord = CreateSyntheticRecord("unknown.code", """{"actor":"alice"}""", "FallbackMsg");

      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(unknownRecord, "de-DE, en;q=0.5")).IsEqualTo("FallbackMsg");
   }

   [Test]
   public async Task FormatRecordForAcceptLanguageHonorsZeroQInvalidQWildcardExtraParamsAndTieBreaking()
   {
      var recorder = CreateRecorder();
      var record = await recorder.RecordMultiSubtagLocalizedAsync("alice");

      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "de;q=0, zh;q=0.5")).IsEqualTo("ZH alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "de;q=0")).IsEqualTo("EN alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "de;q=abc, zh;q=1.5, de;q=-0.1, zh;q=NaN, de;q, zh;q=0.4")).IsEqualTo("ZH alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "*, de;q=0.6")).IsEqualTo("DE alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "*")).IsEqualTo("EN alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "de;level=1;q=0.8, zh;q=0.5")).IsEqualTo("DE alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "de;q=0.8, zh;q=0.8")).IsEqualTo("DE alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "zh;q=0.8, de;q=0.8")).IsEqualTo("ZH alice");
   }

   [Test]
   public async Task FormatRecordForAcceptLanguageCapsAtSixtyFourEntriesAndDoesMultiLevelSubtagFallback()
   {
      var recorder = CreateRecorder();
      var record = await recorder.RecordMultiSubtagLocalizedAsync("alice");

      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "zh-Hant-TW")).IsEqualTo("ZH-HANT alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "zh_Hant_HK")).IsEqualTo("ZH-HANT alice");
      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, "zh-Hans-CN")).IsEqualTo("ZH alice");

      var filler = Enumerable.Range(1, 64).Select(static i => $"xx-{i.ToString(CultureInfo.InvariantCulture)};q=0.1");
      var headerOverCap = string.Join(", ", filler) + ", de;q=1.0";

      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, headerOverCap)).IsEqualTo("EN alice");

      var headerWithinCap = string.Join(", ", Enumerable.Range(1, 63).Select(static i => $"xx-{i.ToString(CultureInfo.InvariantCulture)};q=0.1")) + ", de;q=1.0";

      await Assert.That(AuditEventCatalog.FormatRecordForAcceptLanguage(record, headerWithinCap)).IsEqualTo("DE alice");
   }

   [Test]
   public async Task FormatRecordLocalizedHandlesFallbacksProtectorMissingShreddedAndAllJsonTokens()
   {
      var nullFallbackRecord = CreateSyntheticRecord("i18n.scenario.literalonly", """{"label":"x"}""", "MsgFallback");

      await Assert.That(AuditEventCatalog.FormatRecordLocalized(nullFallbackRecord, static _ => null)).IsEqualTo("Static system audit ping");
      await Assert.That(AuditEventCatalog.FormatRecordLocalized(nullFallbackRecord, static _ => string.Empty)).IsEqualTo("Static system audit ping");

      var noTemplateWithMsg = CreateSyntheticRecord("i18n.scenario.notemplate", """{"actor":"a"}""", "StoredMessage");
      var noTemplateNoMsg = CreateSyntheticRecord("i18n.scenario.notemplate", """{"actor":"a"}""", null);

      await Assert.That(AuditEventCatalog.FormatRecordLocalized(noTemplateWithMsg, static _ => null)).IsEqualTo("StoredMessage");
      await Assert.That(AuditEventCatalog.FormatRecordLocalized(noTemplateNoMsg, static _ => null)).IsEqualTo("i18n.scenario.notemplate");

      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var recorder = new AuditRecorder(
         new InMemoryAuditSink(),
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
         personalDataProtector: protector);

      var piiEvent = new RenamedPersonalDataEvent("u-loc", "secret@example.com");
      var piiRecord = await recorder.RecordAsync(in piiEvent);

      var withoutProtector = AuditEventCatalog.FormatRecordLocalized(piiRecord, static _ => "Email={member_email}", protector: null);
      var withNullProtector = AuditEventCatalog.FormatRecordLocalized(piiRecord, static _ => "Email={member_email}", new NullReturningPersonalDataProtector());

      await Assert.That(withoutProtector).IsEqualTo("Email=[PERSONAL_DATA]");
      await Assert.That(withNullProtector).IsEqualTo("Email=[ERASED]");

      keyStore.ShredSubject("u-loc");

      var afterShred = AuditEventCatalog.FormatRecordLocalized(piiRecord, static _ => "Email={member_email}", protector);

      await Assert.That(afterShred).IsEqualTo("Email=[ERASED]");

      var tokensRecord = CreateSyntheticRecord(
         "tokens.test",
         """{"flagTrue":true,"flagFalse":false,"count":42,"nested":{"skip":1},"arr":[1,2],"missing":null,"tail":"end"}""",
         "msg");

      var formattedTokens = AuditEventCatalog.FormatRecordLocalized(
         tokensRecord,
         static _ => "{{Esc}} {flagTrue}/{flagFalse}/{count}/{missing}/{tail} }}");

      await Assert.That(formattedTokens).IsEqualTo("{Esc} true/false/42/{missing}/end }");

      var corruptRecord = CreateSyntheticRecord("tokens.test", "{corrupt-json", "msg");
      var corruptFormatted = AuditEventCatalog.FormatRecordLocalized(corruptRecord, static _ => "Hello {actor}");

      await Assert.That(corruptFormatted).IsEqualTo("Hello {actor}");
   }

   [Test]
   public async Task FormatRecordLocalizedFallbackWithAuditPropertyNameLeavesClrPlaceholderUnsubstituted()
   {
      using var keyStore = new InMemoryAuditSubjectKeyStore();
      var protector = new AesGcmAuditPersonalDataProtector(keyStore);
      var recorder = new AuditRecorder(
         new InMemoryAuditSink(),
         new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
         personalDataProtector: protector);

      var ev = new RenamedPersonalDataEvent("u-alias", "alice@example.com");
      var record = await recorder.RecordAsync(in ev);

      var fallbackFormatted = AuditEventCatalog.FormatRecordLocalized(record, static _ => null, protector);

      await Assert.That(fallbackFormatted).IsEqualTo("User u-alias ({MemberEmail})");
   }

   [Test]
   public async Task AuditEventCatalogHandlesUnknownCodeCorruptPayloadNullRedactorUpcasterAndDescriptors()
   {
      await Assert.That(AuditEventCatalog.TryGetDescriptor("does.not.exist", out var missing)).IsFalse();
      await Assert.That(missing).IsNull();

      var unknownRecord = CreateSyntheticRecord("does.not.exist", "{}", "UnknownFallback");
      var corruptRecord = CreateSyntheticRecord("guild.member.added", "not-valid-json", "CorruptFallback");

      await Assert.That(AuditEventCatalog.FormatRecord(unknownRecord, "en")).IsEqualTo("UnknownFallback");
      await Assert.That(AuditEventCatalog.FormatRecord(corruptRecord, "en")).IsEqualTo("CorruptFallback");

      var recorder = CreateRecorder();
      var redactedEvent = new AllRedactionModesEvent("secret", "a@b.com", "1234", "hm", "rm", "hv", 1, 2L);
      var redactedRecord = await recorder.RecordAsync(in redactedEvent);
      var formattedWithNullRedactor = AuditEventCatalog.FormatRecord(redactedRecord, "en", redactor: null);

      await Assert.That(formattedWithNullRedactor).IsNotNull();
      await Assert.That(formattedWithNullRedactor).Contains("Full=[HIDDEN]");

      var v1Record = new AuditRecord
      {
         Id = AuditRecordId.NewId(),
         OccurredAtUtc = DateTimeOffset.UtcNow,
         EventCode = "upcast.scenario.event",
         EventVersion = 1,
         Category = "upcast",
         Severity = AuditSeverity.Info,
         PayloadJson = """{"oldTitle":"Legacy","oldLevel":5}""",
         Message = "v1-message"
      };

      var upcaster = new DelegateAuditUpcasterPipeline(static (code, fromVer, toVer, utf8) =>
         Encoding.UTF8.GetBytes("""{"title":"Migrated","level":9}"""));

      var upcastedEn = AuditEventCatalog.FormatRecord(v1Record, "en", upcasters: upcaster);
      var upcastedDe = AuditEventCatalog.FormatRecord(v1Record, "de", upcasters: upcaster);

      await Assert.That(upcaster.InvocationCount).IsEqualTo(2);
      await Assert.That(upcastedEn).IsEqualTo("Upcasted Migrated (9)");
      await Assert.That(upcastedDe).IsEqualTo("Aktualisiert Migrated (9)");

      await Assert.That(AuditEventCatalog.TryGetDescriptor("collections.interfaces.nested", out var nestedDesc)).IsTrue();
      await Assert.That(nestedDesc!.HasPersonalData).IsTrue();
      await Assert.That(nestedDesc.HasRedactedFields).IsTrue();

      await Assert.That(AuditEventCatalog.TryGetDescriptor("i18n.scenario.notemplate", out var plainDesc)).IsTrue();
      await Assert.That(plainDesc!.HasPersonalData).IsFalse();
      await Assert.That(plainDesc.HasRedactedFields).IsFalse();
   }

   [Test]
   public async Task TranslationCoverageDefaultsEmptyLanguageExcludesZeroTemplateEventsAndReportsIncompleteCoverage()
   {
      var emptyLangCoverage = AuditEventCatalog.GetTranslationCoverage("   ");

      await Assert.That(emptyLangCoverage.Language).IsEqualTo("en");
      await Assert.That(emptyLangCoverage.MissingEventCodes).DoesNotContain("i18n.scenario.notemplate");

      using var compiled = CompiledGeneratedAssembly.Compile(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", "fr", DefaultLanguage = "en")]

         namespace CoverageDemo;

         [AuditEvent("cov.complete", Template = "Done {Actor}")]
         [AuditTemplate("de", "Fertig {Actor}")]
         [AuditTemplate("fr", "Termine {Actor}")]
         public readonly partial record struct CompleteEvent(string Actor);

         [AuditEvent("cov.partial", Template = "Part {Actor}")]
         [AuditTemplate("de", "Teil {Actor}")]
         public readonly partial record struct PartialEvent(string Actor);

         [AuditEvent("cov.notemplate")]
         public readonly partial record struct UntemplatedEvent(string Actor);
         """);

      var catalogType = compiled.GetRequiredType("Beskar.Audit.Generated.AuditEventCatalog");
      var getCoverageByLang = catalogType.GetMethod("GetTranslationCoverage", [typeof(string)])!;
      var createExtractors = catalogType.GetMethod("CreateEntityExtractors", Type.EmptyTypes)!;

      var frCoverage = (AuditTranslationCoverage)getCoverageByLang.Invoke(null, ["FR"])!;
      var extractors = (IReadOnlyList<IAuditEntityIdExtractor>)createExtractors.Invoke(null, null)!;

      await Assert.That(frCoverage.Language).IsEqualTo("fr");
      await Assert.That(frCoverage.TotalEvents).IsEqualTo(2);
      await Assert.That(frCoverage.TranslatedEvents).IsEqualTo(1);
      await Assert.That(frCoverage.IsComplete).IsFalse();
      await Assert.That(frCoverage.MissingEventCodes).IsEquivalentTo(["cov.partial"]);
      await Assert.That(extractors.Count).IsEqualTo(0);
   }

   [Test]
   public async Task EntityExtractorsHandleNumericIdsAliasesWhitespaceObjectsCorruptJsonAndMultipleEvents()
   {
      var extractors = AuditEventCatalog.CreateEntityExtractors();
      var orderExtractor = extractors.First(static e => e.EntityType == "order");
      var accountExtractor = extractors.First(static e => e.EntityType == "account");
      var userExtractor = extractors.First(static e => e.EntityType == "user");

      var recorder = CreateRecorder();
      var numericRecord = await recorder.RecordNumericEntityAsync(
         orderNumber: 987654321L,
         accountRef: "ACCT-42",
         optionalUser: "u-numeric",
         meta: new NestedAuditPayload("k", 1));

      var orderIds = new HashSet<string>(StringComparer.Ordinal);
      var accountIds = new HashSet<string>(StringComparer.Ordinal);
      var userIds = new HashSet<string>(StringComparer.Ordinal);

      orderExtractor.CollectIds(numericRecord, orderIds);
      accountExtractor.CollectIds(numericRecord, accountIds);
      userExtractor.CollectIds(numericRecord, userIds);

      await Assert.That(orderIds.SetEquals(["987654321"])).IsTrue();
      await Assert.That(accountIds.SetEquals(["ACCT-42"])).IsTrue();
      await Assert.That(userIds.SetEquals(["u-numeric"])).IsTrue();

      var memberRecord = await recorder.ForGuild("g-1").MemberAddedAsync("u-actor", "u-member", "e@e.com", "1234", "fp", "Role");

      userExtractor.CollectIds(memberRecord, userIds);

      await Assert.That(userIds.SetEquals(["u-numeric", "u-actor", "u-member"])).IsTrue();

      var whitespaceAndSkipped = CreateSyntheticRecord(
         "entity.scenario.numeric",
         """{"meta":{"nested":true},"orderNumber":{"notNumber":1},"acct_ref":"   ","optionalUser":[1,2]}""",
         null);

      var skippedIds = new HashSet<string>(StringComparer.Ordinal);

      orderExtractor.CollectIds(whitespaceAndSkipped, skippedIds);
      accountExtractor.CollectIds(whitespaceAndSkipped, skippedIds);
      userExtractor.CollectIds(whitespaceAndSkipped, skippedIds);

      await Assert.That(skippedIds.Count).IsEqualTo(0);

      var corruptRecord = CreateSyntheticRecord("entity.scenario.numeric", "{broken", null);

      orderExtractor.CollectIds(corruptRecord, skippedIds);

      await Assert.That(skippedIds.Count).IsEqualTo(0);
   }

   [Test]
   public async Task ZeroValidAuditEventsEmitsNoCatalogSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace EmptyCatalog;

         [AuditDiff("only.diff")]
         public sealed partial record OnlyDiffModel(string Name);

         [AuditEvent("invalid.nonpartial")]
         public readonly record struct InvalidEvent(string Name);
         """);

      await Assert.That(result.GeneratedSources.ContainsKey("Beskar.Audit.EventCatalog.g.cs")).IsFalse();
      await Assert.That(result.GeneratedSources.ContainsKey("Beskar.Audit.RecorderExtensions.g.cs")).IsFalse();
      await Assert.That(result.GeneratedSources.ContainsKey("EmptyCatalog_OnlyDiffModel.AuditDiff.g.cs")).IsTrue();
   }

   [Test]
   public async Task CatalogAdapterInstanceExposesAllInterfaceMembersConsistently()
   {
      var catalog = AuditEventCatalog.Instance;

      await Assert.That(catalog.Events.Count).IsEqualTo(AuditEventCatalog.All.Count);
      await Assert.That(catalog.SupportedLanguages).IsEquivalentTo(AuditEventCatalog.SupportedLanguages);
      await Assert.That(catalog.DefaultLanguage).IsEqualTo("en");
      await Assert.That(catalog.TryGetDescriptor("i18n.scenario.multisubtag", out var desc)).IsTrue();
      await Assert.That(desc).IsNotNull();
      await Assert.That(desc!.Languages).Contains("zh-hant");

      var recorder = CreateRecorder();
      var record = await recorder.RecordMultiSubtagLocalizedAsync("adapter-user");

      await Assert.That(catalog.FormatRecord(record, "zh-Hant-TW")).IsEqualTo("ZH-HANT adapter-user");
      await Assert.That(catalog.GetTranslationCoverage("en").IsComplete).IsTrue();
   }

   [Test]
   public async Task NonStringGuidScopedFacadeFormatsScopeIdInvariantlyAcrossAllFacadeOperations()
   {
      var recorder = CreateRecorder();
      var orgId = Guid.Parse("55667788-99aa-bbcc-ddee-ff0011223344");
      var targetId = AuditRecordId.NewId();
      var subjectId = AuditOperationId.NewId();
      var facade = recorder.ForOrg(orgId);

      await Assert.That(facade.ScopeId).IsEqualTo(orgId);
      await Assert.That(facade.ScopeType).IsEqualTo("org");

      var eventRecord = await facade.NonStringRoleAsync(7, targetId, subjectId);
      var rawRecord = await facade.RecordRawAsync("org.raw.ping", actorId: "u-1");

      await using var op = facade.BeginOperation("org.sync", actorId: "u-1");

      await Assert.That(eventRecord.ScopeId).IsEqualTo(orgId.ToString());
      await Assert.That(rawRecord.ScopeType).IsEqualTo("org");
      await Assert.That(rawRecord.ScopeId).IsEqualTo(orgId.ToString());
      await Assert.That(op.Scope).IsEqualTo(new AuditScopeKey("org", orgId.ToString()));
   }

   private static AuditRecorder CreateRecorder()
      => new(new InMemoryAuditSink(), new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled });

   private static AuditRecord CreateSyntheticRecord(string eventCode, string payloadJson, string? message)
      => new()
      {
         Id = AuditRecordId.NewId(),
         OccurredAtUtc = DateTimeOffset.UtcNow,
         EventCode = eventCode,
         EventVersion = 1,
         Category = "test",
         Severity = AuditSeverity.Info,
         PayloadJson = payloadJson,
         Message = message
      };
}
